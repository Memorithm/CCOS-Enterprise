//! The sealed list of segments. Replacing it is the only commit point.
//!
//! It holds the key of every segment, so it is written twice: the copy is used
//! when the first file is unreadable. Both are replaced atomically, after every
//! file they name is durable.

use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::Path;
use std::time::SystemTime;

use ccos_enterprise_envelope::EnvelopeCipher;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::container::ContainerKey;
use crate::segment::SegmentInfo;
use crate::CorpusError;

pub(crate) const SCHEMA: &str = "ccos-enterprise-corpus/v1";
pub(crate) const MANIFEST: &str = "manifest.sealed";
pub(crate) const MANIFEST_COPY: &str = "manifest-copy.sealed";
pub(crate) const SEGMENTS: &str = "segments";
const TEMPORARY: &str = "manifest.new";
/// The name under which the envelope authenticates both files.
const ARTIFACT: &str = "corpus/manifest";
/// About 200,000 segments, or several terabytes of text.
const MAX_MANIFEST: usize = 256 * 1024 * 1024;

/// Whether the sources of a segment may be served.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum State {
    /// Stored, waiting for a review.
    Pending,
    /// Not served any more, erased by the next rewrite of its segment.
    Removed,
    /// Accepted by the review with this number.
    Verified(u32),
}

impl State {
    pub(crate) fn code(self) -> u32 {
        match self {
            Self::Pending => 0,
            Self::Removed => 1,
            Self::Verified(review) => review.saturating_add(2),
        }
    }

    pub(crate) fn from_code(code: u32) -> Self {
        match code {
            0 => Self::Pending,
            1 => Self::Removed,
            review => Self::Verified(review - 2),
        }
    }
}

/// States of the parts of one segment.
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Trust {
    Uniform(State),
    /// One little-endian state code per part, in a container of its own.
    Mixed(ContainerKey),
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SegmentEntry {
    pub info: SegmentInfo,
    pub trust: Trust,
}

impl SegmentEntry {
    /// Names of the files that belong to this segment.
    pub(crate) fn files(&self) -> impl Iterator<Item = String> {
        let trust = match &self.trust {
            Trust::Uniform(_) => None,
            Trust::Mixed(key) => Some(key.file_name()),
        };
        [Some(self.info.file.file_name()), trust]
            .into_iter()
            .flatten()
    }
}

/// An operator's decision to let sources be served.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Review {
    pub at: u64,
    pub actor: String,
    pub reason: String,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Manifest {
    schema: String,
    pub tenant: String,
    pub generation: u64,
    pub next_source: u64,
    pub reviews: Vec<Review>,
    pub segments: Vec<SegmentEntry>,
}

impl Manifest {
    pub(crate) fn empty(tenant: &str) -> Self {
        Self {
            schema: SCHEMA.into(),
            tenant: tenant.into(),
            generation: 0,
            next_source: 1,
            reviews: Vec::new(),
            segments: Vec::new(),
        }
    }

    fn decode(cipher: &EnvelopeCipher, sealed: &[u8]) -> Result<Self, CorpusError> {
        let plain = cipher.open(ARTIFACT, sealed, MAX_MANIFEST)?;
        let manifest: Self = serde_json::from_slice(&plain)
            .map_err(|_| CorpusError::damaged("the manifest has an unknown format"))?;
        let ordered = manifest
            .segments
            .windows(2)
            .all(|pair| pair[0].info.last < pair[1].info.first)
            && manifest
                .segments
                .iter()
                .all(|segment| segment.info.first <= segment.info.last && segment.info.parts > 0);
        if manifest.schema != SCHEMA || manifest.tenant != cipher.tenant().as_str() || !ordered {
            return Err(CorpusError::damaged("the manifest is inconsistent"));
        }
        Ok(manifest)
    }

    /// Read the current manifest, or its copy when the current one is damaged.
    /// The flag tells which.
    pub(crate) fn load(root: &Path, cipher: &EnvelopeCipher) -> Result<(Self, bool), CorpusError> {
        let first = read(&root.join(MANIFEST)).and_then(|sealed| Self::decode(cipher, &sealed));
        match first {
            Ok(manifest) => Ok((manifest, false)),
            Err(error) => read(&root.join(MANIFEST_COPY))
                .and_then(|sealed| Self::decode(cipher, &sealed))
                .map(|manifest| (manifest, true))
                // The copy is a second chance; the first error tells the cause.
                .map_err(|_| error),
        }
    }

    /// The copy, if it can be read.
    pub(crate) fn load_copy(root: &Path, cipher: &EnvelopeCipher) -> Option<Self> {
        read(&root.join(MANIFEST_COPY))
            .and_then(|sealed| Self::decode(cipher, &sealed))
            .ok()
    }

    /// Publish this manifest. Every file it names must be durable already.
    pub(crate) fn publish(&self, root: &Path, cipher: &EnvelopeCipher) -> Result<(), CorpusError> {
        let mut plain = Zeroizing::new(Vec::with_capacity(1024 * (1 + self.segments.len())));
        serde_json::to_writer(&mut *plain, self)
            .map_err(|_| CorpusError::damaged("the manifest cannot be encoded"))?;
        let sealed = cipher.seal(ARTIFACT, &plain, MAX_MANIFEST)?;
        for name in [MANIFEST, MANIFEST_COPY] {
            replace(root, name, &sealed)?;
        }
        Ok(())
    }

    /// Whether both files are sealed with the active key.
    pub(crate) fn uses_active_key(
        root: &Path,
        cipher: &EnvelopeCipher,
    ) -> Result<bool, CorpusError> {
        for name in [MANIFEST, MANIFEST_COPY] {
            if !cipher.uses_active_key(&read(&root.join(name))?, MAX_MANIFEST)? {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

/// What tells two versions of the manifest file apart without reading them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Version {
    inode: u64,
    length: u64,
    modified: SystemTime,
}

impl Version {
    pub(crate) fn of(root: &Path) -> Option<Self> {
        let metadata = fs::metadata(root.join(MANIFEST)).ok()?;
        #[cfg(unix)]
        let inode = std::os::unix::fs::MetadataExt::ino(&metadata);
        #[cfg(not(unix))]
        let inode = 0;
        Some(Self {
            inode,
            length: metadata.len(),
            modified: metadata.modified().ok()?,
        })
    }
}

fn read(path: &Path) -> Result<Vec<u8>, CorpusError> {
    let limit = EnvelopeCipher::encoded_limit(MAX_MANIFEST)? as u64;
    let file = File::open(path).map_err(|error| CorpusError::io(path, error))?;
    let mut sealed = Vec::new();
    file.take(limit + 1)
        .read_to_end(&mut sealed)
        .map_err(|error| CorpusError::io(path, error))?;
    Ok(sealed)
}

fn replace(root: &Path, name: &str, bytes: &[u8]) -> Result<(), CorpusError> {
    let temporary = root.join(TEMPORARY);
    match fs::remove_file(&temporary) {
        Err(error) if error.kind() != ErrorKind::NotFound => {
            return Err(CorpusError::io(&temporary, error))
        }
        _ => {}
    }
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options
        .open(&temporary)
        .and_then(|mut file| file.write_all(bytes).and_then(|()| file.sync_all()))
        .map_err(|error| CorpusError::io(&temporary, error))?;
    let path = root.join(name);
    fs::rename(&temporary, &path).map_err(|error| CorpusError::io(&path, error))?;
    sync_directory(root)
}

pub(crate) fn sync_directory(path: &Path) -> Result<(), CorpusError> {
    #[cfg(unix)]
    File::open(path)
        .and_then(|directory| directory.sync_all())
        .map_err(|error| CorpusError::io(path, error))?;
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

//! An immutable encrypted file, written once and read in pages.
//!
//! Each file has its own random key, kept in the sealed manifest, so a page
//! number is a safe nonce. A page is authenticated together with its file and
//! its number: pages cannot be altered, reordered or moved between files. The
//! plaintext length is in the manifest, so a truncated file is noticed too.

use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::CorpusError;

/// Plaintext bytes per page.
pub(crate) const PAGE: usize = 16 * 1024;
const TAG: usize = 16;
const SEALED: usize = PAGE + TAG;
/// Pages encrypted between two writes to the file.
const PAGES_PER_WRITE: usize = 16;
const DOMAIN: &[u8] = b"ccos-enterprise-corpus-page/v1";

/// Random file name and key of one container.
#[derive(Clone)]
pub(crate) struct ContainerKey {
    id: [u8; 16],
    key: Zeroizing<[u8; 32]>,
}

impl ContainerKey {
    pub(crate) fn random() -> Result<Self, CorpusError> {
        let mut id = [0; 16];
        let mut key = Zeroizing::new([0; 32]);
        OsRng
            .try_fill_bytes(&mut id)
            .and_then(|()| OsRng.try_fill_bytes(key.as_mut()))
            .map_err(|_| CorpusError::Entropy)?;
        Ok(Self { id, key })
    }

    pub(crate) fn file_name(&self) -> String {
        format!("{}.ccs", hex(&self.id))
    }

    fn cipher(&self) -> Result<XChaCha20Poly1305, CorpusError> {
        XChaCha20Poly1305::new_from_slice(self.key.as_ref()).map_err(|_| CorpusError::Entropy)
    }

    fn page_context(&self, page: u64) -> (XNonce, Vec<u8>) {
        let mut nonce = XNonce::default();
        nonce[..8].copy_from_slice(&page.to_le_bytes());
        let mut context = Vec::with_capacity(DOMAIN.len() + 24);
        context.extend_from_slice(DOMAIN);
        context.extend_from_slice(&self.id);
        context.extend_from_slice(&page.to_le_bytes());
        (nonce, context)
    }
}

/// Stored in the sealed manifest only.
#[derive(Serialize, Deserialize)]
struct EncodedKey {
    id: String,
    key: String,
}

impl Drop for EncodedKey {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

impl Serialize for ContainerKey {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        EncodedKey {
            id: hex(&self.id),
            key: hex(self.key.as_ref()),
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for ContainerKey {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let encoded = EncodedKey::deserialize(deserializer)?;
        let invalid = || serde::de::Error::custom("invalid container key");
        let mut key = Zeroizing::new([0; 32]);
        let mut id = [0; 16];
        unhex(&encoded.id, &mut id).ok_or_else(invalid)?;
        unhex(&encoded.key, key.as_mut()).ok_or_else(invalid)?;
        Ok(Self { id, key })
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn unhex(text: &str, out: &mut [u8]) -> Option<()> {
    let digits = text.as_bytes();
    if digits.len() != out.len() * 2 {
        return None;
    }
    for (byte, pair) in out.iter_mut().zip(digits.chunks_exact(2)) {
        let high = char::from(pair[0]).to_digit(16)?;
        let low = char::from(pair[1]).to_digit(16)?;
        *byte = (high * 16 + low) as u8;
    }
    Some(())
}

/// Appends plaintext to a new container.
pub(crate) struct ContainerWriter {
    path: PathBuf,
    file: File,
    key: ContainerKey,
    cipher: XChaCha20Poly1305,
    page: u64,
    plain: Vec<u8>,
    sealed: Vec<u8>,
    length: u64,
}

impl ContainerWriter {
    pub(crate) fn create(directory: &Path) -> Result<Self, CorpusError> {
        let key = ContainerKey::random()?;
        let path = directory.join(key.file_name());
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let file = options
            .open(&path)
            .map_err(|error| CorpusError::io(&path, error))?;
        Ok(Self {
            cipher: key.cipher()?,
            path,
            file,
            key,
            page: 0,
            plain: Vec::with_capacity(PAGE),
            sealed: Vec::with_capacity(SEALED * PAGES_PER_WRITE),
            length: 0,
        })
    }

    /// Plaintext bytes written so far.
    pub(crate) fn position(&self) -> u64 {
        self.length
    }

    pub(crate) fn write(&mut self, mut bytes: &[u8]) -> Result<(), CorpusError> {
        self.length += bytes.len() as u64;
        while !bytes.is_empty() {
            let taken = bytes.len().min(PAGE - self.plain.len());
            self.plain.extend_from_slice(&bytes[..taken]);
            bytes = &bytes[taken..];
            if self.plain.len() == PAGE {
                self.seal_page()?;
            }
        }
        Ok(())
    }

    fn seal_page(&mut self) -> Result<(), CorpusError> {
        let (nonce, context) = self.key.page_context(self.page);
        let sealed = self
            .cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: &self.plain,
                    aad: &context,
                },
            )
            .map_err(|_| CorpusError::damaged("a page cannot be encrypted"))?;
        self.sealed.extend_from_slice(&sealed);
        self.page += 1;
        self.plain.clear();
        if self.sealed.len() >= SEALED * PAGES_PER_WRITE {
            self.flush()?;
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<(), CorpusError> {
        self.file
            .write_all(&self.sealed)
            .map_err(|error| CorpusError::io(&self.path, error))?;
        self.sealed.clear();
        Ok(())
    }

    /// Make the content durable. The caller synchronizes the directory.
    pub(crate) fn finish(mut self) -> Result<(ContainerKey, u64), CorpusError> {
        if !self.plain.is_empty() {
            self.seal_page()?;
        }
        self.flush()?;
        self.file
            .sync_all()
            .map_err(|error| CorpusError::io(&self.path, error))?;
        Ok((self.key, self.length))
    }
}

/// Random access to a finished container.
pub(crate) struct ContainerReader {
    path: PathBuf,
    file: File,
    key: ContainerKey,
    cipher: XChaCha20Poly1305,
    length: u64,
}

impl ContainerReader {
    pub(crate) fn open(
        directory: &Path,
        key: &ContainerKey,
        length: u64,
    ) -> Result<Self, CorpusError> {
        let path = directory.join(key.file_name());
        let file = File::open(&path).map_err(|error| CorpusError::io(&path, error))?;
        Ok(Self {
            path,
            file,
            key: key.clone(),
            cipher: key.cipher()?,
            length,
        })
    }

    pub(crate) fn pages(&self) -> u64 {
        self.length.div_ceil(PAGE as u64)
    }

    /// Whether the file is exactly as long as its content requires.
    pub(crate) fn has_exact_size(&self) -> Result<bool, CorpusError> {
        let size = self
            .file
            .metadata()
            .map_err(|error| CorpusError::io(&self.path, error))?
            .len();
        Ok(size == self.length + self.pages() * TAG as u64)
    }

    /// Identifies a page of this file in a shared cache.
    pub(crate) fn page_key(&self, page: u64) -> (u128, u64) {
        (u128::from_le_bytes(self.key.id), page)
    }

    fn page_length(&self, page: u64) -> usize {
        (self.length - page * PAGE as u64).min(PAGE as u64) as usize
    }

    /// Read and authenticate `count` consecutive pages.
    pub(crate) fn read_pages(
        &mut self,
        first: u64,
        count: u64,
        mut each: impl FnMut(u64, Vec<u8>),
    ) -> Result<(), CorpusError> {
        if count == 0 {
            return Ok(());
        }
        let last = first
            .checked_add(count - 1)
            .filter(|last| *last < self.pages())
            .ok_or_else(|| CorpusError::damaged("a page is outside its file"))?;
        let sealed_length = (count as usize - 1) * SEALED + self.page_length(last) + TAG;
        let mut sealed = vec![0; sealed_length];
        self.file
            .seek(SeekFrom::Start(first * SEALED as u64))
            .and_then(|_| self.file.read_exact(&mut sealed))
            .map_err(|error| {
                if error.kind() == std::io::ErrorKind::UnexpectedEof {
                    CorpusError::damaged("a corpus file is shorter than recorded")
                } else {
                    CorpusError::io(&self.path, error)
                }
            })?;
        for (page, sealed) in (first..).zip(sealed.chunks(SEALED)) {
            let (nonce, context) = self.key.page_context(page);
            let plain = self
                .cipher
                .decrypt(
                    &nonce,
                    Payload {
                        msg: sealed,
                        aad: &context,
                    },
                )
                .map_err(|_| CorpusError::damaged("a corpus page failed authentication"))?;
            each(page, plain);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn directory(name: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!("ccos-corpus-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir(&path).unwrap();
        path
    }

    fn read_all(directory: &Path, key: &ContainerKey, length: u64) -> Result<Vec<u8>, CorpusError> {
        let mut reader = ContainerReader::open(directory, key, length)?;
        let mut content = Vec::new();
        for page in 0..reader.pages() {
            reader.read_pages(page, 1, |_, plain| content.extend(plain))?;
        }
        Ok(content)
    }

    #[test]
    fn content_round_trips_and_never_appears_on_disk() {
        let directory = directory("container");
        for length in [0, 1, PAGE, PAGE + 1, PAGE * 40 + 7] {
            let content: Vec<u8> = (0..length).map(|i| b'a' + (i % 23) as u8).collect();
            let mut writer = ContainerWriter::create(&directory).unwrap();
            for part in content.chunks(5000) {
                writer.write(part).unwrap();
            }
            let (key, stored) = writer.finish().unwrap();
            assert_eq!(stored, length as u64);
            assert_eq!(read_all(&directory, &key, stored).unwrap(), content);
            let mut together = Vec::new();
            let mut reader = ContainerReader::open(&directory, &key, stored).unwrap();
            assert!(reader.has_exact_size().unwrap());
            let pages = reader.pages();
            reader
                .read_pages(0, pages, |_, plain| together.extend(plain))
                .unwrap();
            assert_eq!(together, content);
            assert!(reader.read_pages(pages, 1, |_, _| ()).is_err());
            let raw = std::fs::read(directory.join(key.file_name())).unwrap();
            if length > 100 {
                assert!(memchr::memmem::find(&raw, b"abcdefgh").is_none());
            }
            // The key survives its encoding.
            let encoded = serde_json::to_string(&key).unwrap();
            let decoded: ContainerKey = serde_json::from_str(&encoded).unwrap();
            assert_eq!(read_all(&directory, &decoded, stored).unwrap(), content);
        }
        std::fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn altered_swapped_truncated_or_foreign_pages_are_refused() {
        let directory = directory("container-tamper");
        let mut keys = Vec::new();
        for fill in [1u8, 2] {
            let mut writer = ContainerWriter::create(&directory).unwrap();
            writer.write(&vec![fill; PAGE * 3]).unwrap();
            keys.push(writer.finish().unwrap());
        }
        let (key, length) = keys[0].clone();
        let path = directory.join(key.file_name());
        let original = std::fs::read(&path).unwrap();
        assert!(read_all(&directory, &key, length).is_ok());

        let mut flipped = original.clone();
        flipped[SEALED + 5] ^= 1;
        let mut swapped = original.clone();
        swapped.copy_within(SEALED..2 * SEALED, 0);
        let truncated = original[..SEALED * 2].to_vec();
        let foreign = std::fs::read(directory.join(keys[1].0.file_name())).unwrap();
        for bad in [flipped, swapped, truncated, foreign] {
            std::fs::write(&path, bad).unwrap();
            assert!(matches!(
                read_all(&directory, &key, length),
                Err(CorpusError::Damaged(_))
            ));
        }
        std::fs::write(&path, &original).unwrap();
        assert!(read_all(&directory, &key, length - 1).is_err());
        assert!(read_all(&directory, &key, length).is_ok());
        std::fs::remove_dir_all(&directory).unwrap();
    }
}

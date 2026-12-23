//! Verified backups of a whole home, and their restoration into a new one.
//!
//! The signing key is never part of a backup: a restored home receives a new
//! one. Every segment is authenticated by the manifest of
//! `ccos-enterprise-backup`; one extra segment, the index, maps opaque segment
//! names back to relative paths.

use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path};

use ccos_enterprise_backup::{
    create_backup, manifest_digest_v2, BackupTarget, FsBackupTarget, Segment, StoredBackup,
    BACKUP_SCHEMA,
};
use serde::{Deserialize, Serialize};

use crate::args::Args;
use crate::home::{
    create_layout, now, private_dir, seed_path, sync_dir, write_new, Config, Home, CONFIG_FILE,
    JOURNAL_FILE, PROVIDER_DIR, STATE_DIR,
};
use crate::identity::new_seed;

const INDEX_SCHEMA: &str = "ccos-enterprise-home-backup/v1";
const INDEX_SEGMENT: &str = "index";
const MAX_DEPTH: usize = 32;

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Index {
    schema: String,
    /// `files[n]` is stored in the segment named by [`segment_name`].
    files: Vec<String>,
}

fn segment_name(position: usize) -> String {
    format!("file-{position:08}")
}

fn collect(
    root: &Path,
    relative: &Path,
    depth: usize,
    files: &mut Vec<String>,
) -> Result<(), String> {
    let path = root.join(relative);
    let failed = |error| format!("cannot read {}: {error}", path.display());
    let metadata = fs::symlink_metadata(&path).map_err(failed)?;
    if metadata.is_dir() {
        if depth > MAX_DEPTH {
            return Err(format!("{} is nested too deeply", path.display()));
        }
        let mut names = fs::read_dir(&path)
            .map_err(failed)?
            .map(|entry| entry.map(|entry| entry.file_name()))
            .collect::<Result<Vec<_>, _>>()
            .map_err(failed)?;
        names.sort();
        for name in names {
            collect(root, &relative.join(name), depth + 1, files)?;
        }
        Ok(())
    } else if metadata.is_file() {
        let name = relative
            .to_str()
            .ok_or_else(|| format!("{} is not valid UTF-8", path.display()))?;
        files.push(name.to_owned());
        Ok(())
    } else {
        Err(format!(
            "{} is neither a file nor a directory; refusing an incomplete backup",
            path.display()
        ))
    }
}

pub fn backup(args: &Args) -> Result<(), String> {
    args.no_positional()?;
    let destination = Path::new(args.required("to")?);
    let home = Home::open(&args.home()?)?;
    if !destination.exists() {
        private_dir(destination, true)?;
    }
    let destination = fs::canonicalize(destination)
        .map_err(|error| format!("cannot open {}: {error}", destination.display()))?;
    if destination.starts_with(&home.root) {
        return Err("the backup directory must be outside the home".into());
    }
    // Refuse to archive a damaged store as if it were a good one. The store is
    // closed again before its files are read; the home lock is still held.
    drop(home.open_provider()?);

    let mut files = vec![CONFIG_FILE.to_owned()];
    if home.root.join(JOURNAL_FILE).exists() {
        files.push(JOURNAL_FILE.to_owned());
    }
    for directory in [PROVIDER_DIR, STATE_DIR] {
        collect(&home.root, Path::new(directory), 0, &mut files)?;
    }
    let mut segments = Vec::with_capacity(files.len() + 1);
    for (position, file) in files.iter().enumerate() {
        let path = home.root.join(file);
        segments.push(Segment {
            name: segment_name(position),
            bytes: fs::read(&path)
                .map_err(|error| format!("cannot read {}: {error}", path.display()))?,
        });
    }
    let index = Index {
        schema: INDEX_SCHEMA.into(),
        files,
    };
    segments.push(Segment {
        name: INDEX_SEGMENT.into(),
        bytes: serde_json::to_vec(&index)
            .map_err(|error| format!("cannot encode the backup index: {error}"))?,
    });
    let target = FsBackupTarget::new(&destination);
    let manifest = create_backup(&target, &home.config.tenant, &segments, now()?)
        .map_err(|error| format!("backup failed: {error}"))?;
    println!(
        "Backup verified: {} files, digest {}\n  {}",
        index.files.len(),
        manifest.digest,
        destination.display()
    );
    println!("It holds your documents and audit trail in clear text: store it accordingly.");
    Ok(())
}

/// Read the current backup generation and check every byte before using any.
fn load(from: &Path, tenant: &str) -> Result<(StoredBackup, Index), String> {
    let stored = FsBackupTarget::new(from)
        .read_backup(tenant)
        .map_err(|error| format!("cannot read the backup: {error}"))?
        .ok_or_else(|| format!("{} holds no backup of {tenant:?}", from.display()))?;
    check(&stored, tenant)?;
    let index = stored
        .segments
        .iter()
        .find(|segment| segment.name == INDEX_SEGMENT)
        .ok_or("the backup has no index; it was not made by this command")?;
    let index: Index = serde_json::from_slice(&index.bytes)
        .map_err(|error| format!("invalid backup index: {error}"))?;
    if index.schema != INDEX_SCHEMA {
        return Err(format!("unsupported backup index {:?}", index.schema));
    }
    if index.files.len() + 1 != stored.segments.len() {
        return Err("the backup index does not match its content".into());
    }
    let mut seen = BTreeSet::new();
    for file in &index.files {
        let path = Path::new(file);
        let plain = path
            .components()
            .all(|component| matches!(component, Component::Normal(_)));
        let expected = file == CONFIG_FILE
            || file == JOURNAL_FILE
            || path.starts_with(PROVIDER_DIR)
            || path.starts_with(STATE_DIR);
        if !plain || !expected || !seen.insert(file) {
            return Err(format!("the backup names an unexpected file {file:?}"));
        }
    }
    Ok((stored, index))
}

fn check(stored: &StoredBackup, tenant: &str) -> Result<(), String> {
    stored.manifest.restorable_by(BACKUP_SCHEMA)?;
    let names: BTreeSet<_> = stored.segments.iter().map(|s| &s.name).collect();
    if stored.manifest.tenant != tenant
        || stored.manifest.schema_version != BACKUP_SCHEMA
        || stored.manifest.segments as usize != stored.segments.len()
        || names.len() != stored.segments.len()
        || stored.manifest.digest != manifest_digest_v2(&stored.segments)
    {
        return Err("the backup is damaged or belongs to another tenant".into());
    }
    Ok(())
}

pub fn verify(args: &Args) -> Result<(), String> {
    args.no_positional()?;
    let (stored, index) = load(Path::new(args.required("from")?), args.required("tenant")?)?;
    println!(
        "Backup intact: {} files, created at unix time {}, digest {}",
        index.files.len(),
        stored.manifest.created_unix,
        stored.manifest.digest
    );
    Ok(())
}

pub fn restore(args: &Args) -> Result<(), String> {
    args.no_positional()?;
    let root = args.home()?;
    let tenant = args.required("tenant")?;
    let (stored, index) = load(Path::new(args.required("from")?), tenant)?;
    let bytes_of = |position: usize| {
        let name = segment_name(position);
        stored
            .segments
            .iter()
            .find(|segment| segment.name == name)
            .map(|segment| segment.bytes.as_slice())
            .ok_or_else(|| format!("the backup lacks segment {name}"))
    };
    let config_position = index
        .files
        .iter()
        .position(|file| file == CONFIG_FILE)
        .ok_or("the backup has no configuration")?;
    let mut config = Config::decode(bytes_of(config_position)?)?;
    if config.tenant != tenant {
        return Err("the backup configuration names another tenant".into());
    }

    let root = create_layout(&root)?;
    for (position, file) in index.files.iter().enumerate() {
        if position == config_position {
            continue;
        }
        let path = root.join(file);
        if let Some(parent) = path.parent() {
            private_dir(parent, true)?;
        }
        write_new(&path, bytes_of(position)?)?;
    }
    for directory in [STATE_DIR, PROVIDER_DIR] {
        sync_dir(&root.join(directory))?;
    }
    let (seed, issuer_kid) = new_seed();
    config.issuer_kid = issuer_kid;
    write_new(&seed_path(&root), seed.as_bytes())?;
    // Written last: without it the directory is not a home, so an interrupted
    // restore can never be mistaken for a complete one.
    write_new(&root.join(CONFIG_FILE), &config.encode()?)?;
    sync_dir(&root)?;

    let home = Home::open(&root)?;
    drop(home.open_provider()?);
    crate::bridge::probe(&home)?;
    home.journal(
        "restore",
        "completed",
        serde_json::json!({"backup_digest": stored.manifest.digest}),
    )?;
    println!("Restored into {} with a new signing key.", root.display());
    println!("Anything purged after this backup was made is present again: purge it again.");
    Ok(())
}

/// Bytes used by a directory tree, for the operator's disk planning.
pub fn disk_usage(path: &Path) -> Result<u64, String> {
    let mut files = Vec::new();
    collect(path, Path::new(""), 0, &mut files)?;
    files
        .iter()
        .map(|file| {
            fs::metadata(path.join(file))
                .map(|metadata| metadata.size())
                .map_err(|error| format!("cannot read {file}: {error}"))
        })
        .sum()
}

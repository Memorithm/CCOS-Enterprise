//! Encrypted, incremental backups of a home, and their restoration.
//!
//! ```text
//! DEST/objects/SHA256        content, named by its own digest
//! DEST/backups/NNNNNNNN.json one backup: its date, its index and its objects
//! ```
//!
//! Corpus segments never change and are encrypted already: they are copied as
//! they are, once. Everything else is sealed again with the key file. A backup
//! can therefore be checked without any key, holds no readable name or text,
//! and costs only what changed since the previous one. The key file itself is
//! never part of it.
//!
//! The file that describes a backup is written last, so an interrupted backup
//! does not exist.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Component, Path, PathBuf};

use ccos_enterprise_envelope::EnvelopeCipher;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};

use crate::args::Args;
use crate::home::{
    hex, now, open_key_file, private_dir, remove, replace, sync_dir, write_new, Config, Home,
    Layout, CONFIG_FILE, CORPUS_DIR, JOURNAL_FILE, KEYS_FILE, PROVIDER_DIR, STATE_DIR,
};
use crate::identity::{random_hex, Secrets};
use crate::operate::chosen_key_file;

const SCHEMA: &str = "ccos-enterprise-home-backup/v2";
const OBJECTS: &str = "objects";
const BACKUPS: &str = "backups";
const LOCK: &str = "backup.lock";
const INDEX_ARTIFACT: &str = "backup/index";
const PART_ARTIFACT: &str = "backup/part";
/// Content sealed at once.
const PART_BYTES: usize = 8 * 1024 * 1024;
const MAX_INDEX: usize = 64 * 1024 * 1024;
const MAX_DEPTH: usize = 32;

/// What anyone who holds the backup can see.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Backup {
    schema: String,
    tenant: String,
    number: u64,
    created_unix: u64,
    /// The object that holds the sealed [`Index`].
    index: String,
    /// Every object of this backup, with its size.
    objects: BTreeMap<String, u64>,
}

/// What only the key file reveals. It names every object, so an exchanged one
/// is noticed.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Index {
    schema: String,
    number: u64,
    files: Vec<StoredFile>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredFile {
    path: String,
    objects: Vec<String>,
    /// Whether the objects were sealed for this backup, or copied as they are.
    sealed: bool,
}

/// A backup directory, owned by one command.
struct Store {
    root: PathBuf,
    _lock: File,
}

impl Store {
    fn open(root: &Path) -> Result<Self, String> {
        let root = fs::canonicalize(root)
            .map_err(|error| format!("cannot open {}: {error}", root.display()))?;
        let path = root.join(LOCK);
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .mode(0o600)
            .open(&path)
            .map_err(|error| format!("cannot open {}: {error}", path.display()))?;
        lock.try_lock()
            .map_err(|_| format!("another command uses the backups in {}", root.display()))?;
        for name in [OBJECTS, BACKUPS] {
            private_dir(&root.join(name), true)?;
        }
        Ok(Self { root, _lock: lock })
    }

    fn numbers(&self) -> Result<Vec<u64>, String> {
        numbers(&self.root)
    }

    /// Store what `source` yields under its digest. `Ok` only when it is durable.
    fn put(&self, source: impl Read, label: &str) -> Result<(String, u64), String> {
        let directory = self.root.join(OBJECTS);
        let staged = directory.join(format!("incoming-{}", random_hex(8)));
        let failed = |error| format!("cannot store {label}: {error}");
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&staged)
            .map_err(failed)?;
        let (name, bytes) = copy(source, &mut file).map_err(failed)?;
        file.sync_all().map_err(failed)?;
        fs::rename(&staged, directory.join(&name)).map_err(failed)?;
        Ok((name, bytes))
    }

    /// Remove what no backup names, including the rest of an interrupted one.
    fn collect_garbage(&self) -> Result<(), String> {
        let mut named = BTreeSet::new();
        for number in self.numbers()? {
            named.extend(read_backup(&self.root, number)?.objects.into_keys());
        }
        let directory = self.root.join(OBJECTS);
        let failed = |error| format!("cannot read {}: {error}", directory.display());
        for entry in fs::read_dir(&directory).map_err(failed)? {
            let name = entry.map_err(failed)?.file_name();
            let ours = name.to_str().is_some_and(|name| {
                !named.contains(name) && (is_digest(name) || name.starts_with("incoming-"))
            });
            if ours {
                remove(&directory.join(name))?;
            }
        }
        Ok(())
    }
}

/// Copy everything, and return its digest and length.
fn copy(mut source: impl Read, sink: &mut impl Write) -> std::io::Result<(String, u64)> {
    let (mut hash, mut bytes) = (Sha256::new(), 0);
    let mut buffer = vec![0; 1024 * 1024];
    loop {
        let count = source.read(&mut buffer)?;
        if count == 0 {
            return Ok((hex(&hash.finalize()), bytes));
        }
        hash.update(&buffer[..count]);
        sink.write_all(&buffer[..count])?;
        bytes += count as u64;
    }
}

fn is_digest(name: &str) -> bool {
    name.len() == 64 && name.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn backup_path(root: &Path, number: u64) -> PathBuf {
    root.join(BACKUPS).join(format!("{number:08}.json"))
}

/// Numbers of the complete backups, oldest first.
fn numbers(root: &Path) -> Result<Vec<u64>, String> {
    let directory = root.join(BACKUPS);
    let failed = |error| format!("{} holds no backup ({error})", root.display());
    let mut numbers = Vec::new();
    for entry in fs::read_dir(&directory).map_err(failed)? {
        let name = entry.map_err(failed)?.file_name();
        let number: Option<u64> = name
            .to_str()
            .and_then(|name| name.strip_suffix(".json"))
            .and_then(|number| number.parse().ok());
        numbers.extend(number);
    }
    numbers.sort_unstable();
    Ok(numbers)
}

fn read_backup(root: &Path, number: u64) -> Result<Backup, String> {
    let path = backup_path(root, number);
    let bytes =
        fs::read(&path).map_err(|error| format!("cannot read {}: {error}", path.display()))?;
    let backup: Backup = serde_json::from_slice(&bytes)
        .map_err(|error| format!("{} is damaged: {error}", path.display()))?;
    let names = backup.objects.keys().all(|name| is_digest(name));
    if backup.schema != SCHEMA
        || backup.number != number
        || !names
        || !backup.objects.contains_key(&backup.index)
    {
        return Err(format!("{} is not a supported backup", path.display()));
    }
    Ok(backup)
}

/// The backup the operator asked for, or the newest one.
fn chosen(args: &Args, root: &Path) -> Result<Backup, String> {
    let number = match args.get("number") {
        Some(_) => args.number("number", 1)?,
        None => *numbers(root)?
            .last()
            .ok_or_else(|| format!("{} holds no complete backup", root.display()))?,
    };
    read_backup(root, number)
}

/// Read one object, checking its size and digest, into `sink`.
fn read_object(
    root: &Path,
    backup: &Backup,
    name: &str,
    sink: &mut impl Write,
) -> Result<(), String> {
    let expected = backup
        .objects
        .get(name)
        .ok_or("the backup index names an unknown object")?;
    let path = root.join(OBJECTS).join(name);
    let (digest, bytes) = File::open(&path)
        .and_then(|file| copy(file, sink))
        .map_err(|error| format!("cannot copy {}: {error}", path.display()))?;
    if bytes != *expected || digest != name {
        return Err(format!("the backup is damaged: {}", path.display()));
    }
    Ok(())
}

/// Paths of the files below `relative`, in order.
fn collect(
    root: &Path,
    relative: &Path,
    depth: usize,
    files: &mut Vec<PathBuf>,
) -> Result<(), String> {
    let path = root.join(relative);
    let failed = |error| format!("cannot read {}: {error}", path.display());
    let metadata = fs::symlink_metadata(&path).map_err(failed)?;
    if metadata.is_file() {
        files.push(relative.to_owned());
        return Ok(());
    }
    if !metadata.is_dir() || depth > MAX_DEPTH {
        return Err(format!(
            "{} is not a plain file or directory; refusing an incomplete backup",
            path.display()
        ));
    }
    let mut names = fs::read_dir(&path)
        .map_err(failed)?
        .map(|entry| entry.map(|entry| entry.file_name()))
        .collect::<Result<Vec<_>, _>>()
        .map_err(failed)?;
    names.sort();
    names
        .into_iter()
        .try_for_each(|name| collect(root, &relative.join(name), depth + 1, files))
}

struct Archiver<'a> {
    home: &'a Home,
    store: &'a Store,
    files: Vec<StoredFile>,
    objects: BTreeMap<String, u64>,
}

impl Archiver<'_> {
    fn add(&mut self, relative: &Path, sealed: bool) -> Result<(), String> {
        let name = relative
            .to_str()
            .ok_or_else(|| format!("{} is not valid UTF-8", relative.display()))?;
        let path = self.home.root.join(relative);
        let mut file = File::open(&path)
            .map_err(|error| format!("cannot read {}: {error}", path.display()))?;
        let mut stored = StoredFile {
            path: name.to_owned(),
            objects: Vec::new(),
            sealed,
        };
        if sealed {
            loop {
                let mut part = Vec::new();
                Read::by_ref(&mut file)
                    .take(PART_BYTES as u64)
                    .read_to_end(&mut part)
                    .map_err(|error| format!("cannot read {}: {error}", path.display()))?;
                if part.is_empty() {
                    break;
                }
                let part = seal(&self.home.cipher, PART_ARTIFACT, &part, PART_BYTES)?;
                stored.objects.push(self.put(&part[..], name)?);
            }
        } else {
            let (digest, bytes) = copy(file, &mut std::io::sink())
                .map_err(|error| format!("cannot read {}: {error}", path.display()))?;
            let object = self.store.root.join(OBJECTS).join(&digest);
            if fs::metadata(&object).is_ok_and(|known| known.len() == bytes) {
                // Copied by an earlier backup; its content is checked at the end.
                self.objects.insert(digest.clone(), bytes);
                stored.objects.push(digest);
            } else {
                let file = File::open(&path)
                    .map_err(|error| format!("cannot read {}: {error}", path.display()))?;
                stored.objects.push(self.put(file, name)?);
            }
        }
        self.files.push(stored);
        Ok(())
    }

    fn put(&mut self, source: impl Read, label: &str) -> Result<String, String> {
        let (name, bytes) = self.store.put(source, label)?;
        self.objects.insert(name.clone(), bytes);
        Ok(name)
    }
}

fn seal(
    cipher: &EnvelopeCipher,
    artifact: &str,
    plain: &[u8],
    limit: usize,
) -> Result<Vec<u8>, String> {
    cipher
        .seal(artifact, plain, limit)
        .map_err(|error| format!("cannot encrypt the backup: {error}"))
}

pub fn backup(args: &Args) -> Result<(), String> {
    args.no_positional()?;
    let keep = args
        .get("keep")
        .map(|_| args.number("keep", 1))
        .transpose()?;
    let destination = Path::new(args.required("to")?);
    let home = Home::open(&args.home()?)?;
    if !destination.exists() {
        private_dir(destination, true)?;
    }
    let store = Store::open(destination)?;
    if store.root.starts_with(&home.root) {
        return Err("the backup directory must be outside the home".into());
    }
    let mut existing = store.numbers()?;
    for number in &existing {
        if read_backup(&store.root, *number)?.tenant != home.config.tenant {
            return Err("this directory holds the backups of another tenant".into());
        }
    }
    store.collect_garbage()?;

    // Nobody changes the documents while their files are copied.
    let writer = home.corpus_writer()?;
    let mut archiver = Archiver {
        home: &home,
        store: &store,
        files: Vec::new(),
        objects: BTreeMap::new(),
    };
    for file in writer.files() {
        archiver.add(&Path::new(CORPUS_DIR).join(file), false)?;
    }
    drop(writer);
    let mut files = vec![CONFIG_FILE.into(), KEYS_FILE.into()];
    if home.root.join(JOURNAL_FILE).exists() {
        files.push(JOURNAL_FILE.into());
    }
    {
        // A connected client waits here, between two requests, for a moment.
        let _at_rest = home.activity()?;
        for directory in [PROVIDER_DIR, STATE_DIR] {
            collect(&home.root, Path::new(directory), 0, &mut files)?;
        }
        for file in &files {
            archiver.add(file, true)?;
        }
    }

    let number = existing.last().map_or(1, |last| last + 1);
    let index = Index {
        schema: SCHEMA.into(),
        number,
        files: std::mem::take(&mut archiver.files),
    };
    let index = serde_json::to_vec(&index)
        .map_err(|error| format!("cannot encode the backup index: {error}"))?;
    let index = seal(&home.cipher, INDEX_ARTIFACT, &index, MAX_INDEX)?;
    let index = archiver.put(&index[..], "the backup index")?;
    let backup = Backup {
        schema: SCHEMA.into(),
        tenant: home.config.tenant.clone(),
        number,
        created_unix: now()?,
        index,
        objects: archiver.objects,
    };
    check(&store.root, &backup)?;
    sync_dir(&store.root.join(OBJECTS))?;
    let encoded = serde_json::to_vec_pretty(&backup)
        .map_err(|error| format!("cannot encode the backup: {error}"))?;
    replace(&backup_path(&store.root, number), &encoded)?;
    existing.push(number);

    if let Some(keep) = keep {
        let surplus = existing.len().saturating_sub(keep as usize);
        for old in &existing[..surplus] {
            remove(&backup_path(&store.root, *old))?;
        }
        sync_dir(&store.root.join(BACKUPS))?;
        store.collect_garbage()?;
        existing.drain(..surplus);
    }
    home.journal("backup", "completed", json!({ "number": number }))?;
    println!(
        "Backup {number} verified: {} object(s), {} bytes. {} backup(s) in {}",
        backup.objects.len(),
        backup.objects.values().sum::<u64>(),
        existing.len(),
        store.root.display()
    );
    println!(
        "It is encrypted. Restoring it needs the key file {}: keep a copy of that file \
         somewhere else, never beside the backups.",
        home.key_file().display()
    );
    Ok(())
}

/// Read every object of a backup again and compare it with its digest.
fn check(root: &Path, backup: &Backup) -> Result<(), String> {
    backup
        .objects
        .keys()
        .try_for_each(|name| read_object(root, backup, name, &mut std::io::sink()))
}

pub fn verify(args: &Args) -> Result<(), String> {
    args.no_positional()?;
    let root = Path::new(args.required("from")?);
    let backup = chosen(args, root)?;
    check(root, &backup)?;
    println!(
        "Backup {} of tenant {} is intact: {} object(s), {} bytes, made at unix time {}",
        backup.number,
        backup.tenant,
        backup.objects.len(),
        backup.objects.values().sum::<u64>(),
        backup.created_unix
    );
    Ok(())
}

fn open_index(root: &Path, backup: &Backup, cipher: &EnvelopeCipher) -> Result<Index, String> {
    let mut sealed = Vec::new();
    read_object(root, backup, &backup.index, &mut sealed)?;
    let plain = cipher
        .open(INDEX_ARTIFACT, &sealed, MAX_INDEX)
        .map_err(|_| "this key file does not open this backup")?;
    let index: Index =
        serde_json::from_slice(&plain).map_err(|error| format!("invalid backup index: {error}"))?;
    if index.schema != SCHEMA || index.number != backup.number {
        return Err("the backup index belongs to another backup".into());
    }
    let mut seen = BTreeSet::new();
    for file in &index.files {
        let path = Path::new(&file.path);
        let plain = path
            .components()
            .all(|component| matches!(component, Component::Normal(_)));
        let expected = [CONFIG_FILE, KEYS_FILE, JOURNAL_FILE].contains(&file.path.as_str())
            || [CORPUS_DIR, PROVIDER_DIR, STATE_DIR]
                .iter()
                .any(|directory| path.starts_with(directory));
        if !plain || !expected || !seen.insert(&file.path) {
            return Err(format!(
                "the backup names an unexpected file {:?}",
                file.path
            ));
        }
    }
    Ok(index)
}

/// Write one file of a backup to `sink`.
fn extract(
    root: &Path,
    backup: &Backup,
    cipher: &EnvelopeCipher,
    file: &StoredFile,
    sink: &mut impl Write,
) -> Result<(), String> {
    for object in &file.objects {
        if !file.sealed {
            read_object(root, backup, object, sink)?;
            continue;
        }
        let mut sealed = Vec::new();
        read_object(root, backup, object, &mut sealed)?;
        let plain = cipher
            .open(PART_ARTIFACT, &sealed, PART_BYTES)
            .map_err(|_| format!("cannot decrypt {} from the backup", file.path))?;
        sink.write_all(&plain)
            .map_err(|error| format!("cannot write {}: {error}", file.path))?;
    }
    Ok(())
}

pub fn restore(args: &Args) -> Result<(), String> {
    args.no_positional()?;
    let requested = args.home()?;
    let root = Path::new(args.required("from")?);
    let key_file = chosen_key_file(args)?
        .ok_or("a restore needs the deployment's key file: give it with --key-file")?;
    let backup = chosen(args, root)?;
    let cipher = open_key_file(&key_file, &backup.tenant)?;
    let index = open_index(root, &backup, &cipher)?;
    let small = |name: &str| -> Result<Vec<u8>, String> {
        let file = index
            .files
            .iter()
            .find(|file| file.path == name)
            .ok_or_else(|| format!("the backup has no {name}"))?;
        let mut bytes = Vec::new();
        extract(root, &backup, &cipher, file, &mut bytes)?;
        Ok(bytes)
    };
    let mut config = Config::decode(&small(CONFIG_FILE)?)?;
    if config.tenant != backup.tenant {
        return Err("the backup configuration names another tenant".into());
    }
    config.key_file = key_file;
    let mut secrets = Secrets::open(&cipher, &small(KEYS_FILE)?)?;
    // A token issued by the lost machine must not be accepted by this one.
    secrets.renew_signing_key();

    let layout = Layout::create(&requested)?;
    for file in &index.files {
        if [CONFIG_FILE, KEYS_FILE].contains(&file.path.as_str()) {
            continue;
        }
        let path = layout.root.join(&file.path);
        if let Some(parent) = path.parent() {
            private_dir(parent, true)?;
        }
        let failed = |error| format!("cannot write {}: {error}", path.display());
        let mut target = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .map_err(failed)?;
        extract(root, &backup, &cipher, file, &mut target)?;
        target.sync_all().map_err(failed)?;
    }
    write_new(&layout.root.join(KEYS_FILE), &secrets.seal(&cipher)?)?;
    write_new(&layout.root.join(CONFIG_FILE), &config.encode()?)?;
    sync_tree(&layout.root)?;
    let root = layout.finish()?;

    let home = Home::open(&root)?;
    home.corpus()?
        .verify()
        .map_err(|error| format!("the restored documents are damaged: {error}"))?;
    crate::bridge::probe(&home)?;
    home.journal("restore", "completed", json!({ "number": backup.number }))?;
    println!(
        "Backup {} restored into {} with a new signing key.",
        backup.number,
        root.display()
    );
    println!("Anything purged after this backup was made is present again: purge it again.");
    Ok(())
}

/// Make every directory entry of a tree durable.
fn sync_tree(root: &Path) -> Result<(), String> {
    let mut files = Vec::new();
    collect(root, Path::new(""), 0, &mut files)?;
    let directories: BTreeSet<_> = files.iter().flat_map(|file| file.ancestors()).collect();
    for relative in directories {
        let path = root.join(relative);
        if path.is_dir() {
            sync_dir(&path)?;
        }
    }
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
                .map(|metadata| metadata.len())
                .map_err(|error| format!("cannot read {}: {error}", file.display()))
        })
        .sum()
}

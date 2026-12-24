//! Tamper-evident journal of operator actions.
//!
//! Each line carries an HMAC of itself and of the previous line's HMAC, under a
//! key that only the holder of the key file can open. Changing, reordering or
//! removing a line in the middle is therefore detected. Removing the newest
//! lines is not: note the entry count and code that `doctor` prints elsewhere
//! when that matters.

use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::home::{hex, now};

/// An entry never comes close to this size.
const MAX_LINE: u64 = 256 * 1024;

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    seq: u64,
    at: u64,
    action: String,
    phase: String,
    detail: Value,
    mac: String,
}

impl Entry {
    fn code(&self, key: &[u8; 32], previous: &str) -> Result<String, String> {
        let text = serde_json::to_vec(&(
            previous,
            self.seq,
            self.at,
            &self.action,
            &self.phase,
            &self.detail,
        ))
        .map_err(|error| format!("cannot encode a journal entry: {error}"))?;
        Ok(hex(&hmac(key, &text)))
    }
}

/// HMAC-SHA-256 (RFC 2104) with a key of at most one block.
fn hmac(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut block = [0u8; 64];
    block[..key.len()].copy_from_slice(key);
    let pad = |byte: u8| block.map(|b| b ^ byte);
    let inner = Sha256::new()
        .chain_update(pad(0x36))
        .chain_update(message)
        .finalize();
    Sha256::new()
        .chain_update(pad(0x5c))
        .chain_update(inner)
        .finalize()
        .into()
}

/// Append one durable entry.
pub fn append(
    path: &Path,
    key: &[u8; 32],
    action: &str,
    phase: &str,
    detail: Value,
) -> Result<(), String> {
    let failed = |error| format!("cannot write {}: {error}", path.display());
    let mut file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .mode(0o600)
        .open(path)
        .map_err(failed)?;
    // Several commands may record at once. Released when the file closes.
    file.lock().map_err(failed)?;
    let length = file.metadata().map_err(failed)?.len();
    let start = length.saturating_sub(2 * MAX_LINE);
    let mut tail = Vec::new();
    file.seek(SeekFrom::Start(start)).map_err(failed)?;
    file.read_to_end(&mut tail).map_err(failed)?;
    // A line cut by an interruption was never relied upon: drop it.
    let complete = tail
        .iter()
        .rposition(|b| *b == b'\n')
        .map_or(0, |at| at + 1);
    let last = tail[..complete.saturating_sub(1)]
        .rsplit(|b| *b == b'\n')
        .next()
        .filter(|line| !line.is_empty());
    let (seq, previous) = match last {
        None if start == 0 => (1, String::new()),
        None => return Err(format!("{} is damaged", path.display())),
        Some(line) => {
            let entry: Entry = serde_json::from_slice(line)
                .map_err(|_| format!("{} is damaged at its end", path.display()))?;
            (entry.seq + 1, entry.mac)
        }
    };
    let mut entry = Entry {
        seq,
        at: now()?,
        action: action.into(),
        phase: phase.into(),
        detail,
        mac: String::new(),
    };
    entry.mac = entry.code(key, &previous)?;
    let mut line = serde_json::to_vec(&entry)
        .map_err(|error| format!("cannot encode a journal entry: {error}"))?;
    line.push(b'\n');
    if line.len() as u64 > MAX_LINE {
        return Err("a journal entry is too long".into());
    }
    let end = start + complete as u64;
    file.set_len(end)
        .and_then(|()| file.seek(SeekFrom::Start(end)))
        .and_then(|_| file.write_all(&line))
        .and_then(|()| file.sync_all())
        .map_err(failed)?;
    match path.parent() {
        Some(parent) if length == 0 => crate::home::sync_dir(parent),
        _ => Ok(()),
    }
}

/// Check every entry. Returns their number and the code of the last one.
pub fn verify(path: &Path, key: &[u8; 32]) -> Result<(u64, String), String> {
    let file = match File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok((0, String::new()));
        }
        Err(error) => return Err(format!("cannot read {}: {error}", path.display())),
    };
    let (mut count, mut previous) = (0, String::new());
    for line in BufReader::new(file).split(b'\n') {
        let line = line.map_err(|error| format!("cannot read {}: {error}", path.display()))?;
        let entry: Option<Entry> = serde_json::from_slice(&line).ok();
        let valid = match &entry {
            Some(entry) => entry.seq == count + 1 && entry.mac == entry.code(key, &previous)?,
            None => false,
        };
        let (true, Some(entry)) = (valid, entry) else {
            return Err(format!(
                "the operator journal was altered or damaged after entry {count}"
            ));
        };
        count += 1;
        previous = entry.mac;
    }
    Ok((count, previous))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::fs;

    #[test]
    fn codes_follow_the_standard() {
        // RFC 4231, test case 2.
        assert_eq!(
            hex(&hmac(b"Jefe", b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn alterations_are_detected_and_a_cut_line_is_not_fatal() {
        let path =
            std::env::temp_dir().join(format!("ccos-operator-journal-{}", std::process::id()));
        let _ = fs::remove_file(&path);
        let key = [7; 32];
        for n in 0..4 {
            append(&path, &key, "import", "completed", json!({ "n": n })).unwrap();
        }
        let good = fs::read_to_string(&path).unwrap();
        assert_eq!(verify(&path, &key).unwrap().0, 4);
        assert!(verify(&path, &[8; 32]).is_err());

        let lines: Vec<&str> = good.lines().collect();
        for bad in [
            good.replace("\"n\":1", "\"n\":9"),
            [lines[0], lines[2], lines[3], ""].join("\n"),
            [lines[1], lines[0], lines[2], lines[3], ""].join("\n"),
        ] {
            fs::write(&path, bad).unwrap();
            assert!(verify(&path, &key).is_err());
        }

        fs::write(&path, format!("{good}{{\"seq\":5,\"at")).unwrap();
        append(&path, &key, "purge", "started", json!({})).unwrap();
        assert_eq!(verify(&path, &key).unwrap().0, 5);
        fs::remove_file(&path).unwrap();
    }
}

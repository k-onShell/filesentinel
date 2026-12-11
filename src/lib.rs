//! Records the SHA-256 hash of every file in a directory and later reports
//! what was added, removed or modified.

use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fmt;
use std::fs::File;
use std::io::{self, Read};
use std::path::Path;
use walkdir::WalkDir;

const HEADER: &str = "filesentinel 1";
const TAG_PREFIX: &str = "hmac-sha256 ";

/// Relative path, with `/` separators, mapped to a SHA-256 hash in hex.
pub type Snapshot = BTreeMap<String, String>;

/// The result of walking a directory.
#[derive(Debug, Default)]
pub struct Scan {
    pub files: Snapshot,
    /// Entries that could not be read. They must never be silently ignored.
    pub errors: Vec<String>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Change {
    Added(String),
    Removed(String),
    Modified(String),
}

impl fmt::Display for Change {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Debug formatting escapes control characters in hostile file names.
        match self {
            Change::Added(path) => write!(f, "ADDED     {path:?}"),
            Change::Removed(path) => write!(f, "REMOVED   {path:?}"),
            Change::Modified(path) => write!(f, "MODIFIED  {path:?}"),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum BaselineError {
    Malformed(usize),
    MissingTag,
    BadTag,
    KeyRequired,
}

impl fmt::Display for BaselineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BaselineError::Malformed(line) => write!(f, "malformed baseline at line {line}"),
            BaselineError::MissingTag => write!(f, "a key was given but the baseline is not signed"),
            BaselineError::BadTag => write!(f, "baseline signature is invalid: wrong key or tampering"),
            BaselineError::KeyRequired => write!(f, "the baseline is signed, so a key is required"),
        }
    }
}

impl std::error::Error for BaselineError {}

/// Hashes every regular file below `root`. Symbolic links are not followed.
pub fn scan(root: &Path) -> Scan {
    let mut result = Scan::default();
    for entry in WalkDir::new(root).follow_links(false) {
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) => {
                result.errors.push(error.to_string());
                continue;
            }
        };
        if !entry.file_type().is_file() {
            continue;
        }
        let path = entry.path();
        let Some(name) = relative_name(root, path) else {
            result.errors.push(format!("{path:?}: name is not valid Unicode"));
            continue;
        };
        match hash_file(path) {
            Ok(hash) => {
                result.files.insert(name, hash);
            }
            Err(error) => result.errors.push(format!("{path:?}: {error}")),
        }
    }
    result
}

fn relative_name(root: &Path, path: &Path) -> Option<String> {
    let relative = path.strip_prefix(root).ok()?;
    let parts: Option<Vec<&str>> = relative.iter().map(|part| part.to_str()).collect();
    Some(parts?.join("/"))
}

fn hash_file(path: &Path) -> io::Result<String> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; 64 * 1024];
    loop {
        let count = file.read(&mut buffer)?;
        if count == 0 {
            return Ok(to_hex(&hasher.finalize()));
        }
        hasher.update(&buffer[..count]);
    }
}

/// Lists differences, ordered by kind of comparison and then by path.
pub fn compare(old: &Snapshot, new: &Snapshot) -> Vec<Change> {
    let mut changes = Vec::new();
    for (path, hash) in old {
        match new.get(path) {
            None => changes.push(Change::Removed(path.clone())),
            Some(current) if current != hash => changes.push(Change::Modified(path.clone())),
            Some(_) => {}
        }
    }
    let added = new.keys().filter(|path| !old.contains_key(*path));
    changes.extend(added.cloned().map(Change::Added));
    changes
}

/// Serializes a snapshot. With a key, an HMAC line is appended so an attacker
/// who can edit the baseline still cannot hide changes.
pub fn encode(snapshot: &Snapshot, key: Option<&[u8]>) -> String {
    let mut text = format!("{HEADER}\n");
    for (path, hash) in snapshot {
        text.push_str(&format!("{hash}  {}\n", escape(path)));
    }
    if let Some(key) = key {
        let tag = to_hex(&mac(key, text.as_bytes()).finalize().into_bytes());
        text.push_str(&format!("{TAG_PREFIX}{tag}\n"));
    }
    text
}

/// Parses a baseline and verifies its signature when a key is given.
pub fn decode(text: &str, key: Option<&[u8]>) -> Result<Snapshot, BaselineError> {
    let last_line = text.trim_end_matches('\n').rfind('\n').map_or(0, |index| index + 1);
    let tag = text[last_line..].trim_end().strip_prefix(TAG_PREFIX);
    let body = if tag.is_some() { &text[..last_line] } else { text };
    match (key, tag) {
        (Some(key), Some(tag)) => {
            let tag = from_hex(tag).ok_or(BaselineError::BadTag)?;
            // verify_slice compares in constant time.
            mac(key, body.as_bytes()).verify_slice(&tag).map_err(|_| BaselineError::BadTag)?;
        }
        (Some(_), None) => return Err(BaselineError::MissingTag),
        (None, Some(_)) => return Err(BaselineError::KeyRequired),
        (None, None) => {}
    }

    let mut lines = body.lines().enumerate();
    if lines.next().map(|(_, line)| line) != Some(HEADER) {
        return Err(BaselineError::Malformed(1));
    }
    let mut snapshot = Snapshot::new();
    for (index, line) in lines {
        let malformed = BaselineError::Malformed(index + 1);
        match line.split_once("  ") {
            Some((hash, path)) if from_hex(hash).is_some_and(|bytes| bytes.len() == 32) => {
                snapshot.insert(unescape(path), hash.to_string());
            }
            _ => return Err(malformed),
        }
    }
    Ok(snapshot)
}

fn mac(key: &[u8], data: &[u8]) -> Hmac<Sha256> {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(data);
    mac
}

// File names may contain line breaks, which would corrupt a line-based format.
fn escape(path: &str) -> String {
    path.replace('%', "%25").replace('\n', "%0A").replace('\r', "%0D")
}

fn unescape(path: &str) -> String {
    path.replace("%0D", "\r").replace("%0A", "\n").replace("%25", "%")
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn from_hex(text: &str) -> Option<Vec<u8>> {
    if text.len() % 2 != 0 || !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).ok()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snapshot(entries: &[(&str, char)]) -> Snapshot {
        entries.iter().map(|(path, digit)| (path.to_string(), digit.to_string().repeat(64))).collect()
    }

    #[test]
    fn finds_every_kind_of_change() {
        let old = snapshot(&[("gone", 'a'), ("same", 'b'), ("edited", 'c')]);
        let new = snapshot(&[("same", 'b'), ("edited", 'd'), ("new", 'e')]);
        assert_eq!(
            compare(&old, &new),
            vec![
                Change::Modified("edited".into()),
                Change::Removed("gone".into()),
                Change::Added("new".into()),
            ]
        );
    }

    #[test]
    fn baseline_round_trip_keeps_odd_names() {
        let original = snapshot(&[("a b/c  d", 'a'), ("100%0A", 'b'), ("line\nbreak\r", 'c')]);
        assert_eq!(decode(&encode(&original, None), None), Ok(original.clone()));
        assert_eq!(decode(&encode(&original, Some(b"key")), Some(b"key")), Ok(original));
    }

    #[test]
    fn signature_problems_are_detected() {
        let files = snapshot(&[("a", 'a')]);
        let signed = encode(&files, Some(b"key"));
        assert_eq!(decode(&signed, Some(b"other")), Err(BaselineError::BadTag));
        assert_eq!(decode(&signed.replace("  a", "  b"), Some(b"key")), Err(BaselineError::BadTag));
        assert_eq!(decode(&signed, None), Err(BaselineError::KeyRequired));
        assert_eq!(decode(&encode(&files, None), Some(b"key")), Err(BaselineError::MissingTag));
    }

    #[test]
    fn malformed_baselines_are_rejected() {
        assert_eq!(decode("", None), Err(BaselineError::Malformed(1)));
        assert_eq!(decode("filesentinel 1\nzz  a\n", None), Err(BaselineError::Malformed(2)));
    }

    #[test]
    fn scan_hashes_nested_files() {
        let root = std::env::temp_dir().join(format!("filesentinel-{}", std::process::id()));
        std::fs::create_dir_all(root.join("sub")).unwrap();
        std::fs::write(root.join("sub/abc.txt"), "abc").unwrap();
        let result = scan(&root);
        std::fs::remove_dir_all(&root).unwrap();
        assert!(result.errors.is_empty());
        // The SHA-256 test vector for "abc".
        assert_eq!(
            result.files.get("sub/abc.txt").map(String::as_str),
            Some("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        );
    }
}

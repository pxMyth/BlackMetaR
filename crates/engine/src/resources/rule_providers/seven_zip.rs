use std::io::Read as _;
use std::path::{Component, Path, PathBuf};
use std::time::SystemTime;

use concord_common::budget::BudgetExceeded;
use concord_platform::{HomeDir, HomeEntry};
use sevenz_rust2::{ArchiveReader, EntryDecision, Error as SevenZipError, Password};

const BUNDLE_NAME: &str = "BundleMRS.7z";
const DECODER_MEMORY_KB: usize = 128 * 1024;

#[derive(Debug, thiserror::Error)]
pub(super) enum BundleError {
    #[error("bundle entry path is unsafe: {0}")]
    UnsafePath(String),
    #[error("bundle archive is invalid: {0}")]
    Archive(String),
    #[error("bundle entry {path} is not a regular file")]
    NotAFile { path: String },
    #[error(transparent)]
    Budget(#[from] BudgetExceeded),
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

#[derive(Debug)]
pub(super) struct BundleData {
    pub bytes: Vec<u8>,
    pub modified: Option<SystemTime>,
}

fn bundle_path(home: &HomeDir) -> Result<PathBuf, BundleError> {
    let entries = match home.open_read_entry(home.root())? {
        HomeEntry::Dir(dir) => dir.read_entries()?,
        HomeEntry::File { .. } => {
            return Err(BundleError::NotAFile {
                path: BUNDLE_NAME.into(),
            });
        }
    };
    let bundle = entries
        .into_iter()
        .filter(|(_, is_dir)| !*is_dir)
        .map(|(name, _)| name)
        .find(|name| name.eq_ignore_ascii_case(BUNDLE_NAME))
        .unwrap_or_else(|| BUNDLE_NAME.to_string());
    home.confine(&bundle).map_err(BundleError::Io)
}

pub(super) fn normalize_entry_path(path: &str) -> Result<String, BundleError> {
    let path = path.replace('\\', "/");
    if path.is_empty() || path.starts_with('/') || path.as_bytes().get(1) == Some(&b':') {
        return Err(BundleError::UnsafePath(path));
    }
    if Path::new(&path).components().any(|component| {
        matches!(
            component,
            Component::ParentDir | Component::RootDir | Component::Prefix(_)
        )
    }) {
        return Err(BundleError::UnsafePath(path));
    }
    Ok(path)
}

fn entry_matches(name: &str, wanted: &str) -> bool {
    name.replace('\\', "/").trim_start_matches("./") == wanted
}

fn read_entry(
    reader: &mut ArchiveReader<std::fs::File>,
    wanted: &str,
    limit: u64,
) -> Result<Vec<u8>, BundleError> {
    let mut found = false;
    let mut output = None;
    let mut work = 0u64;
    reader
        .for_each_entries_with_decision(|entry, input| {
            let extra = entry.size.saturating_add(1);
            work = work.saturating_add(extra);
            if work > limit {
                return Err(SevenZipError::from(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    BudgetExceeded {
                        limit,
                        attempted: work,
                    },
                )));
            }
            if !entry_matches(&entry.name, wanted) {
                return Ok(EntryDecision::Continue);
            }
            if found || entry.is_directory || !entry.has_stream {
                return Err(SevenZipError::Other(
                    "duplicate or non-file bundle entry".into(),
                ));
            }
            if entry.size > limit {
                return Err(SevenZipError::from(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    BudgetExceeded {
                        limit,
                        attempted: entry.size,
                    },
                )));
            }
            let mut bytes = Vec::new();
            bytes.try_reserve(entry.size as usize).map_err(|_| {
                SevenZipError::from(std::io::Error::new(
                    std::io::ErrorKind::OutOfMemory,
                    "bundle entry allocation failed",
                ))
            })?;
            let mut bounded = input.take(limit.saturating_add(1));
            bounded.read_to_end(&mut bytes)?;
            if bytes.len() as u64 > limit {
                return Err(SevenZipError::from(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    BudgetExceeded {
                        limit,
                        attempted: bytes.len() as u64,
                    },
                )));
            }
            found = true;
            output = Some(bytes);
            Ok(EntryDecision::SkipBlock)
        })
        .map_err(|err| BundleError::Archive(err.to_string()))?;
    output.ok_or_else(|| BundleError::Archive(format!("entry {wanted} was not found")))
}

pub(super) fn read_bundle_entry(
    home: &HomeDir,
    entry: &str,
    limit: u64,
) -> Result<BundleData, BundleError> {
    let entry = normalize_entry_path(entry)?;
    let archive_path = bundle_path(home)?;
    let file = home.open_read(archive_path)?;
    let modified = file.metadata()?.modified().ok();
    let mut reader =
        ArchiveReader::new_with_memory_limit(file, Password::empty(), DECODER_MEMORY_KB)
            .map_err(|err| BundleError::Archive(err.to_string()))?;
    reader.set_thread_count(1);
    let bytes = read_entry(&mut reader, &entry, limit)?;
    Ok(BundleData { bytes, modified })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundle_entry_paths_refuse_escape_and_drive_prefixes() {
        for path in ["../x", "a/../../x", "/x", r"\x", r"C:\x", "c:x"] {
            assert!(normalize_entry_path(path).is_err(), "{path}");
        }
        assert_eq!(normalize_entry_path(r"geo\cn.mrs").unwrap(), "geo/cn.mrs");
    }
}

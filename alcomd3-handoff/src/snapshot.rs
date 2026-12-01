use crate::storage;
use alcomd_platform::{open_plain_file, resolve_plain_storage_directory, sync_directory};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
const MAX_FILE: u64 = 1024 * 1024 * 1024;
const MAX_TREE: u64 = 2 * MAX_FILE;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Snapshot {
    pub identity: Vec<u8>,
    pub content_sha256: String,
}

pub fn snapshot(root: &Path) -> Result<String> {
    Ok(capture(root)?.content_sha256)
}

pub fn capture(root: &Path) -> Result<Snapshot> {
    let (_, identity) = resolve_plain_storage_directory(root)?;
    let mut files = BTreeMap::new();
    collect(root, root, 0, &mut files, &mut 0)?;
    ensure!(
        resolve_plain_storage_directory(root)?.1 == identity,
        "source root changed"
    );
    Ok(Snapshot {
        identity,
        content_sha256: storage::sha256(&serde_json::to_vec(&files)?),
    })
}

fn collect(
    root: &Path,
    current: &Path,
    depth: usize,
    files: &mut BTreeMap<PathBuf, String>,
    total: &mut u64,
) -> Result<()> {
    ensure!(
        depth < 32 && files.len() <= 65_536,
        "source tree exceeds inventory limits"
    );
    let (_, before) = resolve_plain_storage_directory(current)?;
    for entry in fs::read_dir(current)? {
        let entry = entry?;
        let path = entry.path();
        let relative = path.strip_prefix(root)?.to_owned();
        if entry.file_type()?.is_dir() {
            files.insert(relative, String::new());
            collect(root, &path, depth + 1, files, total)?;
        } else {
            let (file, _) = open_plain_file(&path)?;
            *total = total
                .checked_add(file.metadata()?.len())
                .context("source size overflow")?;
            ensure!(*total <= MAX_TREE, "source exceeds recovery size limit");
            files.insert(relative, storage::file_sha256(&path, MAX_FILE)?);
        }
    }
    ensure!(
        resolve_plain_storage_directory(current)?.1 == before,
        "source directory changed"
    );
    Ok(())
}

pub fn preserve_tree(source: &Path, destination: &Path) -> Result<Snapshot> {
    let before = capture(source)?;
    if destination.try_exists()? {
        ensure!(
            capture(destination)?.content_sha256 == before.content_sha256,
            "recovery tree differs"
        );
        return Ok(before);
    }
    let parent = destination.parent().context("recovery parent")?;
    let staged = parent.join(format!(".recovery-{} ", uuid::Uuid::new_v4()).trim_end());
    copy_tree(source, &staged, 0, &mut 0, &mut 0)?;
    ensure!(
        capture(source)? == before && capture(&staged)?.content_sha256 == before.content_sha256,
        "source changed during recovery snapshot"
    );
    alcomd_platform::publish_path_no_replace(&staged, destination)?;
    sync_directory(parent)?;
    ensure!(
        capture(source)? == before && capture(destination)?.content_sha256 == before.content_sha256,
        "source changed during recovery snapshot"
    );
    Ok(before)
}

fn copy_tree(
    source: &Path,
    destination: &Path,
    depth: usize,
    written: &mut u64,
    entries: &mut usize,
) -> Result<()> {
    ensure!(depth < 32, "recovery exceeds depth limit");
    storage::prepare_private_root(destination)?;
    for entry in fs::read_dir(source)? {
        let entry = entry?;
        *entries = entries
            .checked_add(1)
            .context("recovery entry count overflow")?;
        ensure!(*entries <= 65_536, "recovery exceeds file count limit");
        let from = entry.path();
        let to = destination.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            copy_tree(&from, &to, depth + 1, written, entries)?;
        } else {
            let (mut file, identity) = open_plain_file(&from)?;
            let before = file.metadata()?;
            ensure!(
                before.len() <= MAX_FILE,
                "source file exceeds recovery limit"
            );
            let mut options = OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
                options.mode(file.metadata()?.permissions().mode() & 0o700);
            }
            let mut out = options.open(&to)?;
            let mut count = 0_u64;
            let mut buffer = [0_u8; 65536];
            loop {
                let length = file.read(&mut buffer)?;
                if length == 0 {
                    break;
                }
                count = count
                    .checked_add(length as u64)
                    .context("recovery size overflow")?;
                *written = written
                    .checked_add(length as u64)
                    .context("recovery total overflow")?;
                ensure!(
                    count <= before.len() && count <= MAX_FILE && *written <= MAX_TREE,
                    "source grew beyond its declared recovery limits"
                );
                out.write_all(&buffer[..length])?;
            }
            ensure!(
                count == before.len()
                    && file.metadata()?.modified()? == before.modified()?
                    && open_plain_file(&from)?.1 == identity,
                "source changed during recovery copying"
            );
            out.flush()?;
            out.sync_all()?;
        }
    }
    sync_directory(destination)?;
    Ok(())
}

pub fn preserve_file(source: &Path, destination: &Path) -> Result<String> {
    let expected = storage::file_sha256(source, MAX_FILE)?;
    if destination.try_exists()? {
        ensure!(
            storage::file_sha256(destination, MAX_FILE)? == expected,
            "recovery file differs"
        );
        return Ok(expected);
    }
    let (file, _) = open_plain_file(source)?;
    let mut bytes = Vec::new();
    file.take(MAX_FILE + 1).read_to_end(&mut bytes)?;
    storage::write_private_asset(
        destination.parent().context("recovery parent")?,
        destination
            .file_name()
            .and_then(|name| name.to_str())
            .context("recovery file name")?,
        &bytes,
    )?;
    ensure!(
        storage::file_sha256(source, MAX_FILE)? == expected,
        "original executable changed"
    );
    Ok(expected)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn recovery_snapshot_preserves_unknown_content_and_refuses_changed_inputs() -> Result<()> {
        #[cfg(windows)]
        let parent = alcomd_platform::local_app_data_directory()?;
        #[cfg(not(windows))]
        let parent = std::env::temp_dir();
        let root = tempfile::tempdir_in(parent)?;
        let source = root.path().join("source");
        storage::prepare_private_root(&source)?;
        fs::write(source.join("unknown-private-state"), b"preserve")?;
        let destination = root.path().join("recovery");
        let evidence = preserve_tree(&source, &destination)?;
        assert_eq!(
            fs::read(destination.join("unknown-private-state"))?,
            b"preserve"
        );
        assert_eq!(capture(&source)?, evidence);
        assert_eq!(preserve_tree(&source, &destination)?, evidence);
        fs::write(source.join("unknown-private-state"), b"changed")?;
        assert!(preserve_tree(&source, &destination).is_err());
        assert_eq!(
            fs::read(destination.join("unknown-private-state"))?,
            b"preserve"
        );
        Ok(())
    }
}

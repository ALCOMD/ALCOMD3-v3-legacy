use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use alcomd_platform::{
    open_owned_installation_record, publish_path_no_replace, resolve_plain_storage_directory,
    sync_directory, validate_installation_record_parent,
};
use anyhow::{Context, Result, ensure};
use serde::{Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};
use uuid::Uuid;

pub const RECORD_LIMIT: u64 = 1024 * 1024;

pub fn verify_private_root(root: &Path) -> Result<()> {
    ensure!(root.is_absolute(), "transaction storage must be absolute");
    resolve_plain_storage_directory(root)?;
    validate_installation_record_parent(&root.join("record.json"))?;
    Ok(())
}

pub fn prepare_private_root(root: &Path) -> Result<()> {
    ensure!(root.is_absolute(), "transaction storage must be absolute");
    #[allow(unused_mut)]
    let mut builder = DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    match builder.create(root) {
        Ok(()) => sync_directory(root.parent().context("storage parent")?)?,
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error.into()),
    }
    verify_private_root(root)
}

pub fn create_transaction(parent: &Path) -> Result<PathBuf> {
    prepare_private_root(parent)?;
    let identity = resolve_plain_storage_directory(parent)?.1;
    let root = parent.join(Uuid::new_v4().to_string());
    prepare_private_root(&root)?;
    ensure!(
        resolve_plain_storage_directory(parent)?.1 == identity,
        "storage parent changed"
    );
    Ok(root)
}

pub fn read_private_bytes(path: &Path, limit: u64) -> Result<Vec<u8>> {
    let parent = path.parent().context("record parent")?;
    verify_private_root(parent)?;
    let identity = resolve_plain_storage_directory(parent)?.1;
    let file = open_owned_installation_record(path)?;
    let expected = file.metadata()?.len();
    ensure!(expected <= limit, "record exceeds its limit");
    let mut bytes = Vec::with_capacity(expected.try_into()?);
    file.take(limit + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 == expected && resolve_plain_storage_directory(parent)?.1 == identity,
        "record changed during read"
    );
    Ok(bytes)
}

pub fn read_private_json<T: DeserializeOwned>(path: &Path) -> Result<T> {
    Ok(serde_json::from_slice(&read_private_bytes(
        path,
        RECORD_LIMIT,
    )?)?)
}

pub fn write_private_bytes(root: &Path, name: &str, bytes: &[u8]) -> Result<PathBuf> {
    verify_private_root(root)?;
    ensure!(
        !name.is_empty() && !name.contains(['/', '\\', ':']) && name != "." && name != "..",
        "invalid record name"
    );
    ensure!(
        bytes.len() as u64 <= RECORD_LIMIT,
        "record exceeds its limit"
    );
    let identity = resolve_plain_storage_directory(root)?.1;
    let destination = root.join(name);
    if destination.try_exists()? {
        ensure!(
            read_private_bytes(&destination, RECORD_LIMIT)? == bytes,
            "existing transaction record differs"
        );
        return Ok(destination);
    }
    let temporary = root.join(format!(".partial-{}", Uuid::new_v4()));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&temporary)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    open_owned_installation_record(&temporary)?;
    ensure!(
        resolve_plain_storage_directory(root)?.1 == identity,
        "transaction changed during publication"
    );
    publish_path_no_replace(&temporary, &destination)?;
    sync_directory(root)?;
    Ok(destination)
}

pub fn write_private_json<T: Serialize>(root: &Path, name: &str, value: &T) -> Result<PathBuf> {
    write_private_bytes(root, name, &serde_json::to_vec(value)?)
}

pub fn sha256(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

pub fn file_sha256(path: &Path, limit: u64) -> Result<String> {
    let (mut file, identity) = alcomd_platform::open_plain_file(path)?;
    let size = file.metadata()?.len();
    ensure!(size <= limit, "file exceeds size limit");
    let mut hasher = Sha256::new();
    let mut buffer = [0; 65536];
    let mut read = 0_u64;
    loop {
        let count = file.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        read = read.checked_add(count as u64).context("size overflow")?;
        ensure!(read <= limit, "file grew during read");
        hasher.update(&buffer[..count]);
    }
    ensure!(
        read == size && alcomd_platform::open_plain_file(path)?.1 == identity,
        "file changed during read"
    );
    Ok(hex::encode(hasher.finalize()))
}

pub fn write_private_asset(root: &Path, name: &str, bytes: &[u8]) -> Result<PathBuf> {
    verify_private_root(root)?;
    ensure!(
        bytes.len() as u64 <= crate::offer::MAX_ASSET_BYTES
            && !name.is_empty()
            && !name.contains(['/', '\\', ':'])
            && name != "."
            && name != "..",
        "invalid asset"
    );
    let identity = resolve_plain_storage_directory(root)?.1;
    let path = root.join(name);
    if path.try_exists()? {
        ensure!(
            file_sha256(&path, crate::offer::MAX_ASSET_BYTES)? == sha256(bytes),
            "retained asset differs"
        );
        return Ok(path);
    }
    let temporary = root.join(format!(".asset-{}", Uuid::new_v4()));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o700);
    }
    let mut file = options.open(&temporary)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    open_owned_installation_record(&temporary)?;
    ensure!(
        resolve_plain_storage_directory(root)?.1 == identity,
        "asset storage changed"
    );
    publish_path_no_replace(&temporary, &path)?;
    sync_directory(root)?;
    Ok(path)
}

pub fn read_optional<T: DeserializeOwned>(path: &Path) -> Result<Option<T>> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(Some(read_private_json(path)?)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

pub fn publish_bytes(path: &Path, bytes: &[u8]) -> Result<()> {
    write_private_bytes(
        path.parent().context("record parent")?,
        path.file_name()
            .and_then(|value| value.to_str())
            .context("record name")?,
        bytes,
    )?;
    Ok(())
}

pub fn format_digest(bytes: &[u8]) -> String {
    hex::encode(bytes)
}

pub fn hash(file: &std::fs::File) -> Result<String> {
    let mut file = file.try_clone()?;
    use std::io::{Seek, SeekFrom};
    file.seek(SeekFrom::Start(0))?;
    let mut digest = Sha256::new();
    let mut buffer = [0; 65536];
    loop {
        let count = file.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        digest.update(&buffer[..count]);
    }
    Ok(hex::encode(digest.finalize()))
}

pub fn normalize_location(path: &Path) -> Result<PathBuf> {
    ensure!(path.is_absolute(), "location must be absolute");
    let mut ancestor = path;
    let mut missing = Vec::new();
    while !ancestor.try_exists()? {
        missing.push(
            ancestor
                .file_name()
                .context("location has no leaf")?
                .to_owned(),
        );
        ancestor = ancestor
            .parent()
            .context("location has no existing ancestor")?;
    }
    let mut resolved = if ancestor.is_dir() {
        resolve_plain_storage_directory(ancestor)?.0
    } else {
        let parent = resolve_plain_storage_directory(ancestor.parent().context("file parent")?)?.0;
        alcomd_platform::open_plain_file(ancestor)?;
        parent.join(ancestor.file_name().context("file name")?)
    };
    for leaf in missing.into_iter().rev() {
        resolved.push(leaf);
    }
    Ok(resolved)
}
pub fn same_location(left: &Path, right: &Path) -> Result<bool> {
    if left.is_dir() && right.is_dir() {
        return Ok(
            resolve_plain_storage_directory(left)?.1 == resolve_plain_storage_directory(right)?.1
        );
    }
    if left.is_file() && right.is_file() {
        return Ok(
            alcomd_platform::open_plain_file(left)?.1 == alcomd_platform::open_plain_file(right)?.1
        );
    }
    Ok(normalize_location(left)? == normalize_location(right)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn records_are_immutable_and_unsafe_names_never_publish() -> Result<()> {
        #[cfg(windows)]
        let parent = alcomd_platform::local_app_data_directory()?;
        #[cfg(not(windows))]
        let parent = std::env::temp_dir();
        let root = tempfile::tempdir_in(parent)?;
        verify_private_root(root.path())?;
        write_private_bytes(root.path(), "evidence.json", b"first")?;
        write_private_bytes(root.path(), "evidence.json", b"first")?;
        assert!(write_private_bytes(root.path(), "evidence.json", b"second").is_err());
        assert!(write_private_bytes(root.path(), "../escape", b"x").is_err());
        assert_eq!(
            read_private_bytes(&root.path().join("evidence.json"), 100)?,
            b"first"
        );
        assert!(read_private_bytes(&root.path().join("evidence.json"), 4).is_err());
        Ok(())
    }
}

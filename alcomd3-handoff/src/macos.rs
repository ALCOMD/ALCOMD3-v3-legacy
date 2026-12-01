//! Source-owned macOS application moves and bounded retirement of confirmed objects.
#![cfg_attr(not(target_os = "macos"), allow(dead_code))]
use serde::{Deserialize, Serialize};
use std::ffi::OsStr;
use std::fs;
use std::io;
#[cfg(target_os = "macos")]
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{Context, Result, ensure};

use crate::snapshot;

#[path = "macos_worker.rs"]
mod worker;

const APPLE_SCRIPT: &str = concat!(
    "on run argv\n",
    "    set cmd to quoted form of item 1 of argv\n",
    "    repeat with i from 2 to count of argv\n",
    "        set cmd to cmd & \" \" & quoted form of item i of argv\n",
    "    end repeat\n",
    "    do shell script cmd with administrator privileges\n",
    "end run\n",
);

const MOVE_SCRIPT: &str = r#"set -eu
[ -d "$1" ] && [ ! -L "$1" ]
[ ! -e "$2" ] && [ ! -L "$2" ]
[ -d "$3" ] && [ ! -L "$3" ]
[ "$(/usr/bin/stat -f '%d:%i' "$1")" = "$4" ]
[ "$(/usr/bin/stat -f '%d:%i' "$3")" = "$5" ]
/bin/mv -n "$1" "$2"
"#;

#[cfg(target_os = "macos")]
const EMPTY_ROOT_SCRIPT: &str = r#"set -eu
[ -d "$1" ] && [ ! -L "$1" ]
[ -d "$2" ] && [ ! -L "$2" ]
[ "$(/usr/bin/stat -f '%d:%i' "$1")" = "$3" ]
[ "$(/usr/bin/stat -f '%d:%i' "$2")" = "$4" ]
/bin/rmdir -- "$1"
"#;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct RetirementEntry {
    path: PathBuf,
    identity: Vec<u8>,
    system_identity: String,
    sha256: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct RetirementInventory {
    schema: u32,
    pub(crate) root_identity: Vec<u8>,
    root_system_identity: String,
    parent_identity: Vec<u8>,
    pub(crate) original_sha256: String,
    entries: Vec<RetirementEntry>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct RetirementResult {
    pub(crate) schema: u32,
    pub(crate) original_identity: Vec<u8>,
    pub(crate) original_sha256: String,
    pub(crate) retained_residue: bool,
    pub(crate) residual_paths: Vec<PathBuf>,
    pub(crate) permission_blocked_paths: Vec<PathBuf>,
}

fn application_parent(path: &Path) -> Result<&Path> {
    ensure!(
        path.is_absolute()
            && path
                .components()
                .all(|part| !matches!(part, Component::CurDir | Component::ParentDir))
            && path.extension().is_some_and(|value| value == "app"),
        "application operation requires a normalized absolute bundle path"
    );
    let parent = path.parent().context("application parent missing")?;
    ensure!(
        alcomd_platform::resolve_plain_storage_directory(parent)?.0 == parent,
        "application parent changed or contains links"
    );
    Ok(parent)
}

#[cfg(target_os = "macos")]
fn identity(path: &Path) -> Result<String> {
    let metadata = fs::symlink_metadata(path)?;
    ensure!(
        metadata.is_dir() && !metadata.file_type().is_symlink(),
        "application operation encountered a link"
    );
    Ok(format!("{}:{}", metadata.dev(), metadata.ino()))
}

// Portable tests exercise the exact no-replace move/restore logic without executing Apple tools.
#[cfg(all(test, not(target_os = "macos")))]
fn identity(path: &Path) -> Result<String> {
    Ok(hex::encode(
        alcomd_platform::resolve_plain_storage_directory(path)?.1,
    ))
}

#[cfg(target_os = "macos")]
fn writable(path: &Path) -> Result<bool> {
    let result = Command::new("/bin/test")
        .arg("-w")
        .arg(path)
        .stdin(Stdio::null())
        .status()?;
    match result.code() {
        Some(0) => Ok(true),
        Some(1) => Ok(false),
        _ => anyhow::bail!("cannot establish application directory permissions"),
    }
}

#[cfg(all(test, not(target_os = "macos")))]
fn writable(path: &Path) -> Result<bool> {
    Ok(!fs::metadata(path)?.permissions().readonly())
}

/// A privileged rename/delete must not follow names the requesting account can replace.
#[cfg(target_os = "macos")]
fn protected_parent(parent: &Path) -> Result<()> {
    for path in parent.ancestors() {
        let metadata = fs::symlink_metadata(path)?;
        ensure!(
            metadata.is_dir()
                && !metadata.file_type().is_symlink()
                && metadata.uid() == 0
                && metadata.mode() & 0o002 == 0
                && !writable(path)?,
            "application authorization requires a system-owned directory protected from this account"
        );
    }
    Ok(())
}

#[cfg(all(test, not(target_os = "macos")))]
fn protected_parent(_parent: &Path) -> Result<()> {
    anyhow::bail!("Apple authorization cannot run in portable tests")
}

fn authorized(script: &str, arguments: &[&OsStr]) -> Result<()> {
    // argv values are quoted by AppleScript; neither paths nor transaction values become shell code.
    // No staged or source-owned executable is run with administrator privileges.
    let output = Command::new("/usr/bin/osascript")
        .args(["-e", APPLE_SCRIPT])
        .args(["/bin/sh", "-c", script, "alcomd3-application-operation"])
        .args(arguments)
        .env_clear()
        .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
        .stdin(Stdio::null())
        .output()?;
    ensure!(
        output.status.success(),
        "application authorization was cancelled or the fixed operation failed"
    );
    Ok(())
}

pub(crate) fn move_application(
    source: &Path,
    destination: &Path,
    expected_identity: &[u8],
    expected_sha256: &str,
) -> Result<()> {
    let parent = application_parent(source)?;
    ensure!(
        application_parent(destination)? == parent,
        "application move must stay in its original directory"
    );
    let snapshot = snapshot::capture(source)?;
    ensure!(
        snapshot.identity == expected_identity && snapshot.content_sha256 == expected_sha256,
        "source application changed before moving"
    );
    let parent_identity = identity(parent)?;
    let source_identity = identity(source)?;
    match alcomd_platform::publish_path_no_replace(source, destination) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
            protected_parent(parent)?;
            let arguments = [
                source.as_os_str(),
                destination.as_os_str(),
                parent.as_os_str(),
                OsStr::new(&source_identity),
                OsStr::new(&parent_identity),
            ];
            authorized(MOVE_SCRIPT, &arguments)?;
        }
        Err(error) => return Err(error.into()),
    }
    ensure!(
        identity(parent)? == parent_identity && !source.try_exists()?,
        "application move did not finish"
    );
    let moved = snapshot::capture(destination)?;
    ensure!(
        moved.identity == expected_identity && moved.content_sha256 == expected_sha256,
        "moved application differs from its recovery evidence"
    );
    alcomd_platform::sync_directory(parent)?;
    Ok(())
}

pub(crate) fn restore_application(
    original: &Path,
    retained: &Path,
    expected_identity: &[u8],
    expected_sha256: &str,
) -> Result<()> {
    if retained.try_exists()? {
        return move_application(retained, original, expected_identity, expected_sha256);
    }
    // A denied or cancelled first rename leaves only the original application in place.
    let captured = snapshot::capture(original)?;
    ensure!(
        captured.identity == expected_identity && captured.content_sha256 == expected_sha256,
        "source application changed before cancellation"
    );
    Ok(())
}

fn collect_inventory(
    root: &Path,
    directory: &Path,
    depth: usize,
    entries: &mut Vec<RetirementEntry>,
) -> Result<()> {
    ensure!(
        depth < 32 && entries.len() <= 4096,
        "application retirement inventory exceeds limit"
    );
    alcomd_platform::resolve_plain_storage_directory(directory)?;
    let mut children = fs::read_dir(directory)?.collect::<io::Result<Vec<_>>>()?;
    children.sort_by_key(|entry| entry.file_name());
    for child in children {
        let path = child.path();
        let relative = path.strip_prefix(root)?.to_owned();
        if child.file_type()?.is_dir() {
            entries.push(RetirementEntry {
                path: relative,
                identity: alcomd_platform::resolve_plain_storage_directory(&path)?.1,
                system_identity: identity(&path)?,
                sha256: None,
            });
            collect_inventory(root, &path, depth + 1, entries)?;
        } else {
            let (_, identity) = alcomd_platform::open_plain_file(&path)?;
            entries.push(RetirementEntry {
                path: relative,
                identity,
                system_identity: file_system_identity(&path)?,
                sha256: Some(crate::storage::file_sha256(&path, 1024 * 1024 * 1024)?),
            });
        }
        ensure!(
            entries.len() <= 4096,
            "application retirement inventory exceeds limit"
        );
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn file_system_identity(path: &Path) -> Result<String> {
    let metadata = fs::symlink_metadata(path)?;
    ensure!(
        metadata.is_file() && !metadata.file_type().is_symlink(),
        "application file changed"
    );
    Ok(format!("{}:{}", metadata.dev(), metadata.ino()))
}

#[cfg(all(test, not(target_os = "macos")))]
fn file_system_identity(path: &Path) -> Result<String> {
    Ok(hex::encode(alcomd_platform::open_plain_file(path)?.1))
}

pub(crate) fn retirement_inventory(
    root: &Path,
    expected_identity: &[u8],
    expected_sha256: &str,
) -> Result<RetirementInventory> {
    application_parent(root)?;
    let before = snapshot::capture(root)?;
    ensure!(
        before.identity == expected_identity && before.content_sha256 == expected_sha256,
        "source application changed before retirement inventory"
    );
    let mut entries = Vec::new();
    collect_inventory(root, root, 0, &mut entries)?;
    ensure!(
        snapshot::capture(root)? == before,
        "application changed during retirement inventory"
    );
    Ok(RetirementInventory {
        schema: 1,
        root_identity: expected_identity.to_vec(),
        root_system_identity: identity(root)?,
        parent_identity: alcomd_platform::resolve_plain_storage_directory(
            root.parent().context("application parent")?,
        )?
        .1,
        original_sha256: expected_sha256.into(),
        entries,
    })
}

fn validate_inventory(inventory: &RetirementInventory) -> Result<()> {
    ensure!(
        inventory.schema == 1 && inventory.entries.len() <= 4096,
        "invalid application retirement inventory"
    );
    let entries = &inventory.entries;
    let mut confirmed = std::collections::BTreeMap::new();
    for entry in entries {
        confirmed.insert(entry.path.clone(), entry.sha256.clone().unwrap_or_default());
        ensure!(
            !entry.path.as_os_str().is_empty()
                && entry
                    .path
                    .components()
                    .all(|part| matches!(part, Component::Normal(_))),
            "application retirement entry escaped its bundle"
        );
    }
    ensure!(
        confirmed.len() == entries.len()
            && crate::storage::sha256(&serde_json::to_vec(&confirmed)?)
                == inventory.original_sha256,
        "retirement inventory differs from the confirmed original snapshot"
    );
    Ok(())
}

fn expected_parent_identity<'a>(
    inventory: &'a RetirementInventory,
    relative: &Path,
) -> Result<&'a [u8]> {
    if relative.as_os_str().is_empty() {
        return Ok(&inventory.parent_identity);
    }
    let parent = relative.parent().context("application entry parent")?;
    if parent.as_os_str().is_empty() {
        return Ok(&inventory.root_identity);
    }
    inventory
        .entries
        .iter()
        .find(|entry| entry.path == parent && entry.sha256.is_none())
        .map(|entry| entry.identity.as_slice())
        .context("confirmed application parent is missing")
}

pub(crate) fn remove_application(
    root: &Path,
    inventory: &RetirementInventory,
) -> Result<RetirementResult> {
    #[cfg(target_os = "macos")]
    {
        remove_application_using(
            root,
            inventory,
            &|file| {
                alcomd_platform::open_macos_bundle_file_for_deletion(
                    root,
                    &inventory.root_identity,
                    file,
                )
            },
            &|directory, expected_directory, expected_parent| {
                alcomd_platform::remove_macos_bundle_directory(
                    root,
                    &inventory.root_identity,
                    directory,
                    expected_directory,
                    expected_parent,
                )
            },
        )
    }
    #[cfg(not(target_os = "macos"))]
    remove_application_using(
        root,
        inventory,
        &alcomd_platform::open_plain_file_for_deletion,
        &|path, _, _| fs::remove_dir(path),
    )
}

fn remove_application_using(
    root: &Path,
    inventory: &RetirementInventory,
    open_file: &impl Fn(&Path) -> io::Result<alcomd_platform::PlainFileForDeletion>,
    remove_directory: &impl Fn(&Path, &[u8], &[u8]) -> io::Result<()>,
) -> Result<RetirementResult> {
    let parent = application_parent(root)?;
    validate_inventory(inventory)?;
    let mut entries = inventory.entries.clone();
    let mut permission_blocked_paths = Vec::new();
    if fs::symlink_metadata(root).is_ok() {
        ensure!(
            alcomd_platform::resolve_plain_storage_directory(root)?.1 == inventory.root_identity,
            "retired application directory identity changed"
        );
        let parent_identity = identity(parent)?;
        entries.sort_by(|left, right| {
            right
                .path
                .components()
                .count()
                .cmp(&left.path.components().count())
                .then_with(|| left.path.cmp(&right.path))
        });
        entries.push(RetirementEntry {
            path: PathBuf::new(),
            identity: inventory.root_identity.clone(),
            system_identity: inventory.root_system_identity.clone(),
            sha256: None,
        });
        for entry in &entries {
            let path = root.join(&entry.path);
            if !path.try_exists()? {
                continue;
            }
            if !entry.path.as_os_str().is_empty()
                && alcomd_platform::verify_project_path_boundary(root, &entry.path).is_err()
            {
                continue;
            }
            let expected_parent = expected_parent_identity(inventory, &entry.path)?;
            if !alcomd_platform::resolve_plain_storage_directory(
                path.parent().context("retirement parent")?,
            )
            .is_ok_and(|(_, identity)| identity == expected_parent)
            {
                continue;
            }
            if let Some(expected_hash) = &entry.sha256 {
                let file = match open_file(&path) {
                    Ok(file) => file,
                    Err(_) => {
                        // Objects whose original identity and parent cannot be safely anchored are retained.
                        permission_blocked_paths.push(entry.path.clone());
                        continue;
                    }
                };
                if file.identity() == entry.identity
                    && crate::storage::hash(file.file())? == *expected_hash
                {
                    match file.delete() {
                        Ok(()) => {}
                        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
                            permission_blocked_paths.push(entry.path.clone());
                        }
                        Err(error) => return Err(error.into()),
                    }
                }
            } else if alcomd_platform::resolve_plain_storage_directory(&path)
                .is_ok_and(|(_, identity)| identity == entry.identity)
            {
                match remove_directory(&path, &entry.identity, expected_parent) {
                    Ok(()) => {}
                    Err(error) if error.kind() == io::ErrorKind::DirectoryNotEmpty => {}
                    Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
                        permission_blocked_paths.push(entry.path.clone());
                    }
                    Err(error) => return Err(error.into()),
                }
            }
        }
        ensure!(
            identity(parent)? == parent_identity,
            "application parent changed during retirement"
        );
        alcomd_platform::sync_directory(parent)?;
    }
    if fs::symlink_metadata(root).is_ok() {
        ensure!(
            alcomd_platform::resolve_plain_storage_directory(root)?.1 == inventory.root_identity,
            "retained residue root was replaced"
        );
    }
    let mut residual_paths = Vec::new();
    collect_residue(root, root, 0, &mut residual_paths)?;
    Ok(RetirementResult {
        schema: 1,
        original_identity: inventory.root_identity.clone(),
        original_sha256: inventory.original_sha256.clone(),
        retained_residue: !residual_paths.is_empty(),
        residual_paths,
        permission_blocked_paths,
    })
}

pub(crate) fn retire_application(
    transaction: &Path,
    root: &Path,
    inventory: &RetirementInventory,
) -> Result<RetirementResult> {
    #[cfg(target_os = "macos")]
    if let Some(privileged) = worker::request(transaction, root, inventory)? {
        // The full original snapshot enters protected storage before any ordinary deletion.
        if privileged.permission_blocked_paths.is_empty() {
            return finish_empty_root(root, inventory, privileged);
        }
        let local = remove_application(root, inventory)?;
        if !local.permission_blocked_paths.is_empty() {
            if let Some(completed) = worker::request(transaction, root, inventory)? {
                return finish_empty_root(root, inventory, completed);
            }
        }
        return finish_empty_root(root, inventory, local);
    }
    #[cfg(not(target_os = "macos"))]
    let _ = transaction;
    let result = remove_application(root, inventory)?;
    #[cfg(target_os = "macos")]
    {
        finish_empty_root(root, inventory, result)
    }
    #[cfg(not(target_os = "macos"))]
    Ok(result)
}

fn empty_root_proof(
    root: &Path,
    inventory: &RetirementInventory,
    result: &RetirementResult,
    parent_protected: &impl Fn(&Path) -> Result<()>,
) -> Result<Option<(String, String)>> {
    if !result.retained_residue
        || result.residual_paths != [PathBuf::new()]
        || !result
            .permission_blocked_paths
            .iter()
            .any(|path| path.as_os_str().is_empty())
    {
        return Ok(None);
    }
    // rmdir is never recursive. If another object appears, the kernel preserves the nonempty root.
    let empty = fs::read_dir(root).is_ok_and(|mut entries| entries.next().is_none());
    let parent = application_parent(root)?;
    if !empty || parent_protected(parent).is_err() {
        return Ok(None);
    }
    ensure!(
        alcomd_platform::resolve_plain_storage_directory(root)?.1 == inventory.root_identity
            && alcomd_platform::resolve_plain_storage_directory(parent)?.1
                == inventory.parent_identity,
        "empty source application or parent changed"
    );
    Ok(Some((identity(root)?, identity(parent)?)))
}

#[cfg(target_os = "macos")]
fn finish_empty_root(
    root: &Path,
    inventory: &RetirementInventory,
    result: RetirementResult,
) -> Result<RetirementResult> {
    let Some((root_identity, parent_identity)) =
        empty_root_proof(root, inventory, &result, &protected_parent)?
    else {
        return Ok(result);
    };
    let parent = application_parent(root)?;
    authorized(
        EMPTY_ROOT_SCRIPT,
        &[
            root.as_os_str(),
            parent.as_os_str(),
            OsStr::new(&root_identity),
            OsStr::new(&parent_identity),
        ],
    )?;
    ensure!(
        !root.try_exists()?
            && alcomd_platform::resolve_plain_storage_directory(parent)?.1
                == inventory.parent_identity,
        "empty source application removal did not finish"
    );
    alcomd_platform::sync_directory(parent)?;
    Ok(RetirementResult {
        schema: 1,
        original_identity: inventory.root_identity.clone(),
        original_sha256: inventory.original_sha256.clone(),
        retained_residue: false,
        residual_paths: Vec::new(),
        permission_blocked_paths: Vec::new(),
    })
}

#[cfg(target_os = "macos")]
pub(crate) fn retirement_worker(path: &Path, sha256: &str) -> Result<serde_json::Value> {
    worker::run(path, sha256)
}

fn collect_residue(
    root: &Path,
    path: &Path,
    depth: usize,
    output: &mut Vec<PathBuf>,
) -> Result<()> {
    ensure!(
        depth < 32 && output.len() <= 4096,
        "retained application residue exceeds limit"
    );
    let metadata = match fs::symlink_metadata(path) {
        Ok(value) => value,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.into()),
    };
    let relative = path.strip_prefix(root)?.to_owned();
    ensure!(
        relative.as_os_str().len() <= 4096,
        "retained residue path exceeds limit"
    );
    output.push(relative);
    if metadata.is_dir() && !metadata.file_type().is_symlink() {
        // Preserve links and mountpoints as opaque residue; never follow unknown content outside the app.
        if alcomd_platform::resolve_plain_storage_directory(path).is_ok()
            && alcomd_platform::project_delete_preflight(path).is_ok()
        {
            let mut children = fs::read_dir(path)?.collect::<io::Result<Vec<_>>>()?;
            children.sort_by_key(|entry| entry.file_name());
            for child in children {
                collect_residue(root, &child.path(), depth + 1, output)?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn application_move_preserves_identity_and_rejects_unrelated_destination() -> Result<()> {
        let root = tempfile::tempdir()?;
        let parent = fs::canonicalize(root.path())?;
        let source = parent.join("Source.app");
        let retained = parent.join("Retained.app");
        fs::create_dir(&source)?;
        fs::write(source.join("payload"), b"original application")?;
        let expected = snapshot::capture(&source)?;
        move_application(
            &source,
            &retained,
            &expected.identity,
            &expected.content_sha256,
        )?;
        assert_eq!(snapshot::capture(&retained)?, expected);
        fs::create_dir(&source)?;
        fs::write(source.join("independent"), b"must stay")?;
        assert!(
            move_application(
                &retained,
                &source,
                &expected.identity,
                &expected.content_sha256
            )
            .is_err()
        );
        assert_eq!(fs::read(source.join("independent"))?, b"must stay");
        assert_eq!(snapshot::capture(&retained)?, expected);
        Ok(())
    }

    #[test]
    fn cancellation_accepts_unmoved_original_and_restores_only_the_retained_inode() -> Result<()> {
        let root = tempfile::tempdir()?;
        let parent = fs::canonicalize(root.path())?;
        let source = parent.join("Source.app");
        let retained = parent.join("Retained.app");
        fs::create_dir(&source)?;
        fs::write(source.join("payload"), b"original application")?;
        let expected = snapshot::capture(&source)?;
        restore_application(
            &source,
            &retained,
            &expected.identity,
            &expected.content_sha256,
        )?;
        assert_eq!(snapshot::capture(&source)?, expected);
        move_application(
            &source,
            &retained,
            &expected.identity,
            &expected.content_sha256,
        )?;
        restore_application(
            &source,
            &retained,
            &expected.identity,
            &expected.content_sha256,
        )?;
        assert!(!retained.try_exists()?);
        assert_eq!(snapshot::capture(&source)?, expected);
        fs::write(source.join("payload"), b"changed application")?;
        assert!(
            restore_application(
                &source,
                &retained,
                &expected.identity,
                &expected.content_sha256
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn retirement_preserves_objects_added_or_changed_after_the_confirmed_inventory() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let parent = fs::canonicalize(directory.path())?;
        let root = parent.join("Retained.app");
        fs::create_dir(&root)?;
        fs::write(root.join("known"), b"owned application")?;
        fs::write(root.join("changed"), b"original")?;
        let snapshot = snapshot::capture(&root)?;
        let inventory = retirement_inventory(&root, &snapshot.identity, &snapshot.content_sha256)?;
        fs::write(root.join("unknown"), b"third-party file")?;
        fs::write(root.join("changed"), b"new contents")?;
        let result = remove_application(&root, &inventory)?;
        assert!(result.retained_residue);
        assert!(result.residual_paths.contains(&PathBuf::from("unknown")));
        assert!(result.residual_paths.contains(&PathBuf::from("changed")));
        assert!(!root.join("known").try_exists()?);
        assert_eq!(fs::read(root.join("unknown"))?, b"third-party file");
        assert_eq!(fs::read(root.join("changed"))?, b"new contents");
        assert_eq!(remove_application(&root, &inventory)?, result);
        Ok(())
    }

    #[test]
    fn empty_root_authorization_requires_unchanged_parent_and_rejects_unknown_children()
    -> Result<()> {
        let directory = tempfile::tempdir()?;
        let parent = fs::canonicalize(directory.path())?;
        let root = parent.join("Retained.app");
        fs::create_dir(&root)?;
        let snapshot = snapshot::capture(&root)?;
        let inventory = retirement_inventory(&root, &snapshot.identity, &snapshot.content_sha256)?;
        let result = remove_application_using(
            &root,
            &inventory,
            &alcomd_platform::open_plain_file_for_deletion,
            &|_, _, _| Err(io::ErrorKind::PermissionDenied.into()),
        )?;
        assert!(
            empty_root_proof(&root, &inventory, &result, &|_| anyhow::bail!(
                "requester can replace parent"
            ))
            .is_ok_and(|value| value.is_none())
        );
        assert!(empty_root_proof(&root, &inventory, &result, &|_| Ok(()))?.is_some());
        fs::write(root.join("unknown"), b"preserved")?;
        assert!(empty_root_proof(&root, &inventory, &result, &|_| Ok(()))?.is_none());
        assert_eq!(fs::read(root.join("unknown"))?, b"preserved");
        Ok(())
    }

    #[test]
    fn empty_root_authorization_rejects_directory_identity_substitution() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let parent = fs::canonicalize(directory.path())?;
        let root = parent.join("Retained.app");
        fs::create_dir(&root)?;
        let snapshot = snapshot::capture(&root)?;
        let inventory = retirement_inventory(&root, &snapshot.identity, &snapshot.content_sha256)?;
        let result = remove_application_using(
            &root,
            &inventory,
            &alcomd_platform::open_plain_file_for_deletion,
            &|_, _, _| Err(io::ErrorKind::PermissionDenied.into()),
        )?;
        fs::rename(&root, parent.join("Original.app"))?;
        fs::create_dir(&root)?;
        assert!(empty_root_proof(&root, &inventory, &result, &|_| Ok(())).is_err());
        assert!(root.try_exists()? && parent.join("Original.app").try_exists()?);
        Ok(())
    }

    #[test]
    fn application_move_rejects_content_drift_before_any_write() -> Result<()> {
        let root = tempfile::tempdir()?;
        let parent = fs::canonicalize(root.path())?;
        let source = parent.join("Source.app");
        let retained = parent.join("Retained.app");
        fs::create_dir(&source)?;
        fs::write(source.join("payload"), b"original application")?;
        let expected = snapshot::capture(&source)?;
        fs::write(source.join("payload"), b"changed application")?;
        assert!(
            move_application(
                &source,
                &retained,
                &expected.identity,
                &expected.content_sha256
            )
            .is_err()
        );
        assert!(!retained.try_exists()?);
        assert_eq!(fs::read(source.join("payload"))?, b"changed application");
        Ok(())
    }
}

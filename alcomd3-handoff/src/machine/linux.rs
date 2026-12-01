use super::{Completion, Inventory, finish_authenticated, installation_hash, read_machine};
use crate::{retirement::ProgramRetirement, storage};
use anyhow::{Context, Result, ensure};
use std::collections::BTreeSet;
use std::fs::File;
use std::io::{Read, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

fn ledger(value: &Completion) -> Result<PathBuf> {
    Ok(Path::new("/var/lib/alcomd3-handoff").join(&installation_hash(value)?[..32]))
}
pub(super) fn pending(installation: &ProgramRetirement, digest: &str) -> Result<bool> {
    let parent = Path::new("/var/lib/alcomd3-handoff");
    let cached = parent.join(format!("retirement-worker-{}", &digest[..32]));
    if !cached.try_exists()? {
        return Ok(false);
    }
    let (file, _) = alcomd_platform::open_plain_file(&cached)?;
    let metadata = file.metadata()?;
    let parent_metadata = std::fs::symlink_metadata(parent)?;
    ensure!(
        metadata.uid() == 0
            && metadata.mode() & 0o022 == 0
            && parent_metadata.is_dir()
            && parent_metadata.uid() == 0
            && parent_metadata.mode() & 0o022 == 0,
        "pending worker is not root protected"
    );
    ensure!(
        storage::hash(&file)?
            == storage::file_sha256(
                &installation.root.join("alcomd3-handoff"),
                256 * 1024 * 1024
            )?,
        "pending worker differs from the source package"
    );
    Ok(true)
}
fn source_helper(value: &Completion) -> PathBuf {
    value.installation.root.join("alcomd3-handoff")
}
fn protected_helper_hash(value: &Completion, root: &Path) -> Result<String> {
    let helper = source_helper(value);
    if helper.try_exists()? {
        let (file, _) = alcomd_platform::open_plain_file(&helper)?;
        let metadata = file.metadata()?;
        ensure!(
            metadata.uid() == 0 && metadata.mode() & 0o022 == 0,
            "installed source helper is not root protected"
        );
        for parent in helper.ancestors().skip(1) {
            let metadata = std::fs::symlink_metadata(parent)?;
            ensure!(
                metadata.is_dir() && metadata.uid() == 0 && metadata.mode() & 0o022 == 0,
                "source helper directory is writable by another account"
            );
        }
        return storage::hash(&file);
    }
    let inventory = read_machine::<Inventory>(&root.join("inventory.json"))?
        .context("source helper disappeared without retirement evidence")?;
    ensure!(
        read_machine::<super::RetirementPhase>(&root.join("retirement-intent.json"))?.is_some(),
        "source helper disappeared before retirement"
    );
    Ok(inventory.helper_sha256)
}

pub(super) fn send(value: &Completion) -> Result<u32> {
    let original = source_helper(value);
    let cached = Path::new("/var/lib/alcomd3-handoff").join(format!(
        "retirement-worker-{}",
        &installation_hash(value)?[..32]
    ));
    let helper = if original.try_exists()? {
        original
    } else {
        cached
    };
    let (image, _) = alcomd_platform::open_plain_file(&helper)?;
    let metadata = image.metadata()?;
    ensure!(
        metadata.uid() == 0 && metadata.mode() & 0o022 == 0,
        "source worker is writable by another account"
    );
    for parent in helper.ancestors().skip(1) {
        let metadata = std::fs::symlink_metadata(parent)?;
        ensure!(
            metadata.is_dir() && metadata.uid() == 0 && metadata.mode() & 0o022 == 0,
            "source worker parent is not root protected"
        );
    }
    let expected = storage::hash(&image)?;
    ensure!(
        storage::file_sha256(&std::env::current_exe()?, 256 * 1024 * 1024)? == expected,
        "staged helper differs from protected source package"
    );
    let mut worker = Command::new("pkexec")
        .arg(&helper)
        .arg("--machine-retirement-stdin")
        .arg("--requester-pid")
        .arg(std::process::id().to_string())
        .stdin(Stdio::piped())
        .spawn()
        .context("could not request source package retirement authorization")?;
    let bytes = serde_json::to_vec(value)?;
    let mut input = worker.stdin.take().context("retirement worker input")?;
    input.write_all(&(u32::try_from(bytes.len())?).to_le_bytes())?;
    input.write_all(&bytes)?;
    drop(input);
    match worker.wait()?.code() {
        Some(0) => Ok(0),
        Some(3) => Ok(3),
        Some(5) => Ok(5),
        _ => anyhow::bail!("source package retirement did not complete or was cancelled"),
    }
}

fn status(pid: u32) -> Result<(u32, u32, u32)> {
    let text = std::fs::read_to_string(format!("/proc/{pid}/status"))?;
    ensure!(text.len() <= 65536, "process status exceeds limit");
    let uid = text
        .lines()
        .find_map(|line| line.strip_prefix("Uid:"))
        .context("process UID missing")?;
    let mut uid = uid.split_whitespace();
    let real: u32 = uid.next().context("real UID missing")?.parse()?;
    let effective: u32 = uid.next().context("effective UID missing")?.parse()?;
    let parent: u32 = text
        .lines()
        .find_map(|line| line.strip_prefix("PPid:"))
        .context("process parent missing")?
        .trim()
        .parse()?;
    Ok((real, effective, parent))
}

pub fn worker(requester: u32) -> Result<u32> {
    let (_, effective, parent) = status(std::process::id())?;
    ensure!(
        effective == 0 && parent == requester,
        "retirement worker did not originate from the source process"
    );
    let (uid, effective, _) = status(requester)?;
    ensure!(
        uid == effective && uid >= 1000 && uid != 65534,
        "source process does not belong to a native user account"
    );
    // This kernel-owned procfs link refers to the mapped executable inode, even if the path was replaced.
    let process_image = File::open(format!("/proc/{requester}/exe"))?;
    let mut input = std::io::stdin().lock();
    let mut length = [0; 4];
    input.read_exact(&mut length)?;
    let length = u32::from_le_bytes(length) as usize;
    ensure!(
        length > 0 && length <= storage::RECORD_LIMIT as usize,
        "completion exceeds limit"
    );
    let mut bytes = vec![0; length];
    input.read_exact(&mut bytes)?;
    let value: Completion = serde_json::from_slice(&bytes)?;
    super::validate_completion(&value)?;
    ensure!(
        value.installation.scope == "deb",
        "unexpected package format"
    );
    let root = ledger(&value)?;
    let expected = protected_helper_hash(&value, &root)?;
    ensure!(
        storage::hash(&process_image)? == expected
            && storage::file_sha256(&std::env::current_exe()?, 256 * 1024 * 1024)? == expected,
        "source process does not execute the installed helper"
    );
    ensure!(
        status(requester)?.0 == uid,
        "source process identity changed"
    );
    let parent = Path::new("/var/lib/alcomd3-handoff");
    if !parent.try_exists()? {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new().mode(0o755).create(parent)?;
    }
    let metadata = std::fs::symlink_metadata(parent)?;
    ensure!(
        metadata.is_dir() && metadata.uid() == 0 && metadata.mode() & 0o022 == 0,
        "machine cache parent is not protected"
    );
    storage::prepare_private_root(&root)?;
    let cached = parent.join(format!(
        "retirement-worker-{}",
        &installation_hash(&value)?[..32]
    ));
    if !cached.try_exists()? {
        use std::os::unix::fs::OpenOptionsExt;
        let temporary = parent.join(format!(".worker-{}", uuid::Uuid::new_v4()));
        let mut source = File::open(format!("/proc/{}/exe", std::process::id()))?;
        let mut target = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o755)
            .open(&temporary)?;
        let size = std::io::copy(
            &mut std::io::Read::by_ref(&mut source).take(256 * 1024 * 1024 + 1),
            &mut target,
        )?;
        ensure!(size <= 256 * 1024 * 1024, "worker image exceeds limit");
        target.sync_all()?;
        drop(target);
        ensure!(
            storage::file_sha256(&temporary, 256 * 1024 * 1024)? == expected,
            "worker image changed"
        );
        alcomd_platform::publish_path_no_replace(&temporary, &cached)?;
        alcomd_platform::sync_directory(parent)?;
    }
    finish_authenticated(&value, &uid.to_string(), accounts()?, &root, &expected)
}

fn accounts() -> Result<BTreeSet<String>> {
    let (file, _) = alcomd_platform::open_plain_file(Path::new("/etc/passwd"))?;
    let metadata = file.metadata()?;
    ensure!(
        metadata.uid() == 0 && metadata.mode() & 0o022 == 0,
        "account database is not system owned"
    );
    let mut bytes = Vec::new();
    file.take(1024 * 1024 + 1).read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= 1024 * 1024, "account database exceeds limit");
    let text = String::from_utf8(bytes)?;
    let mut result = BTreeSet::new();
    for line in text.lines() {
        let fields: Vec<_> = line.split(':').collect();
        ensure!(fields.len() == 7, "unknown account database format");
        let uid: u32 = fields[2].parse()?;
        if uid < 1000 || uid == 65534 {
            continue;
        }
        let home = Path::new(fields[5]);
        ensure!(home.is_absolute(), "account home ownership unknown");
        if matches!(
            fields[6],
            "/usr/sbin/nologin" | "/sbin/nologin" | "/bin/false" | "/usr/bin/false"
        ) && !home.join(".local/share/ALCOMD3").try_exists()?
        {
            continue;
        }
        ensure!(
            home.try_exists()?,
            "account home unavailable; shared removal must wait"
        );
        result.insert(uid.to_string());
        ensure!(result.len() <= 1024, "too many native accounts");
    }
    Ok(result)
}

pub(super) fn verify_installation(record: &ProgramRetirement) -> Result<()> {
    let version = Command::new("dpkg-query")
        .args(["--show", "--showformat=${Version}", "--", "alcomd3"])
        .output()?;
    ensure!(
        version.status.success()
            && version.stdout == b"3.5.0-1"
            && alcomd_platform::open_plain_file(&record.executable)?.1
                == record.executable_identity,
        "source package changed after inventory"
    );
    let verify = Command::new("dpkg")
        .args(["--verify", "--", "alcomd3"])
        .output()?;
    ensure!(
        verify.status.success() && verify.stdout.is_empty(),
        "source package contains modified owned files"
    );
    ensure!(
        !alcomd_platform::observe_processes()
            .processes()
            .iter()
            .any(|process| process
                .executable()
                .is_some_and(|path| path == record.executable)),
        "a source desktop is still running"
    );
    Ok(())
}
pub(super) fn uninstall(record: &ProgramRetirement) -> Result<()> {
    let version = Command::new("dpkg-query")
        .args(["--show", "--showformat=${Version}", "--", "alcomd3"])
        .output()?;
    if !version.status.success() {
        ensure!(
            !record.executable.try_exists()?,
            "source executable remains without package ownership"
        );
        return Ok(());
    }
    verify_installation(record)?;
    // dpkg targets only this exact package; it refuses dependency breakage instead of removing reverse dependencies.
    let status = Command::new("dpkg")
        .args(["--purge", "--", "alcomd3"])
        .status()?;
    ensure!(
        status.success() && !record.executable.try_exists()?,
        "source package retirement left its owned executable"
    );
    Ok(())
}

use super::{Completion, Inventory, finish_authenticated, installation_hash, read_machine};
use crate::{retirement::ProgramRetirement, storage};
use anyhow::{Context, Result, ensure};
use std::{
    collections::BTreeSet,
    ffi::{OsStr, OsString},
    io::{Cursor, Read},
    path::{Path, PathBuf},
};
use windows_sys::Win32::{
    Foundation::{CloseHandle, LocalFree},
    Security::{
        Authorization::ConvertSidToStringSidW, GetTokenInformation, TOKEN_QUERY, TOKEN_USER,
        TokenUser,
    },
    System::Threading::{OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION},
};
use winreg::{
    RegKey,
    enums::{HKEY_LOCAL_MACHINE, KEY_READ},
};
const KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Uninstall\{3CA473A7-9CEA-4EB6-9949-803C3D0B8057}_is1";
fn ledger(value: &Completion) -> Result<PathBuf> {
    Ok(value
        .installation
        .root
        .parent()
        .context("machine installation parent")?
        .join(format!(
            ".alcomd3-handoff-machine-{}",
            &installation_hash(value)?[..32]
        )))
}
pub(super) fn pending(installation: &ProgramRetirement, digest: &str) -> Result<bool> {
    let root = installation
        .root
        .parent()
        .context("source installation parent")?
        .join(format!(".alcomd3-handoff-machine-{}", &digest[..32]));
    let cached = root.join("retirement-worker.exe");
    if !cached.try_exists()? {
        return Ok(false);
    }
    let file = alcomd_platform::open_windows_machine_installation_record(&cached)?;
    ensure!(
        storage::hash(&file)?
            == storage::file_sha256(
                &installation.root.join("alcomd3-handoff.exe"),
                256 * 1024 * 1024
            )?,
        "pending source worker changed"
    );
    Ok(true)
}
fn helper_hash(value: &Completion, root: &Path) -> Result<String> {
    let helper = value.installation.root.join("alcomd3-handoff.exe");
    if helper.try_exists()? {
        return storage::hash(&alcomd_platform::open_windows_machine_installation_record(
            &helper,
        )?);
    }
    let inventory = read_machine::<Inventory>(&root.join("inventory.json"))?
        .context("source helper disappeared without retirement evidence")?;

    Ok(inventory.helper_sha256)
}
pub(super) fn send(value: &Completion) -> Result<u32> {
    let root = ledger(value)?;
    let expected = helper_hash(value, &root)?;
    ensure!(
        storage::file_sha256(&std::env::current_exe()?, 256 * 1024 * 1024)? == expected,
        "staged helper differs from protected source helper"
    );
    for _ in 0..2 {
        let cached = root.join("retirement-worker.exe");
        let helper = if cached.try_exists()? {
            ensure!(
                storage::hash(&alcomd_platform::open_windows_machine_installation_record(
                    &cached
                )?)? == expected,
                "cached worker changed"
            );
            cached
        } else {
            value.installation.root.join("alcomd3-handoff.exe")
        };
        alcomd_platform::open_windows_machine_installation_record(&helper)?;
        let transfer = uuid::Uuid::new_v4().simple().to_string();
        let output = alcomd_platform::prepare_windows_machine_update(&transfer)?;
        let args = [
            OsString::from("--machine-retirement-transfer"),
            OsString::from(&transfer),
            OsString::from("--requester-pid"),
            OsString::from(std::process::id().to_string()),
        ];
        let args: Vec<&OsStr> = args.iter().map(OsString::as_os_str).collect();
        let worker = alcomd_platform::start_elevated_windows_program(
            &helper,
            helper.parent().context("helper parent")?,
            &args,
        )?;
        output.send(
            &worker,
            &serde_json::to_vec(value)?,
            Cursor::new(Vec::<u8>::new()),
            0,
        )?;
        match worker.wait_status()? {
            0 => return Ok(0),
            3 => return Ok(3),
            5 => return Ok(5),
            4 => continue,
            _ => anyhow::bail!("machine source retirement did not complete"),
        }
    }
    anyhow::bail!("retirement worker preparation did not finish")
}
pub fn worker(transfer: &str, pid: u32) -> Result<u32> {
    ensure!(
        alcomd_platform::windows_process_is_elevated()?,
        "system authorization required"
    );
    let mut input = alcomd_platform::receive_windows_machine_update(transfer, pid)?;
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
        value.installation.scope == "windows-all-users",
        "wrong machine format"
    );
    let root = ledger(&value)?;
    let expected = helper_hash(&value, &root)?;
    let processes = alcomd_platform::observe_processes();
    let process = processes
        .processes()
        .iter()
        .find(|process| process.pid() == pid)
        .context("source process exited")?;
    ensure!(
        storage::file_sha256(
            process
                .executable()
                .context("source executable unavailable")?,
            256 * 1024 * 1024
        )? == expected
            && storage::file_sha256(&std::env::current_exe()?, 256 * 1024 * 1024)? == expected,
        "caller does not execute the installed source helper"
    );
    let account = process_sid(pid)?;
    let accounts = accounts()?;
    if !root.try_exists()? {
        alcomd_platform::create_windows_machine_installation_directory(&root)?;
    }
    alcomd_platform::validate_windows_machine_installation_record_parent(
        &root.join("inventory.json"),
    )?;
    let cached = root.join("retirement-worker.exe");
    if !cached.try_exists()? {
        use std::io::Write;
        let (mut source, _) = alcomd_platform::open_plain_file(&std::env::current_exe()?)?;
        let temporary = root.join(format!(".worker-{}", uuid::Uuid::new_v4()));
        let mut output = alcomd_platform::create_windows_machine_installation_record(&temporary)?;
        let bytes = std::io::copy(
            &mut std::io::Read::by_ref(&mut source).take(256 * 1024 * 1024 + 1),
            &mut output,
        )?;
        ensure!(
            bytes <= 256 * 1024 * 1024,
            "worker executable exceeds limit"
        );
        output.flush()?;
        output.sync_all()?;
        drop(output);
        ensure!(
            storage::hash(&alcomd_platform::open_windows_machine_installation_record(
                &temporary
            )?)? == expected,
            "worker changed during protected retention"
        );
        alcomd_platform::publish_path_no_replace(&temporary, &cached)?;
        alcomd_platform::sync_directory(&root)?;
    }
    let (_, current_id) = alcomd_platform::open_plain_file(&std::env::current_exe()?)?;
    if alcomd_platform::open_plain_file(&cached)?.1 != current_id {
        return Ok(4);
    }
    finish_authenticated(&value, &account, accounts, &root, &expected)
}
fn process_sid(pid: u32) -> Result<String> {
    // SAFETY: Query-only handles refer to the live authenticated transfer process. Handle and
    // LocalAlloc ownership are released here; token memory remains alive during SID conversion.
    unsafe {
        let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        ensure!(!process.is_null(), "source identity unavailable");
        let mut token = std::ptr::null_mut();
        let opened = OpenProcessToken(process, TOKEN_QUERY, &mut token);
        CloseHandle(process);
        ensure!(opened != 0, "source token unavailable");
        let mut size = 0;
        GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut size);
        if size == 0 || size > 65536 {
            CloseHandle(token);
            anyhow::bail!("invalid source token");
        }
        let mut data = vec![0usize; (size as usize).div_ceil(std::mem::size_of::<usize>())];
        let read = GetTokenInformation(token, TokenUser, data.as_mut_ptr().cast(), size, &mut size);
        CloseHandle(token);
        ensure!(read != 0, "source token unreadable");
        let user = &*(data.as_ptr() as *const TOKEN_USER);
        let mut sid = std::ptr::null_mut();
        ensure!(
            ConvertSidToStringSidW(user.User.Sid, &mut sid) != 0,
            "source SID unavailable"
        );
        let mut count = 0;
        while count < 200 && *sid.add(count) != 0 {
            count += 1;
        }
        let result = String::from_utf16(std::slice::from_raw_parts(sid, count));
        LocalFree(sid.cast());
        Ok(result?)
    }
}
fn accounts() -> Result<BTreeSet<String>> {
    let key = RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey_with_flags(
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList",
        KEY_READ,
    )?;
    let mut accounts = BTreeSet::new();
    for sid in key.enum_keys() {
        let sid = sid?;
        if matches!(sid.as_str(), "S-1-5-18" | "S-1-5-19" | "S-1-5-20") {
            continue;
        }
        ensure!(
            sid.starts_with("S-1-5-21-") || sid.starts_with("S-1-12-1-"),
            "unknown OS account requires review before removal"
        );
        let profile = key.open_subkey_with_flags(&sid, KEY_READ)?;
        let location: String = profile.get_value("ProfileImagePath")?;
        ensure!(!location.is_empty(), "profile ownership unknown");
        accounts.insert(sid);
        ensure!(accounts.len() <= 1024, "too many profiles");
    }
    Ok(accounts)
}
fn parse_uninstaller_command(command: &str) -> Result<PathBuf> {
    let path = PathBuf::from(
        command
            .strip_prefix('"')
            .and_then(|value| value.strip_suffix('"'))
            .context("source uninstall command has unsupported arguments")?,
    );
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .context("source uninstaller name missing")?
        .to_ascii_lowercase();
    let digits = name
        .strip_prefix("unins")
        .and_then(|name| name.strip_suffix(".exe"))
        .context("unexpected source uninstaller")?;
    ensure!(
        path.is_absolute() && digits.len() == 3 && digits.bytes().all(|byte| byte.is_ascii_digit()),
        "unexpected source uninstaller"
    );
    Ok(path)
}
pub(super) fn verify_installation(record: &ProgramRetirement) -> Result<()> {
    let read = |name| alcomd_platform::read_windows_installation_registry_string(true, KEY, name);
    ensure!(
        read("DisplayVersion")?.as_deref() == Some("3.5.0")
            && alcomd_platform::resolve_plain_storage_directory(Path::new(
                read("Inno Setup: App Path")?
                    .as_deref()
                    .context("source registration disappeared")?
            ))?
            .0 == record.root
            && alcomd_platform::open_plain_file(&record.executable)?.1
                == record.executable_identity,
        "machine source installation changed"
    );
    let uninstaller = record
        .uninstaller
        .as_ref()
        .context("source uninstaller missing")?;
    let registered_uninstaller = parse_uninstaller_command(
        &read("UninstallString")?.context("source uninstall registration disappeared")?,
    )?;
    ensure!(
        storage::same_location(uninstaller, &registered_uninstaller)?
            && uninstaller.parent().is_some_and(|parent| storage::same_location(parent, &record.root).unwrap_or(false))
            && record.executable.parent().is_some_and(|parent| storage::same_location(parent, &record.root).unwrap_or(false)),
        "source uninstaller is outside the exact registered installation"
    );
    // Completion is unprivileged input: the elevated worker independently enforces machine trust.
    alcomd_platform::open_windows_machine_installation_record(uninstaller)?;
    alcomd_platform::open_windows_machine_installation_record(&record.executable)?;
    ensure!(
        storage::file_sha256(uninstaller, 256 * 1024 * 1024)?
            == *record
                .uninstaller_sha256
                .as_ref()
                .context("source uninstaller digest missing")?,
        "source uninstaller changed"
    );
    ensure!(
        !alcomd_platform::observe_processes()
            .processes()
            .iter()
            .any(|process| process
                .executable()
                .is_some_and(|path| path == record.executable)
                || (process.executable().is_none()
                    && process.name().to_string_lossy().eq_ignore_ascii_case(
                        record
                            .executable
                            .file_name()
                            .unwrap_or_default()
                            .to_string_lossy()
                            .as_ref()
                    ))),
        "source desktop still running or identity unknown"
    );
    Ok(())
}
pub(super) fn uninstall(record: &ProgramRetirement) -> Result<()> {
    let read = |name| alcomd_platform::read_windows_installation_registry_string(true, KEY, name);
    if read("Inno Setup: App Path")?.is_none() {
        ensure!(
            !record.executable.try_exists()?
                && record
                    .uninstaller
                    .as_ref()
                    .is_none_or(|path| !path.exists()),
            "source program residue remains"
        );
        return Ok(());
    }
    verify_installation(record)?;
    let uninstaller = record
        .uninstaller
        .as_ref()
        .context("source uninstaller missing")?;
    use std::os::windows::process::CommandExt;
    let status = std::process::Command::new(uninstaller)
        .args(["/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART"])
        .creation_flags(0x08000000)
        .status()?;
    ensure!(
        status.success()
            && read("Inno Setup: App Path")?.is_none()
            && !record.executable.try_exists()?
            && !uninstaller.try_exists()?,
        "source machine program or registration residue remains"
    );
    Ok(())
}

#[cfg(test)]
mod identity_tests {
    use super::*;
    #[test]
    fn elevated_worker_accepts_only_a_plain_registered_inno_uninstaller_command() {
        assert!(parse_uninstaller_command(r#""C:\Program Files\ALCOMD3\unins000.exe""#).is_ok());
        for command in [
            r#""C:\Users\user\malicious.exe""#,
            r#""C:\Program Files\ALCOMD3\unins000.exe" /SILENT"#,
            r#""unins000.exe""#,
        ] {
            assert!(parse_uninstaller_command(command).is_err());
        }
    }
    #[test]
    fn account_identity_comes_from_the_actual_process_token() -> Result<()> {
        assert_eq!(
            process_sid(std::process::id())?,
            alcomd_platform::windows_current_account_sid()?
        );
        assert!(process_sid(u32::MAX).is_err());
        Ok(())
    }
}

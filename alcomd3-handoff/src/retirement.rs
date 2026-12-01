//! Only the source release may decide whether its exact program instance can retire.
use crate::{RunnerRequest, storage};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProgramRetirement {
    pub(crate) scope: String,
    pub(crate) executable: PathBuf,
    pub(crate) executable_identity: Vec<u8>,
    pub(crate) uninstaller: Option<PathBuf>,
    pub(crate) uninstaller_sha256: Option<String>,
    pub(crate) root: PathBuf,
}

#[cfg(windows)]
const KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Uninstall\{3CA473A7-9CEA-4EB6-9949-803C3D0B8057}_is1";

pub fn capture(request: &RunnerRequest, transaction: &Path) -> Result<ProgramRetirement> {
    let path = transaction.join("program-retirement.json");
    if let Some(record) = storage::read_optional::<ProgramRetirement>(&path)? {
        ensure!(
            record.scope == request.scope && record.executable == request.source_executable,
            "retirement record belongs to another source"
        );
        return Ok(record);
    }
    let record = observe(&request.scope, &request.source_executable)?;
    storage::write_private_json(transaction, "program-retirement.json", &record)?;
    Ok(record)
}

pub(crate) fn observe(scope: &str, source_executable: &Path) -> Result<ProgramRetirement> {
    let (_, identity) = if source_executable.is_dir() {
        alcomd_platform::resolve_plain_storage_directory(source_executable)?
    } else {
        let (_, identity) = alcomd_platform::open_plain_file(source_executable)?;
        (source_executable.to_owned(), identity)
    };
    let record = ProgramRetirement {
        scope: scope.to_owned(),
        executable: source_executable.to_owned(),
        executable_identity: identity,
        uninstaller: None,
        uninstaller_sha256: None,
        root: source_executable
            .parent()
            .context("program parent")?
            .to_owned(),
    };
    #[cfg(windows)]
    let mut record = record;
    #[cfg(windows)]
    {
        let machine = scope == "windows-all-users";
        ensure!(
            alcomd_platform::read_windows_installation_registry_string(
                !machine,
                KEY,
                "Inno Setup: App Path"
            )?
            .is_none(),
            "both source installation scopes are registered"
        );
        let value = |name| {
            alcomd_platform::read_windows_installation_registry_string(machine, KEY, name)?
                .context("source installation is no longer registered")
        };
        ensure!(
            value("DisplayVersion")? == "3.5.0",
            "source program is not registered as 3.5.0"
        );
        let registered = alcomd_platform::resolve_plain_storage_directory(Path::new(&value(
            "Inno Setup: App Path",
        )?))?
        .0;
        ensure!(
            registered == record.root,
            "source executable belongs to another registered installation"
        );
        let command = value("UninstallString")?;
        let (uninstaller, sha256) = observe_uninstaller(&command, &record.root)?;
        record.uninstaller_sha256 = Some(sha256);
        record.uninstaller = Some(uninstaller);
    }
    Ok(record)
}

#[cfg(windows)]
fn observe_uninstaller(command: &str, root: &Path) -> Result<(PathBuf, String)> {
    let uninstaller = PathBuf::from(
        command
            .strip_prefix('"')
            .and_then(|value| value.strip_suffix('"'))
            .context("source uninstaller command has unsupported arguments")?,
    );
    let uninstaller = storage::normalize_location(&uninstaller)?;
    ensure!(
        uninstaller.parent() == Some(root),
        "source uninstaller belongs to another directory"
    );
    let name = uninstaller
        .file_name()
        .and_then(|value| value.to_str())
        .context("uninstaller name")?
        .to_ascii_lowercase();
    let digits = name
        .strip_prefix("unins")
        .and_then(|name| name.strip_suffix(".exe"))
        .context("unexpected source uninstaller")?;
    ensure!(
        digits.len() == 3 && digits.bytes().all(|byte| byte.is_ascii_digit()),
        "unexpected source uninstaller name"
    );
    let sha256 = storage::file_sha256(&uninstaller, 256 * 1024 * 1024)?;
    Ok((uninstaller, sha256))
}

/// Returns false while machine installation ownership still requires other accounts.
pub fn retire(record: &ProgramRetirement) -> Result<bool> {
    if matches!(record.scope.as_str(), "windows-all-users" | "deb") {
        return Ok(false);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        ensure!(
            record.scope == "windows-current-user",
            "unsupported source retirement scope"
        );
        let registered = alcomd_platform::read_windows_installation_registry_string(
            false,
            KEY,
            "Inno Setup: App Path",
        )?;
        if registered.is_none() {
            ensure!(
                !record.executable.try_exists()?
                    && record
                        .uninstaller
                        .as_ref()
                        .is_none_or(|path| !path.exists()),
                "unregistered source still has owned program entries"
            );
            return Ok(true);
        }
        ensure!(
            alcomd_platform::resolve_plain_storage_directory(Path::new(
                registered.as_deref().context("source registration")?
            ))?
            .0 == record.root,
            "source registration changed"
        );
        ensure!(
            alcomd_platform::open_plain_file(&record.executable)?.1 == record.executable_identity,
            "source executable changed before uninstall"
        );
        let uninstaller = record
            .uninstaller
            .as_ref()
            .context("missing paired source uninstaller")?;
        ensure!(
            storage::file_sha256(uninstaller, 256 * 1024 * 1024)?
                == *record
                    .uninstaller_sha256
                    .as_ref()
                    .context("missing source uninstaller evidence")?,
            "paired source uninstaller changed"
        );
        ensure!(
            !alcomd_platform::observe_processes()
                .processes()
                .iter()
                .any(|process| process.executable().is_some_and(|path| {
                    storage::same_location(path, &record.executable).unwrap_or(false)
                })),
            "source application restarted before retirement"
        );
        let status = std::process::Command::new(uninstaller)
            .args(["/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART"])
            .creation_flags(0x08000000)
            .status()?;
        ensure!(status.success(), "source uninstaller did not complete");
        ensure!(
            alcomd_platform::read_windows_installation_registry_string(
                false,
                KEY,
                "Inno Setup: App Path"
            )?
            .is_none()
                && !record.executable.try_exists()?
                && !uninstaller.try_exists()?,
            "paired source uninstaller left owned program entries"
        );
        Ok(true)
    }
    #[cfg(not(windows))]
    {
        // The signed product bridge replaces portable programs only after preserving recovery.
        let current_identity = if record.executable.is_dir() {
            alcomd_platform::resolve_plain_storage_directory(&record.executable)?.1
        } else {
            alcomd_platform::open_plain_file(&record.executable)?.1
        };
        ensure!(
            current_identity != record.executable_identity,
            "source portable program has not been replaced"
        );
        Ok(true)
    }
}

#[cfg(target_os = "linux")]
pub fn retain_deb_package(request: &RunnerRequest, transaction: &Path) -> Result<()> {
    if request.scope != "deb" {
        return Ok(());
    }
    let version_output = std::process::Command::new("dpkg-query")
        .args(["--show", "--showformat=${Version}", "--", "alcomd3"])
        .output()?;
    ensure!(
        version_output.status.success() && version_output.stdout == b"3.5.0-1",
        "installed source package is not 3.5.0-1"
    );
    let owner_output = std::process::Command::new("dpkg-query")
        .args(["--search", "--"])
        .arg(&request.source_executable)
        .output()?;
    ensure!(
        owner_output.status.success()
            && String::from_utf8(owner_output.stdout)?.trim()
                == format!("alcomd3: {}", request.source_executable.display()),
        "source program is not owned by the expected package"
    );
    let directory = transaction.join("package-recovery");
    storage::prepare_private_root(&directory)?;
    let package = directory.join("alcomd3_3.5.0-1_amd64.deb");
    let record_path = transaction.join("package-recovery.json");
    if let Some(record) = storage::read_optional::<serde_json::Value>(&record_path)? {
        ensure!(
            record["schema"] == 1
                && record["package"] == serde_json::to_value(&package)?
                && record["sha256"] == storage::file_sha256(&package, 512 * 1024 * 1024)?,
            "retained source package changed"
        );
        return Ok(());
    }
    if !package.try_exists()? {
        let status = std::process::Command::new("apt-get")
            .args(["download", "--", "alcomd3=3.5.0-1"])
            .current_dir(&directory)
            .stdin(std::process::Stdio::null())
            .status()?;
        ensure!(
            status.success(),
            "the exact source package could not be retained; no v4 installation has started"
        );
    }
    let metadata = std::process::Command::new("dpkg-deb")
        .args([
            "--show",
            "--showformat=${Package} ${Version} ${Architecture}",
        ])
        .arg(&package)
        .output()?;
    ensure!(
        metadata.status.success() && metadata.stdout == b"alcomd3 3.5.0-1 amd64",
        "retained package has a different identity"
    );
    let extracted = directory.join(format!(".verify-{}", uuid::Uuid::new_v4()));
    let status = std::process::Command::new("dpkg-deb")
        .arg("--extract")
        .arg(&package)
        .arg(&extracted)
        .status()?;
    ensure!(
        status.success(),
        "retained source package could not be checked"
    );
    let relative = request
        .source_executable
        .strip_prefix("/")
        .context("source package program path must be absolute")?;
    ensure!(
        storage::file_sha256(&extracted.join(relative), 512 * 1024 * 1024)?
            == storage::file_sha256(&request.source_executable, 512 * 1024 * 1024)?,
        "retained package does not contain the original executable"
    );
    storage::write_private_json(
        transaction,
        "package-recovery.json",
        &serde_json::json!({"schema":1,"package":package,"sha256":storage::file_sha256(&package,512*1024*1024)?}),
    )?;
    Ok(())
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    fn fixture() -> Result<tempfile::TempDir> {
        Ok(tempfile::tempdir_in(
            alcomd_platform::local_app_data_directory()?,
        )?)
    }

    #[test]
    fn quoted_uninstaller_normalizes_actual_windows_prefix() -> Result<()> {
        let directory = fixture()?;
        let uninstaller = directory.path().join("unins000.exe");
        std::fs::write(&uninstaller, b"paired source uninstaller")?;
        let root = storage::normalize_location(directory.path())?;
        assert_ne!(uninstaller.parent(), Some(root.as_path()));
        let (observed, sha256) =
            observe_uninstaller(&format!("\"{}\"", uninstaller.display()), &root)?;
        assert_eq!(observed.parent(), Some(root.as_path()));
        assert_eq!(observed, storage::normalize_location(&uninstaller)?);
        assert_eq!(sha256, storage::file_sha256(&uninstaller, 1024)?);
        assert_eq!(
            observe_uninstaller(&format!("\"{}\"", observed.display()), &root)?,
            (observed, sha256)
        );
        Ok(())
    }

    #[test]
    fn uninstaller_from_another_actual_directory_is_rejected() -> Result<()> {
        let source = fixture()?;
        let other = fixture()?;
        let uninstaller = other.path().join("unins000.exe");
        std::fs::write(&uninstaller, b"another installation")?;
        let root = storage::normalize_location(source.path())?;
        let error =
            observe_uninstaller(&format!("\"{}\"", uninstaller.display()), &root).unwrap_err();
        assert!(error.to_string().contains("another directory"));
        Ok(())
    }

    #[test]
    fn uninstaller_command_arguments_are_rejected() -> Result<()> {
        let directory = fixture()?;
        let uninstaller = directory.path().join("unins000.exe");
        std::fs::write(&uninstaller, b"paired source uninstaller")?;
        let root = storage::normalize_location(directory.path())?;
        for command in [
            uninstaller.display().to_string(),
            format!("\"{}\" /SILENT", uninstaller.display()),
            format!("\"{} /SILENT\"", uninstaller.display()),
            format!("\"{}\" \"/SILENT\"", uninstaller.display()),
        ] {
            assert!(observe_uninstaller(&command, &root).is_err(), "{command}");
        }
        Ok(())
    }

    #[test]
    fn uninstaller_names_remain_exactly_three_ascii_digits() -> Result<()> {
        let directory = fixture()?;
        let root = storage::normalize_location(directory.path())?;
        for name in [
            "setup.exe",
            "unins.exe",
            "unins0.exe",
            "unins0000.exe",
            "uninsabc.exe",
            "unins001.exe.bak",
        ] {
            let uninstaller = directory.path().join(name);
            std::fs::write(&uninstaller, b"not the paired uninstaller")?;
            let error =
                observe_uninstaller(&format!("\"{}\"", uninstaller.display()), &root).unwrap_err();
            assert!(error.to_string().contains("unexpected source uninstaller"));
        }
        Ok(())
    }
}

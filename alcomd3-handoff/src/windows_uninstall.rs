//! Private completion boundary for the paired Windows Inno uninstaller.
use anyhow::{Result, ensure};
use std::{process::ExitStatus, time::Duration};

#[cfg(windows)]
use crate::retirement::ProgramRetirement;

#[cfg(windows)]
const COMPLETION_TIMEOUT: Duration = Duration::from_secs(30);
#[cfg(windows)]
const POLL_INTERVAL: Duration = Duration::from_millis(50);

#[cfg(windows)]
fn owned_entries_removed(record: &ProgramRetirement, machine: bool, key: &str) -> Result<bool> {
    let registered = alcomd_platform::read_windows_installation_registry_string(
        machine,
        key,
        "Inno Setup: App Path",
    )?
    .is_some();
    let executable_exists = record.executable.try_exists()?;
    let uninstaller_exists = record
        .uninstaller
        .as_ref()
        .map(|path| path.try_exists())
        .transpose()?
        .unwrap_or(false);
    Ok(!registered && !executable_exists && !uninstaller_exists)
}

#[cfg(windows)]
pub(crate) fn wait_for_removal(record: &ProgramRetirement, machine: bool, key: &str) -> Result<()> {
    wait_until_removed(
        || owned_entries_removed(record, machine, key),
        COMPLETION_TIMEOUT,
        POLL_INTERVAL,
    )
}

#[cfg(windows)]
pub(crate) fn finish(
    status: ExitStatus,
    record: &ProgramRetirement,
    machine: bool,
    key: &str,
) -> Result<()> {
    wait_after_success(
        status,
        || owned_entries_removed(record, machine, key),
        COMPLETION_TIMEOUT,
        POLL_INTERVAL,
    )
}

fn wait_after_success(
    status: ExitStatus,
    removed: impl FnMut() -> Result<bool>,
    timeout: Duration,
    poll_interval: Duration,
) -> Result<()> {
    ensure!(status.success(), "source uninstaller did not complete");
    wait_until_removed(removed, timeout, poll_interval)
}

fn wait_until_removed(
    mut removed: impl FnMut() -> Result<bool>,
    timeout: Duration,
    poll_interval: Duration,
) -> Result<()> {
    // Inno's TEMP clone deletes the original uninstaller after its process returns.
    // https://jrsoftware.org/inno-setup/documentation/topic_uninstexitcodes.htm
    let deadline = std::time::Instant::now() + timeout;
    loop {
        if removed()? {
            return Ok(());
        }
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        ensure!(
            !remaining.is_zero(),
            "source program or registration residue remains after waiting for uninstall completion"
        );
        std::thread::sleep(poll_interval.min(remaining));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{cell::Cell, io, path::PathBuf, sync::mpsc};

    fn status(code: u32) -> ExitStatus {
        #[cfg(windows)]
        {
            use std::os::windows::process::ExitStatusExt;
            ExitStatus::from_raw(code)
        }
        #[cfg(unix)]
        {
            use std::os::unix::process::ExitStatusExt;
            ExitStatus::from_raw((code as i32) << 8)
        }
    }

    fn removed(paths: &[PathBuf]) -> Result<bool> {
        let mut all_removed = true;
        for path in paths {
            all_removed &= !path.try_exists()?;
        }
        Ok(all_removed)
    }

    #[test]
    fn waits_for_clone_to_remove_uninstaller_after_successful_exit() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let paths =
            ["registration", "source-gui", "uninstaller"].map(|name| directory.path().join(name));
        for path in &paths {
            std::fs::write(path, b"owned")?;
        }
        std::fs::remove_file(&paths[0])?;
        std::fs::remove_file(&paths[1])?;
        let (proceed, clone_ready) = mpsc::sync_channel(0);
        let uninstaller = paths[2].clone();
        let clone = std::thread::spawn(move || -> io::Result<()> {
            clone_ready.recv().expect("first completion observation");
            std::fs::remove_file(uninstaller)
        });
        let observations = Cell::new(0);
        let result = wait_after_success(
            status(0),
            || {
                let all_removed = removed(&paths)?;
                if observations.get() == 0 {
                    assert!(
                        !all_removed,
                        "the first observation must precede clone cleanup"
                    );
                    proceed.send(()).expect("uninstaller clone ready");
                }
                observations.set(observations.get() + 1);
                Ok(all_removed)
            },
            Duration::from_secs(2),
            Duration::from_millis(1),
        );
        clone.join().expect("uninstaller clone did not panic")?;
        result?;
        assert!(observations.get() >= 2);
        assert!(removed(&paths)?);
        Ok(())
    }

    #[test]
    fn every_permanent_owned_entry_prevents_completion() -> Result<()> {
        for name in ["registration", "source-gui", "uninstaller"] {
            let directory = tempfile::tempdir()?;
            let path = directory.path().join(name);
            std::fs::write(&path, b"owned")?;
            let error = wait_until_removed(
                || removed(std::slice::from_ref(&path)),
                Duration::ZERO,
                Duration::from_millis(1),
            )
            .unwrap_err();
            assert!(error.to_string().contains("residue remains"));
            assert_eq!(std::fs::read(path)?, b"owned");
        }
        Ok(())
    }

    #[test]
    fn observation_errors_fail_without_retry_or_success() {
        let observations = Cell::new(0);
        let error = wait_until_removed(
            || {
                observations.set(observations.get() + 1);
                Err(io::Error::from(io::ErrorKind::PermissionDenied).into())
            },
            Duration::from_secs(2),
            Duration::from_millis(1),
        )
        .unwrap_err();
        assert_eq!(
            error.downcast_ref::<io::Error>().unwrap().kind(),
            io::ErrorKind::PermissionDenied
        );
        assert_eq!(observations.get(), 1);
    }

    #[test]
    fn nonzero_uninstaller_exit_fails_before_observing_removal() {
        for code in [1, 2, 7, 255] {
            let error = wait_after_success(
                status(code),
                || panic!("a failed uninstaller must not proceed to completion waiting"),
                Duration::ZERO,
                Duration::from_millis(1),
            )
            .unwrap_err();
            assert!(error.to_string().contains("uninstaller did not complete"));
        }
    }
}

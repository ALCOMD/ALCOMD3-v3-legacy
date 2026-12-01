//! One-time ALCOMD3-owned handoff. No v4 database writes occur in this process.
mod cleanup;
mod cleanup_schema;
#[allow(dead_code)]
mod external_mcp;
mod health;
pub mod machine;
mod no_source;
pub mod offer;
pub use no_source::run_no_source;
pub use no_source::{NoSourceCandidate, pending_no_source, stage_no_source, wait_no_source_ack};
mod retirement;

#[cfg(any(target_os = "macos", test))]
mod macos;

mod snapshot;
mod source;
pub mod storage;
mod transaction;

#[cfg(any(windows, test))]
mod windows_uninstall;

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use uuid::Uuid;

pub use source::needs_discord_consent;
pub use source::public_error as source_error_message;
pub use transaction::run;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RunnerRequest {
    pub schema: u32,
    pub transaction_id: Uuid,
    pub source_root: PathBuf,
    pub source_executable: PathBuf,
    pub source_pid: u32,
    pub scope: String,
    pub bridge_executable: PathBuf,
    pub bridge_sha256: String,
    pub manifest: PathBuf,
    pub manifest_signature: PathBuf,
    pub target_data_directory: PathBuf,
    pub transfer_credentials: bool,
    pub discord_consent_digest: Option<String>,
}

/// Private macOS retirement entry. Ordinary profile and state initialization never run here.
pub fn macos_retirement_worker(path: &Path, sha256: &str) -> Result<serde_json::Value> {
    #[cfg(target_os = "macos")]
    {
        macos::retirement_worker(path, sha256)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (path, sha256);
        anyhow::bail!("macOS retirement requires macOS");
    }
}

/// Copy the version-bound helper out of an AppImage mount before its GUI exits.
pub struct StagedHelper {
    pub child: std::process::Child,
    pub ack: PathBuf,
    pub nonce: Uuid,
    pub transaction_id: Uuid,
    pub request_sha256: String,
}

pub fn stage_and_spawn(request_path: &Path, installed_helper: &Path) -> Result<StagedHelper> {
    let request: RunnerRequest = storage::read_private_json(request_path)?;
    ensure!(request.schema == 1, "unsupported handoff request");
    stage_helper(request_path, installed_helper, false)
}

pub(crate) fn stage_helper(
    request_path: &Path,
    installed_helper: &Path,
    no_source: bool,
) -> Result<StagedHelper> {
    let request_value: serde_json::Value = storage::read_private_json(request_path)?;
    let transaction_id = serde_json::from_value(request_value["transactionId"].clone())?;
    let request_sha256 = storage::file_sha256(request_path, storage::RECORD_LIMIT)?;
    let root = request_path.parent().context("request parent")?;
    storage::verify_private_root(root)?;
    let staged = root.join(format!("alcomd3-handoff{}", std::env::consts::EXE_SUFFIX));
    let expected = storage::file_sha256(installed_helper, 256 * 1024 * 1024)?;
    if staged.try_exists()? {
        ensure!(
            storage::file_sha256(&staged, 256 * 1024 * 1024)? == expected,
            "staged helper differs"
        );
    } else {
        let (mut source, _) = alcomd_platform::open_plain_file(installed_helper)?;
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o700);
        }
        let mut file = options.open(&staged)?;
        let copied = std::io::copy(
            &mut std::io::Read::take(std::io::Read::by_ref(&mut source), 256 * 1024 * 1024 + 1),
            &mut file,
        )?;
        ensure!(
            copied <= 256 * 1024 * 1024,
            "helper image exceeds its staging limit"
        );
        file.sync_all()?;
        drop(file);
        ensure!(
            storage::file_sha256(&staged, 256 * 1024 * 1024)? == expected,
            "helper changed during staging"
        );
        alcomd_platform::sync_directory(root)?;
    }
    let nonce = Uuid::new_v4();
    let observed = alcomd_platform::observe_processes();
    let caller = observed
        .processes()
        .iter()
        .find(|process| process.pid() == std::process::id())
        .context("source process identity unavailable")?;
    let child = std::process::Command::new(staged)
        .arg(if no_source {
            "--confirm-no-source"
        } else {
            "--request"
        })
        .arg(request_path)
        .arg("--ack-nonce")
        .arg(nonce.to_string())
        .arg("--source-pid")
        .arg(std::process::id().to_string())
        .arg("--source-start-time")
        .arg(caller.start_time().to_string())
        .env_remove("ALCOMD3_MCP_BEARER_TOKEN")
        .env_remove("ALCOMD_MCP_CLIENT_CREDENTIAL")
        .stdin(std::process::Stdio::null())
        .spawn()
        .context("could not start the retained handoff helper")?;
    Ok(StagedHelper {
        child,
        ack: root.join(format!("ready-{nonce}.json")),
        nonce,
        transaction_id,
        request_sha256,
    })
}

pub fn target_data_directory() -> Result<PathBuf> {
    Ok(
        alcomd_platform::state_database_location(&alcomd_platform::DataConfig::default())?
            .parent()
            .context("state parent")?
            .to_owned(),
    )
}

pub fn export_source(
    source_root: &Path,
    output: &Path,
    transfer_credentials: bool,
    transaction: Option<Uuid>,
) -> Result<std::collections::BTreeMap<&'static str, usize>> {
    source::export(source_root, output, transfer_credentials, transaction)
}

pub fn inventory_source(source_root: &Path) -> Result<serde_json::Value> {
    source::inventory(source_root)
}

/// The source application reads only its own pending transaction before opening its database.
pub fn pending_request(source_root: &Path) -> Result<Option<PathBuf>> {
    let parent = source_root
        .parent()
        .context("source parent")?
        .join(".alcomd3-handoff");
    match std::fs::symlink_metadata(&parent) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
        Ok(_) => storage::verify_private_root(&parent)?,
    }
    let mut selected = None;
    for (number, entry) in std::fs::read_dir(&parent)?.enumerate() {
        ensure!(number < 4096, "handoff storage has too many entries");
        let entry = entry?;
        if !entry.file_type()?.is_dir() {
            continue;
        }
        let root = entry.path();
        if root
            .file_name()
            .and_then(|name| name.to_str())
            .and_then(|name| Uuid::parse_str(name).ok())
            .is_none()
        {
            continue;
        }
        storage::verify_private_root(&root)?;

        let Some(pending) =
            storage::read_optional::<serde_json::Value>(&root.join("pending.json"))?
        else {
            continue;
        };
        let request_path = root.join("request.json");
        let bytes = storage::read_private_bytes(&request_path, storage::RECORD_LIMIT)?;
        let request: RunnerRequest = serde_json::from_slice(&bytes)?;
        ensure!(
            request.schema == 1
                && storage::same_location(&request.source_root, source_root)?
                && pending["schema"] == 1
                && pending["transactionId"] == request.transaction_id.to_string()
                && pending["requestSha256"] == storage::sha256(&bytes),
            "pending handoff evidence differs"
        );
        let terminal = storage::read_optional::<serde_json::Value>(&root.join("completed.json"))?
            .or(storage::read_optional::<serde_json::Value>(
                &root.join("cancelled.json"),
            )?);
        if let Some(terminal) = terminal {
            ensure!(
                terminal["schema"] == 1
                    && terminal["transactionId"] == request.transaction_id.to_string()
                    && terminal["requestSha256"] == storage::sha256(&bytes)
                    && matches!(terminal["phase"].as_str(), Some("completed" | "cancelled")),
                "terminal handoff evidence differs"
            );
            continue;
        }
        ensure!(
            selected.is_none(),
            "multiple unfinished handoffs require recovery"
        );
        selected = Some(request_path);
    }
    Ok(selected)
}

#[cfg(test)]
mod recovery_tests {
    use super::*;
    #[test]
    fn arbitrary_completion_file_cannot_unlock_a_pending_source() -> Result<()> {
        #[cfg(windows)]
        let parent = alcomd_platform::local_app_data_directory()?;
        #[cfg(not(windows))]
        let parent = std::env::temp_dir();
        let fixture = tempfile::tempdir_in(parent)?;
        let source = fixture.path().join("source");
        storage::prepare_private_root(&source)?;
        let parent = fixture.path().join(".alcomd3-handoff");
        let root = storage::create_transaction(&parent)?;
        let request = RunnerRequest {
            schema: 1,
            transaction_id: Uuid::new_v4(),
            source_root: source.clone(),
            source_executable: fixture.path().join("old-program"),
            source_pid: 1,
            scope: "appimage".into(),
            bridge_executable: root.join("bridge"),
            bridge_sha256: "a".repeat(64),
            manifest: root.join("manifest.json"),
            manifest_signature: root.join("manifest.sig"),
            target_data_directory: fixture.path().join("v4"),
            transfer_credentials: false,
            discord_consent_digest: None,
        };
        let request_path = storage::write_private_json(&root, "request.json", &request)?;
        let request_sha256 = storage::file_sha256(&request_path, storage::RECORD_LIMIT)?;
        storage::write_private_json(
            &root,
            "pending.json",
            &serde_json::json!({"schema":1,"transactionId":request.transaction_id,"requestSha256":request_sha256}),
        )?;
        assert_eq!(pending_request(&source)?, Some(request_path));
        storage::write_private_json(
            &root,
            "completed.json",
            &serde_json::json!({"schema":1,"transactionId":Uuid::new_v4(),"phase":"completed"}),
        )?;
        assert!(pending_request(&source).is_err());
        Ok(())
    }
}

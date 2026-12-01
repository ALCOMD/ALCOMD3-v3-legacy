//! Explicit current-account proof for a shared source installation with no source data.
use crate::{StagedHelper, machine, retirement, storage};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use uuid::Uuid;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct EmptySource {
    directory_identity: Option<Vec<u8>>,
}
fn empty_source(path: &Path) -> Result<Option<EmptySource>> {
    match std::fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Some(EmptySource {
            directory_identity: None,
        })),
        Err(error) => Err(error.into()),
        Ok(_) => {
            let (_, identity) = alcomd_platform::resolve_plain_storage_directory(path)?;
            if std::fs::read_dir(path)?.next().is_some() {
                return Ok(None);
            }
            ensure!(
                alcomd_platform::resolve_plain_storage_directory(path)?.1 == identity,
                "source directory changed"
            );
            Ok(Some(EmptySource {
                directory_identity: Some(identity),
            }))
        }
    }
}
fn verify_empty(path: &Path, expected: &EmptySource) -> Result<()> {
    ensure!(
        empty_source(path)?.as_ref() == Some(expected),
        "source data appeared or its directory identity changed"
    );
    Ok(())
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Request {
    schema: u32,
    transaction_id: Uuid,
    source_root: PathBuf,
    empty_source: EmptySource,
    installation: retirement::ProgramRetirement,
}
/// Captured before loading any source settings or opening its database.
pub struct NoSourceCandidate {
    request: Request,
    request_path: Option<PathBuf>,
}

impl NoSourceCandidate {
    pub fn requires_resume(&self) -> bool {
        self.request_path.is_some()
    }
}
fn v4_available() -> Result<bool> {
    let data = alcomd_platform::DataConfig::default();
    if alcomd_platform::registered_core_executable(&data)?.is_some() {
        return Ok(true);
    }
    #[cfg(windows)]
    {
        Ok(
            alcomd_platform::windows_msi_core_bootstrap(&data)?.is_some()
                || alcomd_platform::windows_inno_core_bootstrap(&data)?.is_some(),
        )
    }
    #[cfg(target_os = "linux")]
    {
        Ok(alcomd_platform::linux_deb_core_bootstrap()?.is_some())
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        Ok(false)
    }
}

pub fn pending_no_source(installed_gui: &Path, scope: &str) -> Result<Option<NoSourceCandidate>> {
    if !matches!(scope, "windows-all-users" | "deb") {
        return Ok(None);
    }
    let source_root = storage::normalize_location(&alcomd3_app_paths::alcomd3_data_dir())?;
    let empty = empty_source(&source_root)?;
    let gui = storage::normalize_location(installed_gui)?;
    let installation = retirement::observe(scope, &gui)?;
    if !machine::pending(&installation)? {
        return Ok(None);
    }
    let parent = source_root
        .parent()
        .context("source data parent")?
        .join(".alcomd3-handoff");
    let mut selected = None;
    if parent.try_exists()? {
        storage::verify_private_root(&parent)?;
        for (number, entry) in std::fs::read_dir(&parent)?.enumerate() {
            ensure!(number < 4096, "too many source transactions");
            let entry = entry?;
            if !entry.file_type()?.is_dir() {
                continue;
            }
            let path = entry.path().join("no-source-request.json");
            let Some(request) = storage::read_optional::<Request>(&path)? else {
                continue;
            };
            ensure!(
                request.schema == 1
                    && request.transaction_id != Uuid::nil()
                    && request.source_root == source_root
                    && request.installation == installation,
                "no-source confirmation belongs to another installation or account"
            );
            verify_empty(&source_root, &request.empty_source)?;
            ensure!(
                selected.is_none(),
                "multiple no-source confirmations require recovery"
            );
            selected = Some(NoSourceCandidate {
                request,
                request_path: Some(path),
            });
        }
    }
    if let Some(selected) = selected {
        return Ok(Some(selected));
    }
    let Some(empty) = empty else {
        return Ok(None);
    };
    if !v4_available()? {
        return Ok(None);
    }
    Ok(Some(NoSourceCandidate {
        request: Request {
            schema: 1,
            transaction_id: Uuid::new_v4(),
            source_root,
            empty_source: empty,
            installation,
        },
        request_path: None,
    }))
}

fn prepare_transaction_parent(path: &Path) -> Result<()> {
    if !path.try_exists()? {
        prepare_transaction_parent(path.parent().context("transaction storage parent")?)?;
    }
    storage::prepare_private_root(path)
}

pub fn stage_no_source(
    candidate: NoSourceCandidate,
    installed_helper: &Path,
) -> Result<StagedHelper> {
    verify_empty(
        &candidate.request.source_root,
        &candidate.request.empty_source,
    )?;
    let path = if let Some(path) = candidate.request_path {
        let current: Request = storage::read_private_json(&path)?;
        ensure!(
            serde_json::to_vec(&current)? == serde_json::to_vec(&candidate.request)?,
            "confirmation request changed"
        );
        path
    } else {
        let parent = candidate
            .request
            .source_root
            .parent()
            .context("source data parent")?
            .join(".alcomd3-handoff");
        prepare_transaction_parent(&parent)?;
        let root = parent.join(candidate.request.transaction_id.to_string());
        storage::prepare_private_root(&root)?;
        storage::write_private_json(&root, "no-source-request.json", &candidate.request)?
    };
    crate::stage_helper(&path, installed_helper, true)
}

pub async fn wait_no_source_ack(staged: &mut StagedHelper) -> Result<()> {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    struct Ready {
        schema: u32,
        transaction_id: Uuid,
        request_sha256: String,
        helper_pid: u32,
        nonce: Uuid,
    }
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        ensure!(
            staged.child.try_wait()?.is_none(),
            "confirmation helper stopped before acknowledgement"
        );
        if staged.ack.try_exists()? {
            let ready: Ready = storage::read_private_json(&staged.ack)?;
            ensure!(
                ready.schema == 1
                    && ready.transaction_id == staged.transaction_id
                    && ready.request_sha256 == staged.request_sha256
                    && ready.helper_pid == staged.child.id()
                    && ready.nonce == staged.nonce,
                "confirmation acknowledgement changed"
            );
            return Ok(());
        }
        ensure!(
            Instant::now() < deadline,
            "confirmation helper did not acknowledge"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

pub async fn run_no_source(
    path: &Path,
    nonce: Uuid,
    source_instance: Option<(u32, u64)>,
) -> Result<()> {
    let root = path.parent().context("confirmation parent")?;
    storage::verify_private_root(root)?;
    let raw = storage::read_private_bytes(path, storage::RECORD_LIMIT)?;
    let request: Request = serde_json::from_slice(&raw)?;
    ensure!(
        request.schema == 1
            && request.transaction_id != Uuid::nil()
            && root.file_name().and_then(|value| value.to_str())
                == Some(request.transaction_id.to_string().as_str())
            && storage::same_location(
                &request.source_root,
                &alcomd3_app_paths::alcomd3_data_dir()
            )?,
        "invalid no-source account request"
    );
    ensure!(
        matches!(
            request.installation.scope.as_str(),
            "windows-all-users" | "deb"
        ),
        "no-source confirmation requires a shared installation"
    );
    verify_empty(&request.source_root, &request.empty_source)?;
    if request.installation.executable.try_exists()? {
        ensure!(
            retirement::observe(
                &request.installation.scope,
                &request.installation.executable
            )? == request.installation,
            "source installation changed"
        );
    } else {
        ensure!(
            storage::read_optional::<machine::Completion>(&root.join("machine-completion.json"))?
                .is_some(),
            "source disappeared without a committed account transaction"
        );
    }
    let lock_path = storage::write_private_bytes(root, "confirmation.lock", b"")?;
    let lock_identity = alcomd_platform::open_plain_file(&lock_path)?.1;
    let lock = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&lock_path)?;
    ensure!(
        alcomd_platform::open_plain_file(&lock_path)?.1 == lock_identity,
        "confirmation lock changed"
    );
    lock.try_lock()
        .context("another confirmation owns this account transaction")?;
    let request_sha = storage::sha256(&raw);
    storage::write_private_json(
        root,
        &format!("ready-{nonce}.json"),
        &json!({"schema":1,"transactionId":request.transaction_id,"requestSha256":request_sha,"helperPid":std::process::id(),"nonce":nonce}),
    )?;
    if let Some((pid, start)) = source_instance {
        crate::transaction::wait_for_source_exit(
            pid,
            Some(start),
            &request.installation.executable,
        )
        .await?;
    }
    verify_empty(&request.source_root, &request.empty_source)?;
    let prior =
        storage::read_optional::<machine::Completion>(&root.join("machine-completion.json"))?;
    let mut recorded = None;
    if let Some(completion) = &prior {
        ensure!(
            completion.transaction_id == request.transaction_id
                && completion.source_request_sha256 == request_sha
                && completion.installation == request.installation
                && completion.receipt_sha256
                    == storage::file_sha256(
                        &root.join("no-source-health.json"),
                        storage::RECORD_LIMIT
                    )?,
            "no-source completion changed"
        );
        recorded = machine::resume(completion)?;
    }
    let retired = if let Some(retired) = recorded {
        retired
    } else {
        let data = alcomd_platform::DataConfig::isolated(crate::target_data_directory()?);
        // The ordinary installed client may register this account on first launch; no handoff initializer runs.
        let mut client = alcomd_client::AlcomdClient::connect(
            alcomd_client::ClientConfig::for_installed_core()
                .with_client_name("ALCOMD3 no-source confirmation"),
        )
        .await?;
        let core = alcomd_platform::registered_core_executable(&data)?
            .context("installed Core registration missing after normal startup")?;
        let runtime = core.parent().context("installed Core parent")?;
        let identity = alcomd_platform::resolve_plain_storage_directory(runtime)?.1;
        let (file, _) = alcomd_platform::open_plain_file(
            &runtime.join(alcomd_updater::distribution::MANIFEST_NAME),
        )?;
        let mut manifest = Vec::new();
        file.take(storage::RECORD_LIMIT + 1)
            .read_to_end(&mut manifest)?;
        ensure!(
            manifest.len() as u64 <= storage::RECORD_LIMIT,
            "installed manifest exceeds limit"
        );
        let unsigned: serde_json::Value = serde_json::from_slice(&manifest)?;
        let version: semver::Version = unsigned["version"]
            .as_str()
            .context("installed release version missing")?
            .parse()?;
        #[cfg(windows)]
        let verified = alcomd_updater::distribution::verify_installed_release(
            runtime,
            alcomd_updater::distribution::Target::Windows,
            &version,
        )?;
        #[cfg(target_os = "linux")]
        let verified = if runtime
            .join(alcomd_platform::PORTABLE_ORIGIN_FILE)
            .try_exists()?
        {
            alcomd_updater::distribution::verify_portable_runtime(runtime, &version)?
        } else {
            alcomd_updater::distribution::verify_installed_release(
                runtime,
                alcomd_updater::distribution::Target::Linux,
                &version,
            )?
        };
        #[cfg(target_os = "macos")]
        let verified = alcomd_updater::distribution::verify_installed_release(
            runtime,
            alcomd_updater::distribution::Target::MacOs,
            &version,
        )?;
        ensure!(
            client.hello_result().daemon_version == version.to_string()
                && client.hello_result().data_schema == 1
                && client.hello_result().config_schema == 1,
            "installed Core reports another release or schema"
        );
        let accepted = client.state_check(Uuid::new_v4().to_string()).await?;
        let deadline = Instant::now() + Duration::from_secs(30);
        let operation = loop {
            let operation = client.operation_get(accepted.operation_id.clone()).await?;
            if operation.state == alcomd_protocol::OperationState::Succeeded {
                crate::health::require_healthy_state_check(&operation)?;
                break operation;
            }
            ensure!(
                !matches!(
                    operation.state,
                    alcomd_protocol::OperationState::Failed
                        | alcomd_protocol::OperationState::Cancelled
                        | alcomd_protocol::OperationState::Interrupted
                ) && Instant::now() < deadline,
                "existing Core health verification failed"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        };
        ensure!(
            alcomd_platform::registered_core_executable(&data)?.as_ref() == Some(&core)
                && alcomd_platform::resolve_plain_storage_directory(runtime)?.1 == identity,
            "installed Core identity changed"
        );
        verify_empty(&request.source_root, &request.empty_source)?;
        let completion = if let Some(prior) = prior {
            prior
        } else {
            let health = json!({"schema":1,"kind":"no-source","transactionId":request.transaction_id,"requestSha256":request_sha,"runtime":runtime,"runtimeIdentity":identity,"productManifestSha256":hex::encode(verified.manifest_sha256),"coreVersion":version.to_string(),"operation":operation});
            let health_path = storage::write_private_json(root, "no-source-health.json", &health)?;
            let completion = machine::Completion {
                schema: 1,
                resume_only: false,
                transaction_id: request.transaction_id,
                source_request_sha256: request_sha,
                product_manifest_sha256: hex::encode(verified.manifest_sha256),
                state_sha256: storage::sha256(&serde_json::to_vec(&operation)?),
                receipt_sha256: storage::file_sha256(&health_path, storage::RECORD_LIMIT)?,
                installation: request.installation.clone(),
            };
            storage::write_private_json(root, "machine-completion.json", &completion)?;
            completion
        };
        drop(client);
        machine::complete(&completion)?
    };
    storage::write_private_json(
        root,
        if retired {
            "no-source-completed.json"
        } else {
            "no-source-awaiting.json"
        },
        &json!({"schema":1,"transactionId":request.transaction_id,"requestSha256":storage::sha256(&raw),"phase":if retired {"completed"}else{"awaiting-other-accounts"}}),
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn no_source_proof_rejects_any_source_content_and_directory_substitution() -> Result<()> {
        let root = tempfile::tempdir()?;
        let source = root.path().join("source");
        let absent = empty_source(&source)?.unwrap();
        std::fs::create_dir(&source)?;
        assert!(verify_empty(&source, &absent).is_err());
        let empty = empty_source(&source)?.unwrap();
        std::fs::write(source.join("unknown.data"), b"keep")?;
        assert!(verify_empty(&source, &empty).is_err());
        assert_eq!(std::fs::read(source.join("unknown.data"))?, b"keep");
        std::fs::remove_file(source.join("unknown.data"))?;
        std::fs::rename(&source, root.path().join("retained"))?;
        std::fs::create_dir(&source)?;
        assert!(verify_empty(&source, &empty).is_err());
        Ok(())
    }
}

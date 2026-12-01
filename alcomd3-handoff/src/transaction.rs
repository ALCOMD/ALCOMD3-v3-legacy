//! Durable source-side transaction. The destination is written only by the signed v4 bridge.

use std::fs::{self, OpenOptions};

use crate::{RunnerRequest, cleanup, offer, retirement, snapshot, source, storage};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use uuid::Uuid;

const KEY: &str = include_str!("../../vrc-get-gui/src/updater-public-key.txt");

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CleanupPlan {
    pub source: PathBuf,
    pub source_sha256: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Prepared {
    schema: u32,
    transaction_id: Uuid,
    request_sha256: String,
    original_program_sha256: String,
    source_snapshot: Option<snapshot::Snapshot>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CoreChecked {
    schema: u32,
    transaction_id: Uuid,
    request_sha256: String,
    bridge_request_sha256: String,
    receipt_sha256: String,
    phase: String,
}

fn validated_core_check(
    root: &Path,
    request: &RunnerRequest,
    request_hash: &str,
    bridge_request_hash: &str,
    bundle_hash: &str,
    product_hash: &str,
) -> Result<bool> {
    let Some(checked) = storage::read_optional::<CoreChecked>(&root.join("core-checked.json"))?
    else {
        return Ok(false);
    };
    ensure!(
        checked.schema == 1
            && checked.transaction_id == request.transaction_id
            && checked.request_sha256 == request_hash
            && checked.bridge_request_sha256 == bridge_request_hash
            && checked.receipt_sha256
                == storage::file_sha256(&root.join("receipt.json"), storage::RECORD_LIMIT)?
            && checked.phase == "core-checked",
        "Core verification stage belongs to another request or receipt"
    );
    let receipt = storage::read_private_json(&root.join("receipt.json"))?;
    validate_receipt(
        &receipt,
        request,
        bridge_request_hash,
        bundle_hash,
        product_hash,
    )?;
    Ok(true)
}

fn verify_recovery_registration(request: &RunnerRequest, runtime: &Path) -> Result<()> {
    let data = alcomd_platform::DataConfig::isolated(request.target_data_directory.clone());
    let core = alcomd_platform::registered_core_executable(&data)?
        .context("verified target no longer has an installed Core")?;
    ensure!(
        storage::same_location(&core, &runtime.join(alcomd_platform::CORE_EXECUTABLE_NAME))?,
        "Core registration changed after the verified handoff"
    );
    Ok(())
}

fn stream(scope: &str) -> Result<(&'static str, &'static str)> {
    let value = match scope {
        "windows-current-user" | "windows-all-users" if cfg!(windows) => ("windows-x86_64", "inno"),
        "appimage" if cfg!(target_os = "linux") => ("linux-x86_64", "appimage"),
        "deb" if cfg!(target_os = "linux") => ("linux-x86_64", "deb"),
        "macos" if cfg!(target_os = "macos") => ("darwin-aarch64", "dmg"),
        _ => anyhow::bail!("installation scope does not match this platform"),
    };
    Ok(value)
}

fn direct_child(root: &Path, path: &Path) -> Result<()> {
    ensure!(
        path.parent() == Some(root) && path.file_name().is_some(),
        "transaction item is outside its private root"
    );
    Ok(())
}

fn request_context(path: &Path) -> Result<(PathBuf, RunnerRequest, Vec<u8>, offer::VerifiedOffer)> {
    let root = path.parent().context("handoff request parent")?.to_owned();
    storage::verify_private_root(&root)?;
    let bytes = storage::read_private_bytes(path, storage::RECORD_LIMIT)?;
    let mut request: RunnerRequest = serde_json::from_slice(&bytes)?;
    ensure!(
        request.schema == 1 && env!("CARGO_PKG_VERSION") == "3.5.0",
        "handoff requires the 3.5.0 source release"
    );
    let (target, format) = stream(&request.scope)?;
    let expected_destination = crate::target_data_directory()?;
    let target_parent = expected_destination
        .parent()
        .context("destination parent")?;
    if !target_parent.try_exists()? {
        storage::prepare_private_root(target_parent)?;
    }
    alcomd_platform::validate_state_publication_parent(target_parent)?;
    ensure!(
        storage::same_location(&request.source_root, &alcomd3_app_paths::alcomd3_data_dir())?,
        "handoff source belongs to another account"
    );
    ensure!(
        storage::same_location(
            &request.target_data_directory,
            &crate::target_data_directory()?
        )?,
        "handoff destination belongs to another account"
    );
    request.source_root = storage::normalize_location(&request.source_root)?;
    request.source_executable = storage::normalize_location(&request.source_executable)?;
    request.target_data_directory = storage::normalize_location(&request.target_data_directory)?;
    for item in [
        &request.manifest,
        &request.manifest_signature,
        &request.bridge_executable,
    ] {
        direct_child(&root, item)?;
    }
    let accepted: offer::AcceptedOffer =
        storage::read_private_json(&root.join("accepted-offer.json"))?;
    let raw = storage::read_private_bytes(&request.manifest, offer::MAX_MANIFEST_BYTES as u64)?;
    let signature = String::from_utf8(storage::read_private_bytes(
        &request.manifest_signature,
        offer::MAX_SIGNATURE_BYTES as u64,
    )?)?;
    let hosts = [
        "alcomd.vrclearn.com",
        "github.com",
        "release-assets.githubusercontent.com",
    ];
    let verified = offer::verify_offer(
        &raw,
        &signature,
        KEY,
        &offer::OfferContext {
            channel: &accepted.channel,
            target,
            format,
            allowed_hosts: &hosts,
            now: chrono::Utc::now(),
            previous: Some(&accepted),
            resume_manifest_sha256: Some(&accepted.manifest_sha256),
        },
    )?;
    ensure!(
        verified.manifest.asset.sha256 == request.bridge_sha256,
        "request asset is not the accepted signed asset"
    );
    if let Some(consent) = &request.discord_consent_digest {
        ensure!(
            verified.manifest.discord_package_sha256.as_ref() == Some(consent),
            "Discord consent does not match the signed extension digest"
        );
    }
    let asset = storage::read_private_bytes(&request.bridge_executable, offer::MAX_ASSET_BYTES)?;
    offer::verify_asset(&asset, &verified, KEY)?;
    Ok((root, request, bytes, verified))
}

pub(crate) async fn wait_for_source_exit(
    pid: u32,
    start_time: Option<u64>,
    program: &Path,
) -> Result<()> {
    let observed = alcomd_platform::observe_processes();
    let Some(original) = observed
        .processes()
        .iter()
        .find(|process| process.pid() == pid)
    else {
        return Ok(());
    };
    if let Some(expected) = start_time {
        if original.start_time() != expected {
            return Ok(());
        }
    } else {
        let same_program = original.executable().is_some_and(|executable| {
            if program.is_dir() {
                executable.starts_with(program)
            } else {
                storage::same_location(executable, program).unwrap_or(false)
            }
        }) || original.arguments().is_some_and(|args| {
            args.first()
                .is_some_and(|arg| storage::same_location(Path::new(arg), program).unwrap_or(false))
        });
        if !same_program {
            return Ok(());
        }
    }
    let started = original.start_time();
    let executable = original.executable().map(Path::to_owned);
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let snapshot = alcomd_platform::observe_processes();
        let active = snapshot.processes().iter().any(|process| {
            process.pid() == pid
                && process.start_time() == started
                && process.executable() == executable.as_deref()
        });
        if !active {
            return Ok(());
        }
        ensure!(Instant::now() < deadline, "source application did not exit");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}
fn retain_program(root: &Path, request: &RunnerRequest) -> Result<String> {
    let recovery = root.join("recovery-program");
    storage::prepare_private_root(&recovery)?;
    if request.source_executable.is_dir() {
        Ok(
            snapshot::preserve_tree(&request.source_executable, &recovery.join("source.app"))?
                .content_sha256,
        )
    } else {
        #[cfg(windows)]
        {
            snapshot::preserve_tree(
                request
                    .source_executable
                    .parent()
                    .context("source program parent")?,
                &recovery.join("installation"),
            )?;
        }
        snapshot::preserve_file(
            &request.source_executable,
            &recovery.join(
                request
                    .source_executable
                    .file_name()
                    .context("source program name")?,
            ),
        )
    }
}

async fn run_inner(
    path: &Path,
    ack_nonce: Uuid,
    source_instance: Option<(u32, u64)>,
) -> Result<()> {
    let (root, request, request_bytes, offer) = request_context(path)?;
    let lock_path = root.join("transaction.lock");
    let lock = if lock_path.try_exists()? {
        let (_, identity) = alcomd_platform::open_plain_file(&lock_path)?;
        alcomd_platform::open_owned_installation_record(&lock_path)?;
        let file = OpenOptions::new().read(true).write(true).open(&lock_path)?;
        ensure!(
            alcomd_platform::open_plain_file(&lock_path)?.1 == identity,
            "transaction lock changed"
        );
        file
    } else {
        storage::write_private_bytes(&root, "transaction.lock", b"")?;
        OpenOptions::new().read(true).write(true).open(&lock_path)?
    };
    lock.try_lock()
        .context("another handoff process owns this transaction")?;
    ensure!(
        !source::needs_discord_consent(&request.source_root)?
            || request.discord_consent_digest.is_some(),
        "Explicit signed Discord extension consent is required before closing the source application"
    );
    let request_hash = storage::sha256(&request_bytes);
    let program_retirement = retirement::capture(&request, &root)?;
    let prior: Option<Prepared> = storage::read_optional(&root.join("prepared.json"))?;
    if let Some(prepared) = &prior {
        ensure!(
            prepared.transaction_id == request.transaction_id
                && prepared.request_sha256 == request_hash,
            "recovery request differs from its durable transaction"
        );
    }
    storage::write_private_json(
        &root,
        "pending.json",
        &json!({"schema":1,"transactionId":request.transaction_id,"requestSha256":request_hash}),
    )?;
    storage::write_private_json(
        &root,
        &format!("ready-{ack_nonce}.json"),
        &json!({"schema":1,"transactionId":request.transaction_id,"requestSha256":request_hash,"helperPid":std::process::id(),"nonce":ack_nonce}),
    )?;
    let (source_pid, source_start) = source_instance
        .map(|(pid, start)| (pid, Some(start)))
        .unwrap_or((request.source_pid, None));
    wait_for_source_exit(source_pid, source_start, &request.source_executable).await?;
    let waiting =
        storage::read_optional::<serde_json::Value>(&root.join("awaiting-accounts.json"))?;
    if let Some(waiting) = &waiting {
        ensure!(
            waiting["schema"] == 1
                && waiting["transactionId"] == request.transaction_id.to_string()
                && waiting["requestSha256"] == request_hash
                && waiting["phase"] == "awaiting-other-accounts",
            "account completion belongs to another request"
        );
    }
    if let Some(completion) =
        storage::read_optional::<crate::machine::Completion>(&root.join("machine-completion.json"))?
    {
        ensure!(
            completion.schema == 1
                && completion.transaction_id == request.transaction_id
                && completion.product_manifest_sha256 == offer.manifest.product_manifest_sha256
                && completion.installation == program_retirement
                && completion.receipt_sha256
                    == storage::file_sha256(&root.join("receipt.json"), storage::RECORD_LIMIT)?
                && completion.source_request_sha256
                    == storage::file_sha256(
                        &root.join("bridge-request.json"),
                        storage::RECORD_LIMIT
                    )?,
            "recorded account proof changed"
        );
        let outcome =
            tokio::task::spawn_blocking(move || crate::machine::resume(&completion)).await??;
        if let Some(retired) = outcome {
            // A protected account proof is final even when this process stopped before its local waiting marker.
            // Subsequent legitimate v4 business changes must not invalidate an already committed account handoff.
            storage::write_private_json(
                &root,
                if retired {
                    "completed.json"
                } else {
                    "awaiting-accounts.json"
                },
                &json!({"schema":1,"transactionId":request.transaction_id,"requestSha256":request_hash,"phase":if retired { "completed" } else { "awaiting-other-accounts" }}),
            )?;
            return Ok(());
        }
        ensure!(
            waiting.is_none(),
            "machine account completion is not registered; retain source recovery evidence"
        );
    } else {
        ensure!(
            waiting.is_none(),
            "machine account completion evidence is missing"
        );
    }
    let prepared = if let Some(prepared) = prior {
        prepared
    } else {
        let source_snapshot = match fs::symlink_metadata(&request.source_root) {
            Ok(_) => Some(snapshot::preserve_tree(
                &request.source_root,
                &root.join("source-recovery"),
            )?),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => return Err(error.into()),
        };
        let prepared = Prepared {
            schema: 1,
            transaction_id: request.transaction_id,
            request_sha256: request_hash,
            original_program_sha256: retain_program(&root, &request)?,
            source_snapshot,
        };
        storage::write_private_json(&root, "prepared.json", &prepared)?;
        prepared
    };
    if !root.join("cleanup-started.json").try_exists()?
        && let Some(expected) = &prepared.source_snapshot
    {
        ensure!(
            snapshot::capture(&request.source_root)? == *expected,
            "source data changed after handoff preparation"
        );
    }
    #[cfg(target_os = "linux")]
    retirement::retain_deb_package(&request, &root)?;
    let bundle = root.join("bundle");
    let cleanup_record = if let Some(snapshot) = &prepared.source_snapshot {
        Some(cleanup::prepare(
            &CleanupPlan {
                source: request.source_root.clone(),
                source_sha256: snapshot.content_sha256.clone(),
            },
            0,
            &root,
        )?)
    } else {
        None
    };
    if !bundle.try_exists()? {
        let source_root = if prepared.source_snapshot.is_some() {
            request.source_root.clone()
        } else {
            let empty = root.join("empty-source");
            storage::prepare_private_root(&empty)?;
            empty
        };
        let records = source::export(
            &source_root,
            &bundle,
            request.transfer_credentials,
            request
                .transfer_credentials
                .then_some(request.transaction_id),
        )?;
        storage::write_private_json(&root, "exported.json", &records)?;
    }
    if !root.join("exported.json").try_exists()? {
        let records = source::recover_credentials(
            &request.source_root,
            &bundle,
            request.transfer_credentials,
            request.transaction_id,
        )?;
        storage::write_private_json(&root, "exported.json", &records)?;
    }
    let bundle_hash = storage::file_sha256(&bundle.join("manifest.json"), 1024 * 1024)?;
    let state_file = storage::read_private_bytes(&bundle.join("state.json"), 32 * 1024 * 1024)?;
    let state: alcomd_import::NativeState = serde_json::from_slice(&state_file)?;
    ensure!(
        !state.discord_configured || request.discord_consent_digest.is_some(),
        "Explicit signed Discord extension consent is required to preserve configured preferences"
    );
    #[cfg(target_os = "macos")]
    retain_macos_location(&root, &request, &prepared)?;
    let bridge_request = json!({
        "schema":1,"transactionId":request.transaction_id,
        "bundle":bundle,"bundleManifestSha256":bundle_hash,
        "productManifestSha256":offer.manifest.product_manifest_sha256,
        "destination":request.target_data_directory,"receipt":root.join("receipt.json"),
        "installScope":request.scope,
        "installDestination":installation_destination(&request)?,
        "expectedInstallationSha256":if matches!(request.scope.as_str(),"appimage"|"macos") {Some(prepared.original_program_sha256.clone())} else {None},
        "discordConsentDigest":request.discord_consent_digest,
    });
    let bridge_request_path =
        storage::write_private_json(&root, "bridge-request.json", &bridge_request)?;
    let bridge_request_hash = storage::sha256(&serde_json::to_vec(&bridge_request)?);
    let recovered_core_check = validated_core_check(
        &root,
        &request,
        &prepared.request_sha256,
        &bridge_request_hash,
        &bundle_hash,
        &offer.manifest.product_manifest_sha256,
    )?;
    if !recovered_core_check {
        let status = Command::new(&request.bridge_executable)
            .arg("--request")
            .arg(&bridge_request_path)
            .env_remove("ALCOMD3_MCP_BEARER_TOKEN")
            .env_remove("ALCOMD_MCP_CLIENT_CREDENTIAL")
            .stdin(Stdio::null())
            .status()
            .context("could not start the signed v4 product bridge")?;
        ensure!(status.success(), "v4 product bridge did not complete");
    }
    let receipt: serde_json::Value = storage::read_private_json(&root.join("receipt.json"))?;
    validate_receipt(
        &receipt,
        &request,
        &bridge_request_hash,
        &bundle_hash,
        &offer.manifest.product_manifest_sha256,
    )?;
    let runtime: PathBuf = serde_json::from_value(receipt["installedRuntime"].clone())?;
    let (_, identity) = alcomd_platform::resolve_plain_storage_directory(&runtime)?;
    ensure!(
        receipt["installedRuntimeIdentity"] == serde_json::to_value(&identity)?,
        "installed runtime directory changed"
    );
    let version = offer.manifest.target_version.parse()?;
    #[cfg(target_os = "linux")]
    let verified = if request.scope == "appimage" {
        alcomd_updater::distribution::verify_portable_runtime(&runtime, &version)?
    } else {
        alcomd_updater::distribution::verify_installed_release(
            &runtime,
            native_target()?,
            &version,
        )?
    };
    #[cfg(not(target_os = "linux"))]
    let verified = alcomd_updater::distribution::verify_installed_release(
        &runtime,
        native_target()?,
        &version,
    )?;
    ensure!(
        hex::encode(verified.manifest_sha256) == offer.manifest.product_manifest_sha256,
        "installed product differs from the signed handoff"
    );
    if recovered_core_check {
        verify_recovery_registration(&request, &runtime)?;
    }
    // A local receipt is insufficient: perform a real installed Core connection and integrity operation.
    let mut client = alcomd_client::AlcomdClient::connect(
        alcomd_client::ClientConfig::for_installed_core()
            .with_client_name("ALCOMD3 handoff verification"),
    )
    .await?;
    ensure!(
        client.hello_result().daemon_version == offer.manifest.target_version
            && client.hello_result().data_schema == 1
            && client.hello_result().config_schema == 1,
        "installed Core reports a different state or release"
    );
    let check_key = if recovered_core_check {
        Uuid::new_v4()
    } else {
        request.transaction_id
    };
    let check = client.state_check(check_key.to_string()).await?;
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let operation = client.operation_get(check.operation_id.clone()).await?;
        if operation.state == alcomd_protocol::OperationState::Succeeded {
            crate::health::require_healthy_state_check(&operation)?;
            break;
        }
        ensure!(
            !matches!(
                operation.state,
                alcomd_protocol::OperationState::Failed
                    | alcomd_protocol::OperationState::Cancelled
                    | alcomd_protocol::OperationState::Interrupted
            ) && Instant::now() < deadline,
            "installed Core state verification failed"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    drop(client);
    let derived_request = storage::read_private_bytes(
        &root.join("initializer-request.json"),
        storage::RECORD_LIMIT,
    )?;
    ensure!(
        receipt["requestSha256"] == storage::sha256(&derived_request),
        "initialization request differs from the installed receipt"
    );
    if !recovered_core_check {
        // The first handoff proves the complete imported business snapshot under the initializer lock.
        tokio::time::sleep(Duration::from_secs(6)).await;
        let retained_bridge =
            storage::read_private_bytes(&request.bridge_executable, offer::MAX_ASSET_BYTES)?;
        offer::verify_asset(&retained_bridge, &offer, KEY)?;
        let verified_status = Command::new(&request.bridge_executable)
            .arg("--verify-only")
            .arg("--request")
            .arg(&bridge_request_path)
            .env_remove("ALCOMD3_MCP_BEARER_TOKEN")
            .env_remove("ALCOMD_MCP_CLIENT_CREDENTIAL")
            .stdin(Stdio::null())
            .status()
            .context("could not recheck the installed state through the signed bridge")?;
        ensure!(
            verified_status.success(),
            "installed business state could not be reconciled; close active v4 clients and resume the retained transaction"
        );
        storage::write_private_json(
            &root,
            "core-checked.json",
            &CoreChecked {
                schema: 1,
                transaction_id: request.transaction_id,
                request_sha256: prepared.request_sha256.clone(),
                bridge_request_sha256: bridge_request_hash.clone(),
                receipt_sha256: storage::file_sha256(
                    &root.join("receipt.json"),
                    storage::RECORD_LIMIT,
                )?,
                phase: "core-checked".into(),
            },
        )?;
    } else {
        // Later legitimate v4 business changes do not revoke an already verified import.
        // Bind cleanup to the same publication, official installed product and a fresh real Core health operation.
        verify_recovery_registration(&request, &runtime)?;
        ensure!(
            validated_core_check(
                &root,
                &request,
                &prepared.request_sha256,
                &bridge_request_hash,
                &bundle_hash,
                &offer.manifest.product_manifest_sha256
            )?,
            "verified Core stage disappeared during recovery"
        );
    }
    if request.scope == "windows-current-user" && !root.join("program-retired.json").try_exists()? {
        ensure!(
            retirement::retire(&program_retirement)?,
            "source program retirement is incomplete"
        );
        storage::write_private_json(
            &root,
            "program-retired.json",
            &json!({"schema":1,"transactionId":request.transaction_id}),
        )?;
    }
    if !root.join("source-cleaned.json").try_exists()? {
        storage::write_private_json(
            &root,
            "cleanup-started.json",
            &json!({"schema":1,"transactionId":request.transaction_id}),
        )?;
        if let Some(record) = &cleanup_record {
            cleanup::apply(record)?;
        }
        storage::write_private_json(
            &root,
            "source-cleaned.json",
            &json!({"schema":1,"transactionId":request.transaction_id}),
        )?;
    }
    let retired = if matches!(request.scope.as_str(), "windows-all-users" | "deb") {
        let completion = crate::machine::Completion {
            schema: 1,
            resume_only: false,
            transaction_id: request.transaction_id,
            source_request_sha256: bridge_request_hash,
            product_manifest_sha256: offer.manifest.product_manifest_sha256.clone(),
            state_sha256: receipt["stateSha256"]
                .as_str()
                .context("state evidence missing")?
                .into(),
            receipt_sha256: storage::file_sha256(
                &root.join("receipt.json"),
                storage::RECORD_LIMIT,
            )?,
            installation: program_retirement.clone(),
        };
        storage::write_private_json(&root, "machine-completion.json", &completion)?;
        tokio::task::spawn_blocking(move || crate::machine::complete(&completion)).await??
    } else if request.scope == "macos" {
        #[cfg(target_os = "macos")]
        {
            retire_macos_location(&root, &request, &program_retirement)?
        }
        #[cfg(not(target_os = "macos"))]
        {
            anyhow::bail!("macOS application retirement requires macOS");
        }
    } else {
        retirement::retire(&program_retirement)?
    };
    storage::write_private_json(
        &root,
        if retired {
            "completed.json"
        } else {
            "awaiting-accounts.json"
        },
        &json!({"schema":1,"transactionId":request.transaction_id,"requestSha256":prepared.request_sha256,"phase":if retired { "completed" } else { "awaiting-other-accounts" }}),
    )?;
    Ok(())
}

fn native_target() -> Result<alcomd_updater::distribution::Target> {
    Ok(match std::env::consts::OS {
        "windows" => alcomd_updater::distribution::Target::Windows,
        "linux" => alcomd_updater::distribution::Target::Linux,
        "macos" => alcomd_updater::distribution::Target::MacOs,
        _ => anyhow::bail!("unsupported platform"),
    })
}

fn validate_receipt(
    receipt: &serde_json::Value,
    request: &RunnerRequest,
    request_hash: &str,
    bundle_hash: &str,
    product_hash: &str,
) -> Result<()> {
    ensure!(
        receipt["schema"] == 1
            && receipt["transactionId"] == request.transaction_id.to_string()
            && receipt["sourceRequestSha256"] == request_hash
            && receipt["bundleManifestSha256"] == bundle_hash
            && receipt["productManifestSha256"] == product_hash
            && receipt["installedManifestSha256"] == product_hash
            && receipt["installScope"] == request.scope
            && receipt["phase"] == "installed",
        "v4 receipt does not match this transaction"
    );
    let receipt_destination: PathBuf = serde_json::from_value(receipt["destination"].clone())?;
    let identity: Vec<u8> = serde_json::from_value(receipt["destinationIdentity"].clone())?;
    ensure!(
        alcomd_platform::resolve_plain_storage_directory(&receipt_destination)?.1 == identity,
        "receipt destination identity changed"
    );
    ensure!(
        alcomd_platform::resolve_plain_storage_directory(&request.target_data_directory)?.1
            == identity,
        "initialized destination changed after handoff"
    );
    let state: &str = receipt["stateSha256"]
        .as_str()
        .context("receipt has no state evidence")?;
    ensure!(
        state.len() == 64 && state.bytes().all(|value| value.is_ascii_hexdigit()),
        "invalid state evidence"
    );
    Ok(())
}

#[cfg(target_os = "macos")]
fn retain_macos_location(root: &Path, request: &RunnerRequest, prepared: &Prepared) -> Result<()> {
    ensure!(
        request.scope == "macos",
        "unexpected macOS installation format"
    );
    let retained = request
        .source_executable
        .with_file_name(format!(".alcomd3-retained-{}.app", request.transaction_id));
    let location = root.join("retained-program-location.json");
    let record = if let Some(record) = storage::read_optional::<serde_json::Value>(&location)? {
        ensure!(
            record["schema"] == 1
                && record["transactionId"] == request.transaction_id.to_string()
                && record["original"] == serde_json::to_value(&request.source_executable)?
                && record["retained"] == serde_json::to_value(&retained)?
                && record["sha256"] == prepared.original_program_sha256,
            "retained source application belongs to another transaction"
        );
        record
    } else {
        let captured = snapshot::capture(&request.source_executable)?;
        ensure!(
            captured.content_sha256 == prepared.original_program_sha256,
            "source application changed before retention"
        );
        let value = json!({"schema":1,"transactionId":request.transaction_id,
            "original":request.source_executable,"retained":retained,
            "originalIdentity":captured.identity,"sha256":prepared.original_program_sha256});
        storage::write_private_json(root, "retained-program-location.json", &value)?;
        value
    };
    let identity: Vec<u8> = serde_json::from_value(record["originalIdentity"].clone())?;
    if let Some(retiring) =
        storage::read_optional::<serde_json::Value>(&root.join("application-retirement.json"))?
    {
        let inventory: crate::macos::RetirementInventory =
            serde_json::from_value(retiring["inventory"].clone())?;
        ensure!(
            retiring["schema"] == 1
                && retiring["transactionId"] == request.transaction_id.to_string()
                && retiring["retained"] == serde_json::to_value(&retained)?
                && retiring["identity"] == serde_json::to_value(&identity)?
                && retiring["sha256"] == record["sha256"]
                && inventory.root_identity == identity
                && inventory.original_sha256 == prepared.original_program_sha256,
            "application retirement belongs to another transaction"
        );
        if retained.try_exists()? {
            ensure!(
                alcomd_platform::resolve_plain_storage_directory(&retained)?.1 == identity,
                "retiring source application identity changed"
            );
        }
        return Ok(());
    }
    if retained.try_exists()? {
        let captured = snapshot::capture(&retained)?;
        ensure!(
            captured.identity == identity
                && captured.content_sha256 == prepared.original_program_sha256,
            "retained source application changed"
        );
        return Ok(());
    }
    crate::macos::move_application(
        &request.source_executable,
        &retained,
        &identity,
        &prepared.original_program_sha256,
    )
}

pub async fn run(path: &Path, ack_nonce: Uuid, source_instance: Option<(u32, u64)>) -> Result<()> {
    let result = run_inner(path, ack_nonce, source_instance).await;
    if result.is_err() {
        let _ = cancel_before_deployment(path);
    }
    result
}

/// Undo only source-side preparation. Once deployment has been attempted, use recovery.
pub fn cancel_before_deployment(path: &Path) -> Result<()> {
    let root = path.parent().context("request parent")?;
    storage::verify_private_root(root)?;
    if root.join("bridge-request.json").try_exists()? {
        anyhow::bail!("deployment has started; resume this transaction");
    }
    let Some(pending) = storage::read_optional::<serde_json::Value>(&root.join("pending.json"))?
    else {
        return Ok(());
    };
    let bytes = storage::read_private_bytes(path, storage::RECORD_LIMIT)?;
    let request: RunnerRequest = serde_json::from_slice(&bytes)?;
    let request_hash = storage::sha256(&bytes);
    ensure!(
        pending["schema"] == 1
            && pending["transactionId"] == request.transaction_id.to_string()
            && pending["requestSha256"] == request_hash,
        "pending cancellation belongs to a different request"
    );
    let lock_path = root.join("transaction.lock");
    alcomd_platform::open_owned_installation_record(&lock_path)?;
    let lock = OpenOptions::new().read(true).write(true).open(&lock_path)?;
    lock.try_lock()
        .context("another helper still owns this transaction")?;
    #[cfg(target_os = "macos")]
    if let Some(record) =
        storage::read_optional::<serde_json::Value>(&root.join("retained-program-location.json"))?
    {
        let retained = request
            .source_executable
            .with_file_name(format!(".alcomd3-retained-{}.app", request.transaction_id));
        let identity: Vec<u8> = serde_json::from_value(record["originalIdentity"].clone())?;
        let sha256 = record["sha256"]
            .as_str()
            .context("retained application digest missing")?;
        ensure!(
            record["schema"] == 1
                && record["transactionId"] == request.transaction_id.to_string()
                && record["original"] == serde_json::to_value(&request.source_executable)?
                && record["retained"] == serde_json::to_value(&retained)?,
            "retained source application belongs to another transaction"
        );
        crate::macos::restore_application(
            &request.source_executable,
            &retained,
            &identity,
            sha256,
        )?;
    }
    storage::write_private_json(
        root,
        "cancelled.json",
        &json!({"schema":1,"transactionId":request.transaction_id,"requestSha256":request_hash,"phase":"cancelled"}),
    )?;
    Ok(())
}

fn installation_destination(request: &RunnerRequest) -> Result<Option<PathBuf>> {
    match request.scope.as_str() {
        "appimage" => Ok(Some(request.source_executable.clone())),
        "macos" => {
            let product: toml::Value =
                toml::from_str(include_str!("../../../ALCOMD/alcomd.product.toml"))?;
            let family = product["product"]["family_name"]
                .as_str()
                .context("target product family missing")?;
            ensure!(
                !family.is_empty() && family.bytes().all(|byte| byte.is_ascii_alphanumeric()),
                "invalid target application bundle name"
            );
            Ok(Some(
                request
                    .source_executable
                    .with_file_name(format!("{family}.app")),
            ))
        }
        _ => Ok(None),
    }
}

#[cfg(target_os = "macos")]
fn retire_macos_location(
    root: &Path,
    request: &RunnerRequest,
    program: &retirement::ProgramRetirement,
) -> Result<bool> {
    let record: serde_json::Value =
        storage::read_private_json(&root.join("retained-program-location.json"))?;
    let retained = request
        .source_executable
        .with_file_name(format!(".alcomd3-retained-{}.app", request.transaction_id));
    ensure!(
        record["schema"] == 1
            && record["transactionId"] == request.transaction_id.to_string()
            && record["retained"] == serde_json::to_value(&retained)?
            && record["original"] == serde_json::to_value(&request.source_executable)?
            && record["originalIdentity"] == serde_json::to_value(&program.executable_identity)?,
        "retained application belongs to another source"
    );
    let sha256 = record["sha256"]
        .as_str()
        .context("original application digest missing")?;
    let intent = root.join("application-retirement.json");
    let inventory = if let Some(previous) = storage::read_optional::<serde_json::Value>(&intent)? {
        let inventory: crate::macos::RetirementInventory =
            serde_json::from_value(previous["inventory"].clone())?;
        ensure!(
            previous["schema"] == 1
                && previous["transactionId"] == request.transaction_id.to_string()
                && previous["retained"] == serde_json::to_value(&retained)?
                && previous["identity"] == serde_json::to_value(&program.executable_identity)?
                && previous["sha256"] == sha256
                && inventory.root_identity == program.executable_identity
                && inventory.original_sha256 == sha256,
            "application retirement belongs to another source"
        );
        inventory
    } else {
        let inventory =
            crate::macos::retirement_inventory(&retained, &program.executable_identity, sha256)?;
        storage::write_private_json(
            root,
            "application-retirement.json",
            &json!({
                "schema":1,"transactionId":request.transaction_id,"retained":retained,
                "identity":program.executable_identity,"sha256":sha256,"inventory":inventory
            }),
        )?;
        inventory
    };
    let result = crate::macos::retire_application(root, &retained, &inventory)?;
    storage::write_private_json(
        root,
        "application-retirement-result.json",
        &json!({
            "schema":1,"transactionId":request.transaction_id,"retained":retained,
            "phase":if !result.permission_blocked_paths.is_empty() { "retained-for-permission-review" }
            else if result.retained_residue { "cleaned-with-preserved-residue" } else { "cleaned" },
            "result":result
        }),
    )?;
    Ok(true)
}
#[cfg(test)]
mod recovery_stage_tests {
    use super::*;
    const SOURCE: &str = "1111111111111111111111111111111111111111111111111111111111111111";
    const BRIDGE: &str = "2222222222222222222222222222222222222222222222222222222222222222";
    const BUNDLE: &str = "3333333333333333333333333333333333333333333333333333333333333333";
    const PRODUCT: &str = "4444444444444444444444444444444444444444444444444444444444444444";
    fn fixture() -> Result<(tempfile::TempDir, RunnerRequest, CoreChecked)> {
        #[cfg(windows)]
        let parent = alcomd_platform::local_app_data_directory()?;
        #[cfg(not(windows))]
        let parent = std::env::temp_dir();
        let fixture = tempfile::tempdir_in(parent)?;
        let root = fixture.path();
        let target = root.join("target");
        storage::prepare_private_root(&target)?;
        let request = RunnerRequest {
            schema: 1,
            transaction_id: Uuid::new_v4(),
            source_root: root.join("source"),
            source_executable: root.join("source.exe"),
            source_pid: 1,
            scope: "windows-all-users".into(),
            bridge_executable: root.join("bridge.exe"),
            bridge_sha256: PRODUCT.into(),
            manifest: root.join("manifest.json"),
            manifest_signature: root.join("manifest.sig"),
            target_data_directory: target.clone(),
            transfer_credentials: false,
            discord_consent_digest: None,
        };
        let receipt = json!({"schema":1,"transactionId":request.transaction_id,"sourceRequestSha256":BRIDGE,"bundleManifestSha256":BUNDLE,
            "productManifestSha256":PRODUCT,"installedManifestSha256":PRODUCT,"installScope":request.scope,"phase":"installed",
            "destination":target,"destinationIdentity":alcomd_platform::resolve_plain_storage_directory(&target)?.1,"stateSha256":BUNDLE});
        storage::write_private_json(root, "receipt.json", &receipt)?;
        let checked = CoreChecked {
            schema: 1,
            transaction_id: request.transaction_id,
            request_sha256: SOURCE.into(),
            bridge_request_sha256: BRIDGE.into(),
            receipt_sha256: storage::file_sha256(
                &root.join("receipt.json"),
                storage::RECORD_LIMIT,
            )?,
            phase: "core-checked".into(),
        };
        Ok((fixture, request, checked))
    }
    fn checked(root: &Path, request: &RunnerRequest) -> Result<bool> {
        validated_core_check(root, request, SOURCE, BRIDGE, BUNDLE, PRODUCT)
    }
    #[test]
    fn first_attempt_requires_full_proof_and_checked_stage_accepts_later_business_changes()
    -> Result<()> {
        let (fixture, request, proof) = fixture()?;
        let root = fixture.path();
        assert!(!checked(root, &request)?);
        storage::write_private_json(root, "core-checked.json", &proof)?;
        std::fs::write(
            request.target_data_directory.join("state.sqlite3"),
            b"new legitimate business records",
        )?;
        assert!(checked(root, &request)?);
        assert_eq!(
            std::fs::read(request.target_data_directory.join("state.sqlite3"))?,
            b"new legitimate business records"
        );
        Ok(())
    }
    #[test]
    fn checked_stage_rejects_any_request_receipt_or_phase_substitution() -> Result<()> {
        let (fixture, request, proof) = fixture()?;
        let root = fixture.path();
        let original = serde_json::to_value(&proof)?;
        for (field, value) in [
            ("schema", json!(2)),
            ("transactionId", json!(Uuid::new_v4())),
            ("requestSha256", json!(PRODUCT)),
            ("bridgeRequestSha256", json!(PRODUCT)),
            ("receiptSha256", json!(PRODUCT)),
            ("phase", json!("succeeded")),
        ] {
            let mut changed = original.clone();
            changed[field] = value;
            std::fs::write(
                root.join("core-checked.json"),
                serde_json::to_vec(&changed)?,
            )?;
            assert!(
                checked(root, &request).is_err(),
                "accepted replaced {field}"
            );
        }
        let mut changed = original.clone();
        changed["success"] = json!(true);
        std::fs::write(
            root.join("core-checked.json"),
            serde_json::to_vec(&changed)?,
        )?;
        assert!(checked(root, &request).is_err());
        std::fs::write(
            root.join("core-checked.json"),
            serde_json::to_vec(&original)?,
        )?;
        let mut receipt: serde_json::Value =
            storage::read_private_json(&root.join("receipt.json"))?;
        receipt["stateSha256"] = json!(PRODUCT);
        std::fs::write(root.join("receipt.json"), serde_json::to_vec(&receipt)?)?;
        assert!(checked(root, &request).is_err());
        Ok(())
    }
    #[test]
    fn checked_stage_rejects_replaced_destination_and_preserves_original_object() -> Result<()> {
        let (fixture, request, proof) = fixture()?;
        let root = fixture.path();
        storage::write_private_json(root, "core-checked.json", &proof)?;
        let retained = root.join("retained-target");
        std::fs::write(
            request.target_data_directory.join("state.sqlite3"),
            b"original state",
        )?;
        std::fs::rename(&request.target_data_directory, &retained)?;
        storage::prepare_private_root(&request.target_data_directory)?;
        assert!(checked(root, &request).is_err());
        assert_eq!(
            std::fs::read(retained.join("state.sqlite3"))?,
            b"original state"
        );
        Ok(())
    }
}

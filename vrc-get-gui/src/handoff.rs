//! Explicit v4 handoff commands; ordinary v3 updating never executes this path.
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use alcomd3_handoff::offer::{self, AcceptedOffer, OfferContext, VerifiedOffer};
use alcomd3_handoff::{RunnerRequest, storage};
use anyhow::{Context, Result, ensure};
use chrono::Utc;
use serde::Deserialize;
use tauri::{AppHandle, Manager, State};
use vrc_get_vpm::io::DefaultEnvironmentIo;

use crate::commands::RustError;
use crate::state::GuiConfigState;

#[path = "handoff/no_source_startup.rs"]
mod no_source_startup;
pub(crate) use no_source_startup::{
    confirm_no_source_before_startup, no_source_confirmation_failure,
};
static CHECKED: OnceLock<Mutex<Option<VerifiedOffer>>> = OnceLock::new();
static BUSY: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();
const PUBLIC_KEY: &str = include_str!("updater-public-key.txt");

#[derive(serde::Serialize, specta::Type)]
pub struct HandoffPreview {
    pub token: String,
    pub latest_version: String,
    pub discord_package_sha256: Option<String>,
    pub discord_consent_required: bool,
}

fn platform() -> Result<&'static str> {
    if cfg!(all(windows, target_arch = "x86_64")) {
        Ok("windows-x86_64")
    } else if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        Ok("linux-x86_64")
    } else if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
        Ok("darwin-aarch64")
    } else {
        anyhow::bail!("v4 handoff is unavailable on this platform")
    }
}

fn transaction_parent(source: &Path) -> Result<PathBuf> {
    Ok(source
        .parent()
        .context("source data parent unavailable")?
        .join(".alcomd3-handoff"))
}

fn previous_offer(
    parent: &Path,
    channel: &str,
    target: &str,
    format: &str,
) -> Result<Option<AcceptedOffer>> {
    if !parent.try_exists()? {
        return Ok(None);
    }
    storage::verify_private_root(parent)?;
    let prefix = format!("accepted-{channel}-{target}-{format}-");
    let mut previous: Option<AcceptedOffer> = None;
    let mut records = 0;
    for entry in std::fs::read_dir(parent)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        if !name.starts_with(&prefix) || !name.ends_with(".json") {
            continue;
        }
        records += 1;
        ensure!(records <= 512, "too many handoff acceptance records");
        let current: AcceptedOffer = storage::read_private_json(&entry.path())?;
        ensure!(
            current.channel == channel
                && current.target == target
                && current.format == format
                && name == format!("{prefix}{}.json", current.serial),
            "invalid handoff acceptance"
        );
        if previous
            .as_ref()
            .is_none_or(|old| current.serial > old.serial)
        {
            previous = Some(current);
        }
    }
    Ok(previous)
}

fn failure(_: anyhow::Error) -> RustError {
    RustError::unrecoverable_str("The signed v4 handoff could not be verified or started.")
}

#[tauri::command]
#[specta::specta]
pub async fn util_check_v4_handoff(
    app_handle: AppHandle,
    config: State<'_, GuiConfigState>,
    io: State<'_, DefaultEnvironmentIo>,
) -> std::result::Result<Option<HandoffPreview>, RustError> {
    check(&app_handle, &config, io.inner())
        .await
        .map_err(failure)
}

async fn check(
    app: &AppHandle,
    config: &GuiConfigState,
    io: &DefaultEnvironmentIo,
) -> Result<Option<HandoffPreview>> {
    let _busy = BUSY.get_or_init(Default::default).lock().await;
    ensure!(
        env!("CARGO_PKG_VERSION") == "3.5.0",
        "only 3.5.0 may start a v4 handoff"
    );
    let channel = config.get().release_channel.clone();
    ensure!(
        matches!(channel.as_str(), "stable" | "beta"),
        "invalid channel"
    );
    let (_, _, format) = crate::updater::handoff_installation(&app.env())?;
    let target = platform()?;
    let source = io.resolve(Path::new(""));
    let parent = transaction_parent(&source)?;
    let previous = previous_offer(&parent, &channel, target, format)?;
    let configuration = crate::alcomd3_config::handoff_config();
    let hosts = configuration
        .allowed_asset_hosts
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>();
    let context = OfferContext {
        channel: &channel,
        target,
        format,
        allowed_hosts: &hosts,
        now: Utc::now(),
        previous: previous.as_ref(),
        resume_manifest_sha256: None,
    };
    let offer = offer::fetch_offer(
        &crate::alcomd3_config::handoff_endpoint(channel == "stable"),
        PUBLIC_KEY,
        &context,
    )
    .await?;
    let discord_consent_required = alcomd3_handoff::needs_discord_consent(&source)?;
    let preview = offer.as_ref().map(|offer| HandoffPreview {
        token: offer.accepted.manifest_sha256.clone(),
        latest_version: offer.manifest.target_version.clone(),
        discord_package_sha256: offer.manifest.discord_package_sha256.clone(),
        discord_consent_required,
    });
    *CHECKED
        .get_or_init(Default::default)
        .lock()
        .map_err(|_| anyhow::anyhow!("handoff state unavailable"))? = offer;
    Ok(preview)
}

#[tauri::command]
#[specta::specta]
pub async fn util_start_v4_handoff(
    app_handle: AppHandle,
    config: State<'_, GuiConfigState>,
    io: State<'_, DefaultEnvironmentIo>,
    token: String,
    transfer_credentials: bool,
    retain_discord: bool,
) -> std::result::Result<(), RustError> {
    start(
        &app_handle,
        &config,
        io.inner(),
        &token,
        transfer_credentials,
        retain_discord,
    )
    .await
    .map_err(failure)?;
    app_handle.exit(0);
    Ok(())
}

async fn start(
    app: &AppHandle,
    config: &GuiConfigState,
    io: &DefaultEnvironmentIo,
    token: &str,
    transfer_credentials: bool,
    retain_discord: bool,
) -> Result<()> {
    let _busy = BUSY.get_or_init(Default::default).lock().await;
    ensure!(
        env!("CARGO_PKG_VERSION") == "3.5.0",
        "only 3.5.0 may start a v4 handoff"
    );
    let checked = CHECKED
        .get_or_init(Default::default)
        .lock()
        .map_err(|_| anyhow::anyhow!("handoff state unavailable"))?
        .clone()
        .context("check the handoff before confirming")?;
    ensure!(
        token == checked.accepted.manifest_sha256,
        "handoff selection changed"
    );
    let channel = config.get().release_channel.clone();
    let (source_executable, scope, format) = crate::updater::handoff_installation(&app.env())?;
    let target = platform()?;
    let source_root = io.resolve(Path::new(""));
    let parent = transaction_parent(&source_root)?;
    let previous = previous_offer(&parent, &channel, target, format)?;
    let configuration = crate::alcomd3_config::handoff_config();
    let hosts = configuration
        .allowed_asset_hosts
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>();
    let context = OfferContext {
        channel: &channel,
        target,
        format,
        allowed_hosts: &hosts,
        now: Utc::now(),
        previous: previous.as_ref(),
        resume_manifest_sha256: None,
    };
    let verified = offer::verify_offer(
        &checked.raw_manifest,
        &checked.signature,
        PUBLIC_KEY,
        &context,
    )?;
    ensure!(
        !alcomd3_handoff::needs_discord_consent(&source_root)? || retain_discord,
        "configured Discord preferences require explicit signed extension consent"
    );
    ensure!(
        !retain_discord || verified.manifest.discord_package_sha256.is_some(),
        "this signed handoff does not offer Discord transfer"
    );
    let asset = offer::download_asset(&verified, PUBLIC_KEY, &hosts).await?;
    // The channel may have changed while downloading. It cannot change this explicit action.
    ensure!(
        config.get().release_channel == channel,
        "handoff channel changed during download"
    );
    let root = storage::create_transaction(&parent)?;
    let asset_path = storage::write_private_asset(&root, &verified.manifest.asset.name, &asset)?;
    let manifest = storage::write_private_bytes(&root, "manifest.json", &verified.raw_manifest)?;
    let manifest_signature =
        storage::write_private_bytes(&root, "manifest.sig", verified.signature.as_bytes())?;
    storage::write_private_json(&root, "accepted-offer.json", &verified.accepted)?;
    let acceptance_name = format!(
        "accepted-{channel}-{target}-{format}-{}.json",
        verified.accepted.serial
    );
    storage::write_private_json(&parent, &acceptance_name, &verified.accepted)?;
    let request = RunnerRequest {
        schema: 1,
        transaction_id: root
            .file_name()
            .context("transaction id unavailable")?
            .to_str()
            .context("transaction id encoding")?
            .parse()?,
        source_root,
        source_executable,
        source_pid: std::process::id(),
        scope: scope.into(),
        bridge_executable: asset_path,
        bridge_sha256: verified.manifest.asset.sha256.clone(),
        manifest,
        manifest_signature,
        target_data_directory: alcomd3_handoff::target_data_directory()?,
        transfer_credentials,
        discord_consent_digest: if retain_discord {
            Some(
                verified
                    .manifest
                    .discord_package_sha256
                    .clone()
                    .context("this signed handoff does not provide Discord transfer")?,
            )
        } else {
            None
        },
    };
    let request_path = storage::write_private_json(&root, "request.json", &request)?;
    launch_and_wait(&request_path).await
}

/// A previously confirmed transaction owns the source until it is completed or cancelled.
/// Run before loading settings or opening the old database.
pub(crate) async fn resume_pending_before_startup(io: &DefaultEnvironmentIo) -> Result<bool> {
    let source_root = io.resolve(Path::new(""));
    let Some(request) = alcomd3_handoff::pending_request(&source_root)? else {
        return Ok(false);
    };
    launch_and_wait(&request).await?;
    Ok(true)
}

async fn launch_and_wait(request_path: &Path) -> Result<()> {
    let request: RunnerRequest = storage::read_private_json(request_path)?;
    let request_sha = storage::sha256(&storage::read_private_bytes(
        request_path,
        storage::RECORD_LIMIT,
    )?);
    let configuration = crate::alcomd3_config::handoff_config();
    let installed_helper = std::env::current_exe()?
        .parent()
        .context("installed program parent")?
        .join(format!(
            "{}{}",
            configuration.runner_binary,
            std::env::consts::EXE_SUFFIX
        ));
    let mut staged = alcomd3_handoff::stage_and_spawn(request_path, &installed_helper)?;
    let deadline = Instant::now() + Duration::from_secs(5);
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    struct Ready {
        schema: u32,
        transaction_id: uuid::Uuid,
        request_sha256: String,
        helper_pid: u32,
        nonce: uuid::Uuid,
    }
    let acknowledgement: Result<()> = async {
        loop {
            if staged.child.try_wait()?.is_some() {
                anyhow::bail!("handoff helper stopped before acknowledgement");
            }
            if staged.ack.try_exists()? {
                let ready: Ready = storage::read_private_json(&staged.ack)?;
                ensure!(
                    ready.schema == 1
                        && ready.transaction_id == request.transaction_id
                        && ready.request_sha256 == request_sha
                        && ready.helper_pid == staged.child.id()
                        && ready.nonce == staged.nonce,
                    "handoff acknowledgement differs"
                );
                return Ok(());
            }
            if Instant::now() >= deadline {
                anyhow::bail!("handoff helper did not acknowledge the request");
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
    .await;
    if acknowledgement.is_err() {
        let _ = staged.child.kill();
        let _ = staged.child.wait();
    }
    acknowledgement
}

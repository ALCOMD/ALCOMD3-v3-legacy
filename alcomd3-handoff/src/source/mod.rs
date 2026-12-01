pub(crate) mod common;
pub(crate) mod litedb;
#[allow(dead_code)]
pub(crate) mod profile;
#[allow(dead_code)]
mod templates;
use anyhow::{Context, Result, ensure};
use common::{ATTACHMENTS_LIMIT, BundleFile, Stage, file_summary, hex_digest};
use serde::Serialize;
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Component, Path};
use uuid::Uuid;

const STATE_LIMIT: u64 = 32 * 1024 * 1024;
const MANIFEST_LIMIT: u64 = 1024 * 1024;
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Manifest {
    schema: u32,
    created_at: String,
    records: BTreeMap<&'static str, usize>,
    files: Vec<BundleFile>,
}
fn report_skipped_templates(count: usize) {
    if count != 0 {
        eprintln!(
            "Skipped {count} derived template(s) incompatible with Unity {}.",
            templates::DERIVED_EDITOR
        );
    }
}

pub fn export(
    source_root: &Path,
    output: &Path,
    transfer_credentials: bool,
    credential_transfer_id: Option<Uuid>,
) -> Result<BTreeMap<&'static str, usize>> {
    let mut source = profile::read(source_root)?;
    let mut vault_writes = Vec::new();
    if transfer_credentials {
        for (repository, credential) in source
            .native
            .repositories
            .iter_mut()
            .zip(&source.credentials)
        {
            if let Some(credential) = credential {
                let bytes = profile::credential_bytes(credential)?;
                let index = u32::try_from(vault_writes.len()).context("credential index")?;
                let reference = credential_transfer_id
                    .map_or_else(Uuid::new_v4, |id| {
                        alcomd_import::credential_transfer_reference(id, index)
                    })
                    .to_string();
                match alcomd_platform::read_credential(&reference) {
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                    _ => anyhow::bail!("new credential reference is unavailable"),
                }
                repository.credential_ref = Some(reference.clone());
                vault_writes.push((reference, bytes));
            }
        }
    }

    ensure!(
        output.is_absolute()
            && !output
                .components()
                .any(|part| matches!(part, Component::CurDir | Component::ParentDir)),
        "invalid absolute staging destination"
    );
    let leaf = output
        .file_name()
        .context("missing staging destination name")?;
    let directory = output.parent().context("missing staging parent")?;
    let (directory, directory_id) = alcomd_platform::resolve_plain_storage_directory(directory)?;
    let (source_root, _) = alcomd_platform::resolve_plain_storage_directory(source_root)?;
    let output = directory.join(leaf);
    ensure!(
        !output.starts_with(&source_root) && !directory.starts_with(&source_root),
        "output cannot be within source profile"
    );
    match fs::symlink_metadata(&output) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        _ => anyhow::bail!("bundle destination already exists or is unavailable"),
    }
    let mut stage = Stage::create(&directory)?;
    let path = &stage.path;
    let mut files = Vec::new();
    if !source.template_files.is_empty() {
        let templates = path.join("templates");
        fs::create_dir(&templates)?;
        let mut attachment_bytes = 0_u64;
        for archive in source.template_files {
            archive.convert(&source_root, path)?;
            let entry = file_summary(path, archive.relative())?;
            attachment_bytes = attachment_bytes
                .checked_add(entry.size)
                .context("bundle attachments exceed their total limit")?;
            ensure!(
                attachment_bytes <= ATTACHMENTS_LIMIT,
                "bundle attachments exceed their total limit"
            );
            files.push(entry);
        }
        alcomd_platform::sync_directory(&templates)?;
    }
    write_json(path, "state.json", &source.native, STATE_LIMIT)?;
    files.push(file_summary(path, "state.json")?);
    files.sort_by(|left, right| left.path.cmp(&right.path));
    let records = source.native.counts();
    let manifest = Manifest {
        schema: 1,

        created_at: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        records: records.clone(),
        files,
    };
    write_json(path, "manifest.json", &manifest, MANIFEST_LIMIT)?;
    alcomd_platform::sync_directory(path)?;
    let (_, current_id) = alcomd_platform::resolve_plain_storage_directory(&directory)?;
    ensure!(
        directory_id == current_id && stage.current(),
        "staging destination was replaced"
    );
    alcomd_platform::publish_path_no_replace(path, &output)?;
    stage.published = true;
    alcomd_platform::sync_directory(&directory)?;

    // Persist the opaque references above before making any vault writes. A
    // bridge that stops here can inspect the known output and recover exactly
    // these references. The old profile and its credentials are never updated.
    let mut completed = Vec::<String>::new();
    for (reference, bytes) in vault_writes {
        if let Err(error) = alcomd_platform::write_credential(&reference, &bytes) {
            for reference in &completed {
                let _ = alcomd_platform::delete_credential(reference);
            }
            return Err(error).context("credential transfer failed");
        }
        completed.push(reference);
    }
    report_skipped_templates(source.skipped_templates);
    Ok(records)
}

pub(crate) fn write_json(
    root: &Path,
    name: &str,
    value: &impl Serialize,
    limit: u64,
) -> Result<()> {
    let data = serde_json::to_vec(value)?;
    ensure!(
        data.len() as u64 <= limit,
        "native bundle item exceeds its byte limit"
    );
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(root.join(name))?;
    file.write_all(&data)?;
    file.sync_all()?;
    Ok(())
}

/// Repair only deterministic vault writes after a published bundle survived a crash.
pub fn recover_credentials(
    source_root: &Path,
    bundle: &Path,
    transfer: bool,
    transaction: Uuid,
) -> Result<BTreeMap<&'static str, usize>> {
    let mut current = profile::read(source_root)?;
    let mut writes = Vec::<(String, Vec<u8>)>::new();
    if transfer {
        for (repository, credential) in current
            .native
            .repositories
            .iter_mut()
            .zip(&current.credentials)
        {
            if let Some(credential) = credential {
                let reference = alcomd_import::credential_transfer_reference(
                    transaction,
                    u32::try_from(writes.len())?,
                )
                .to_string();
                repository.credential_ref = Some(reference.clone());
                writes.push((reference, profile::credential_bytes(credential)?));
            }
        }
    }
    let (file, _) = alcomd_platform::open_plain_file(&bundle.join("state.json"))?;
    let mut bytes = Vec::new();
    use std::io::Read;
    file.take(STATE_LIMIT + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes == serde_json::to_vec(&current.native)?,
        "retained bundle differs from source"
    );
    for (reference, bytes) in writes {
        match alcomd_platform::read_credential(&reference) {
            Ok(existing) => ensure!(
                existing == bytes,
                "credential reference now belongs to another value"
            ),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                alcomd_platform::write_credential(&reference, &bytes)?
            }
            Err(error) => return Err(error.into()),
        }
    }
    Ok(current.native.counts())
}

pub fn inventory(source_root: &Path) -> Result<serde_json::Value> {
    let profile = profile::read(source_root)?;
    report_skipped_templates(profile.skipped_templates);
    Ok(serde_json::to_value(profile.native.counts())?)
}

pub fn public_error(error: &anyhow::Error) -> &'static str {
    if error.is::<templates::UnsupportedTemplatePackages>() {
        "A derived template includes Unity package attachments that cannot be imported."
    } else {
        "The source input or destination could not be processed."
    }
}

#[cfg(test)]
mod conversion_tests;

pub fn needs_discord_consent(source_root: &Path) -> Result<bool> {
    profile::needs_discord_consent(source_root)
}

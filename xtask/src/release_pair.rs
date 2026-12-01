//! Source binding for the v4 libraries used by the 3.5.0 handoff build.
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::process::Command;

pub const ENV: &str = "ALCOMD_V4_SOURCE_SHA";
pub const RECORD: &str = "release-metadata/v4-source.json";
const REPOSITORY: &str = "https://github.com/ALCOMD/ALCOMD.git";

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SourcePair {
    schema: u32,
    repository: String,
    commit: String,
}

pub fn environment_source_sha() -> Result<String> {
    let value = std::env::var(ENV)
        .with_context(|| format!("{ENV} must select the exact signed v4 source commit"))?;
    crate::release_common::validate_full_git_sha(&value)?;
    Ok(value.to_ascii_lowercase())
}

pub fn expected_source_sha(workspace: &Path, dry_run: bool) -> Result<String> {
    if dry_run {
        return Ok("0".repeat(40));
    }
    let record: SourcePair =
        serde_json::from_slice(&std::fs::read(workspace.join(RECORD)).context(
            "release-prepare must record the paired v4 source before the source release commit",
        )?)?;
    ensure!(
        record.schema == 1 && record.repository == REPOSITORY,
        "invalid paired v4 source record"
    );
    crate::release_common::validate_full_git_sha(&record.commit)?;
    if std::env::var_os(ENV).is_some() {
        ensure!(
            environment_source_sha()? == record.commit,
            "workflow v4 source differs from the prepared source commit"
        );
    }
    Ok(record.commit)
}

pub fn prepare_record(workspace: &Path, dry_run: bool) -> Result<()> {
    if dry_run {
        println!("would verify {ENV} and record {RECORD} in the source release commit");
        return Ok(());
    }
    let commit = environment_source_sha()?;
    verify_source(workspace, &commit)?;
    let record = SourcePair {
        schema: 1,
        repository: REPOSITORY.into(),
        commit,
    };
    let file = workspace.join(RECORD);
    std::fs::create_dir_all(file.parent().context("source-pair record parent")?)?;
    let mut bytes = serde_json::to_vec_pretty(&record)?;
    bytes.push(b'\n');
    std::fs::write(file, bytes)?;
    Ok(())
}

pub fn verify_source(workspace: &Path, expected: &str) -> Result<()> {
    crate::release_common::validate_full_git_sha(expected)?;
    let source = workspace
        .parent()
        .context("v3 workspace parent")?
        .join("ALCOMD");
    let output = Command::new("git")
        .args(["rev-parse", "--verify", "HEAD"])
        .current_dir(&source)
        .output()
        .context("read the paired v4 source commit")?;
    ensure!(
        output.status.success() && std::str::from_utf8(&output.stdout)?.trim() == expected,
        "paired v4 source does not match the selected source record"
    );
    let config = crate::alcomd3_config::Alcomd3Config::load_from_workspace(workspace)?;
    let manifest = std::fs::read_to_string(source.join("Cargo.toml"))
        .context("read the paired v4 workspace manifest")?;
    validate_toolchain(&config.release_automation.rust_toolchain, &manifest)?;
    let output = Command::new("git")
        .args(["status", "--porcelain=v1", "--untracked-files=all"])
        .current_dir(&source)
        .output()?;
    ensure!(
        output.status.success() && output.stdout.is_empty(),
        "paired v4 release source must be clean"
    );
    if std::env::var("GITHUB_ACTIONS").as_deref() == Ok("true") {
        // GitHub-hosted signature evidence is bound to the caller-selected exact commit.
        // No public key or signing configuration is created or changed by this workflow.
        let url = format!("https://api.github.com/repos/ALCOMD/ALCOMD/commits/{expected}");
        let body = crate::utils::ureq()
            .get(&url)
            .header("Accept", "application/vnd.github+json")
            .call()?
            .body_mut()
            .read_to_string()?;
        let value: serde_json::Value = serde_json::from_str(&body)?;
        ensure!(
            value["sha"] == expected
                && value["commit"]["verification"]["verified"] == true
                && value["commit"]["verification"]["reason"] == "valid",
            "GitHub did not verify the selected paired v4 commit signature"
        );
    } else {
        let output = Command::new("git")
            .args(["verify-commit", expected])
            .current_dir(&source)
            .output()?;
        ensure!(
            output.status.success(),
            "paired v4 source commit signature could not be verified with configured Git trust"
        );
    }
    Ok(())
}

fn validate_toolchain(configured: &str, manifest: &str) -> Result<()> {
    let manifest = manifest
        .parse::<toml_edit::DocumentMut>()
        .context("parse the paired v4 workspace manifest")?;
    let minimum = manifest
        .get("workspace")
        .and_then(|workspace| workspace.get("package"))
        .and_then(|package| package.get("rust-version"))
        .and_then(toml_edit::Item::as_str)
        .context("paired v4 workspace has no package rust-version")?;
    let minimum = semver::Version::parse(minimum)
        .context("paired v4 rust-version must be a semantic version")?;
    let configured = semver::Version::parse(configured)
        .context("releaseAutomation.rustToolchain must be a pinned semantic version")?;
    ensure!(
        configured >= minimum,
        "releaseAutomation.rustToolchain {configured} is below the paired v4 minimum {minimum}"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn configured_toolchain_covers_the_actual_paired_workspace() {
        let config: crate::alcomd3_config::Alcomd3Config =
            serde_json::from_str(include_str!("../../alcomd3.config.json")).unwrap();
        validate_toolchain(
            &config.release_automation.rust_toolchain,
            include_str!("../../../ALCOMD/Cargo.toml"),
        )
        .unwrap();
    }

    #[test]
    fn release_toolchain_cannot_be_below_the_paired_v4_minimum() {
        let manifest = "[workspace.package]\nrust-version = '1.97.1'\n";
        let error = validate_toolchain("1.95.0", manifest).unwrap_err();
        assert!(error.to_string().contains("below the paired v4 minimum"));
        validate_toolchain("1.97.1", manifest).unwrap();
        validate_toolchain("1.98.0", manifest).unwrap();
        assert!(validate_toolchain("stable", manifest).is_err());
        assert!(validate_toolchain("1.97.1", "[workspace.package]\n").is_err());
        assert!(validate_toolchain("1.97.1", "").is_err());
    }

    #[test]
    fn source_record_requires_exact_fields_and_full_commit() {
        assert!(
            serde_json::from_str::<SourcePair>(
                r#"{"schema":1,"repository":"x","commit":"x","extra":true}"#
            )
            .is_err()
        );
        assert!(crate::release_common::validate_full_git_sha("main").is_err());
    }
}

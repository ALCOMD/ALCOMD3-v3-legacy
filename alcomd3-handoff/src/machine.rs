//! Source-owned machine retirement: authenticated completion records precede shared removal.
use crate::{retirement::ProgramRetirement, storage};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::path::Path;
use uuid::Uuid;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(windows)]
mod windows;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Completion {
    pub schema: u32,
    pub resume_only: bool,
    pub transaction_id: Uuid,
    pub source_request_sha256: String,
    pub product_manifest_sha256: String,
    pub state_sha256: String,
    pub receipt_sha256: String,
    pub installation: ProgramRetirement,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Inventory {
    schema: u32,
    installation_sha256: String,
    helper_sha256: String,
    required_accounts: BTreeSet<String>,
}

pub fn complete(completion: &Completion) -> Result<bool> {
    ensure!(
        !completion.resume_only,
        "new completion cannot use resume-only mode"
    );
    match dispatch(completion)? {
        0 => Ok(true),
        3 => Ok(false),
        _ => anyhow::bail!("source completion is not recorded"),
    }
}

pub fn resume(completion: &Completion) -> Result<Option<bool>> {
    let mut completion = completion.clone();
    completion.resume_only = true;
    match dispatch(&completion)? {
        0 => Ok(Some(true)),
        3 => Ok(Some(false)),
        5 => Ok(None),
        _ => anyhow::bail!("invalid source completion response"),
    }
}

pub(crate) fn pending(installation: &ProgramRetirement) -> Result<bool> {
    let digest = storage::sha256(&serde_json::to_vec(installation)?);
    #[cfg(windows)]
    return windows::pending(installation, &digest);
    #[cfg(target_os = "linux")]
    return linux::pending(installation, &digest);
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = digest;
        Ok(false)
    }
}

fn dispatch(completion: &Completion) -> Result<u32> {
    validate_completion(completion)?;
    #[cfg(windows)]
    return windows::send(completion);
    #[cfg(target_os = "linux")]
    return linux::send(completion);
    #[cfg(not(any(windows, target_os = "linux")))]
    anyhow::bail!("no machine package retirement on this platform");
}
fn validate_completion(completion: &Completion) -> Result<()> {
    ensure!(
        completion.schema == 1 && completion.transaction_id != Uuid::nil(),
        "invalid machine completion"
    );
    for value in [
        &completion.source_request_sha256,
        &completion.product_manifest_sha256,
        &completion.state_sha256,
        &completion.receipt_sha256,
    ] {
        ensure!(
            value.len() == 64
                && value
                    .bytes()
                    .all(|value| value.is_ascii_digit() || (b'a'..=b'f').contains(&value)),
            "invalid machine evidence digest"
        );
    }
    Ok(())
}

fn installation_hash(completion: &Completion) -> Result<String> {
    Ok(storage::sha256(&serde_json::to_vec(
        &completion.installation,
    )?))
}

fn record_name(account: &str) -> Result<String> {
    ensure!(
        !account.is_empty()
            && account.len() <= 200
            && account
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-'),
        "invalid OS account identity"
    );
    Ok(format!("account-{account}.json"))
}

fn all_accounts_complete(required: &BTreeSet<String>, completed: &BTreeSet<String>) -> bool {
    !required.is_empty() && required.is_subset(completed)
}

/// Called only after the worker has authenticated its live unprivileged source process.
fn finish_authenticated(
    completion: &Completion,
    account: &str,
    current_accounts: BTreeSet<String>,
    root: &Path,
    helper_sha256: &str,
) -> Result<u32> {
    let _lock = lock_machine(root)?;
    finish_ledger(
        completion,
        account,
        current_accounts,
        &FileLedger(root),
        helper_sha256,
        |record| {
            #[cfg(windows)]
            windows::verify_installation(record)?;
            #[cfg(target_os = "linux")]
            linux::verify_installation(record)?;
            Ok(())
        },
        |record| {
            #[cfg(windows)]
            windows::uninstall(record)?;
            #[cfg(target_os = "linux")]
            linux::uninstall(record)?;
            Ok(())
        },
    )
}

trait Ledger {
    fn read<T: serde::de::DeserializeOwned>(&self, name: &str) -> Result<Option<T>>;
    fn write<T: Serialize>(&self, name: &str, value: &T) -> Result<()>;
    fn entries(&self) -> Result<Vec<String>>;
}
struct FileLedger<'a>(&'a Path);
impl Ledger for FileLedger<'_> {
    fn read<T: serde::de::DeserializeOwned>(&self, name: &str) -> Result<Option<T>> {
        read_machine(&self.0.join(name))
    }
    fn write<T: Serialize>(&self, name: &str, value: &T) -> Result<()> {
        write_machine(&self.0.join(name), value)
    }
    fn entries(&self) -> Result<Vec<String>> {
        let mut names = Vec::new();
        for entry in std::fs::read_dir(self.0)? {
            ensure!(
                names.len() < 4096,
                "machine ledger exceeds its record limit"
            );
            names.push(
                entry?
                    .file_name()
                    .into_string()
                    .map_err(|_| anyhow::anyhow!("invalid machine ledger filename"))?,
            );
        }
        Ok(names)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RetirementPhase {
    schema: u32,
    installation_sha256: String,
    helper_sha256: String,
    phase: String,
}
fn verify_phase(value: &RetirementPhase, instance: &str, helper: &str, phase: &str) -> Result<()> {
    ensure!(
        value.schema == 1
            && value.installation_sha256 == instance
            && value.helper_sha256 == helper
            && value.phase == phase,
        "machine retirement evidence changed"
    );
    Ok(())
}

fn finish_ledger(
    completion: &Completion,
    account: &str,
    current_accounts: BTreeSet<String>,
    ledger: &impl Ledger,
    helper_sha256: &str,
    verify: impl FnOnce(&ProgramRetirement) -> Result<()>,
    retire: impl FnOnce(&ProgramRetirement) -> Result<()>,
) -> Result<u32> {
    validate_completion(completion)?;
    ensure!(
        current_accounts.contains(account),
        "the initiating OS account is not in the machine inventory"
    );
    let instance_hash = installation_hash(completion)?;
    let inventory_path = "inventory.json";
    let inventory = match ledger.read::<Inventory>(inventory_path)? {
        Some(value) => {
            ensure!(
                value.schema == 1
                    && value.installation_sha256 == instance_hash
                    && value.helper_sha256 == helper_sha256,
                "machine installation changed since inventory"
            );
            value
        }
        None => {
            let value = Inventory {
                schema: 1,
                installation_sha256: instance_hash.clone(),
                helper_sha256: helper_sha256.into(),
                required_accounts: current_accounts.clone(),
            };
            ledger.write(inventory_path, &value)?;
            value
        }
    };

    let proof = record_name(account)?;
    if completion.resume_only && ledger.read::<Completion>(&proof)?.is_none() {
        return Ok(5);
    }
    if let Some(previous) = ledger.read::<Completion>(&proof)? {
        ensure!(
            previous.schema == completion.schema
                && previous.transaction_id == completion.transaction_id
                && previous.product_manifest_sha256 == completion.product_manifest_sha256
                && previous.state_sha256 == completion.state_sha256
                && previous.source_request_sha256 == completion.source_request_sha256
                && previous.receipt_sha256 == completion.receipt_sha256
                && installation_hash(&previous)? == instance_hash,
            "account completion changed after being committed"
        );
    } else {
        ledger.write(&proof, completion)?;
    }
    // Persist every observed account: deleting an OS profile must never silently discard an earlier requirement.
    for identity in &current_accounts {
        let path = format!("required-{identity}.json");
        record_name(identity)?;
        if ledger.read::<serde_json::Value>(&path)?.is_none() {
            ledger.write(
                &path,
                &serde_json::json!({"schema":1,"account":identity,"installationSha256":instance_hash}),
            )?;
        }
    }
    let mut required = inventory.required_accounts.clone();
    for name in ledger.entries()? {
        if let Some(account) = name
            .strip_prefix("required-")
            .and_then(|value| value.strip_suffix(".json"))
        {
            record_name(account)?;
            let value = ledger
                .read::<serde_json::Value>(&name)?
                .context("missing account inventory")?;
            ensure!(
                value["schema"] == 1
                    && value["account"] == account
                    && value["installationSha256"] == instance_hash,
                "account inventory changed"
            );
            required.insert(account.into());
        }
    }
    if let Some(value) = ledger.read::<RetirementPhase>("retired.json")? {
        verify_phase(&value, &instance_hash, helper_sha256, "retired")?;
        return Ok(0);
    }
    let mut complete_accounts = BTreeSet::new();
    for identity in &required {
        if let Some(proof) = ledger.read::<Completion>(&record_name(identity)?)? {
            validate_completion(&proof)?;
            ensure!(
                installation_hash(&proof)? == instance_hash,
                "account proof belongs to another source installation"
            );
            complete_accounts.insert(identity.clone());
        }
    }
    if !all_accounts_complete(&required, &complete_accounts) {
        return Ok(3);
    }
    let mut phase = RetirementPhase {
        schema: 1,
        installation_sha256: instance_hash,
        helper_sha256: helper_sha256.into(),
        phase: "retiring".into(),
    };
    if let Some(intent) = ledger.read::<RetirementPhase>("retirement-intent.json")? {
        verify_phase(
            &intent,
            &phase.installation_sha256,
            helper_sha256,
            "retiring",
        )?;
    } else {
        // An absent source is accepted only after a durable intent that followed full identity checks.
        verify(&completion.installation)?;
        ledger.write("retirement-intent.json", &phase)?;
    }
    retire(&completion.installation)?;
    phase.phase = "retired".into();
    ledger.write("retired.json", &phase)?;
    Ok(0)
}

fn read_machine<T: serde::de::DeserializeOwned>(path: &Path) -> Result<Option<T>> {
    match std::fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
        Ok(_) => {}
    }
    #[cfg(windows)]
    let file = alcomd_platform::open_windows_machine_installation_record(path)?;
    #[cfg(not(windows))]
    let file = alcomd_platform::open_owned_installation_record(path)?;
    let mut bytes = Vec::new();
    file.take(storage::RECORD_LIMIT + 1)
        .read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= storage::RECORD_LIMIT,
        "machine record exceeds limit"
    );
    Ok(Some(serde_json::from_slice(&bytes)?))
}

fn write_machine<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    let bytes = serde_json::to_vec(value)?;
    ensure!(
        bytes.len() as u64 <= storage::RECORD_LIMIT,
        "machine record exceeds limit"
    );
    let root = path.parent().context("machine record parent")?;
    let before = alcomd_platform::resolve_plain_storage_directory(root)?.1;
    let temporary = root.join(format!(".partial-{}", Uuid::new_v4()));
    #[cfg(windows)]
    let mut file = alcomd_platform::create_windows_machine_installation_record(&temporary)?;
    #[cfg(not(windows))]
    let mut file = {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temporary)?
    };
    file.write_all(&bytes)?;
    file.sync_all()?;
    drop(file);
    ensure!(
        alcomd_platform::resolve_plain_storage_directory(root)?.1 == before,
        "machine ledger changed"
    );
    alcomd_platform::publish_path_no_replace(&temporary, path)?;
    alcomd_platform::sync_directory(root)?;
    Ok(())
}

fn lock_machine(root: &Path) -> Result<std::fs::File> {
    let path = root.join("ledger.lock");
    if !path.try_exists()? {
        #[cfg(windows)]
        let file = alcomd_platform::create_windows_machine_installation_record(&path)?;
        #[cfg(not(windows))]
        let file = {
            use std::os::unix::fs::OpenOptionsExt;
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)?
        };
        file.sync_all()?;
        drop(file);
        alcomd_platform::sync_directory(root)?;
    }
    #[cfg(windows)]
    alcomd_platform::open_windows_machine_installation_record(&path)?;
    #[cfg(not(windows))]
    alcomd_platform::open_owned_installation_record(&path)?;
    let (_, identity) = alcomd_platform::open_plain_file(&path)?;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)?;
    ensure!(
        alcomd_platform::open_plain_file(&path)?.1 == identity,
        "machine lock changed"
    );
    file.try_lock()
        .context("another source retirement worker owns the machine ledger")?;
    Ok(file)
}

pub fn worker(transfer: Option<&str>, from_stdin: bool, requester: u32) -> Result<u32> {
    #[cfg(windows)]
    {
        ensure!(!from_stdin, "invalid worker input");
        windows::worker(
            transfer.context("authenticated transfer required")?,
            requester,
        )
    }
    #[cfg(target_os = "linux")]
    {
        ensure!(from_stdin && transfer.is_none(), "invalid worker input");
        linux::worker(requester)
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = (transfer, from_stdin, requester);
        anyhow::bail!("no machine retirement for this platform")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn last_account_only_and_unknown_accounts_remain_pending() {
        let required = BTreeSet::from(["S-1-5-21-a".into(), "S-1-5-21-b".into()]);
        let one = BTreeSet::from(["S-1-5-21-a".into()]);
        assert!(!all_accounts_complete(&required, &one));
        assert!(all_accounts_complete(&required, &required));
        let mut added = required.clone();
        added.insert("S-1-5-21-c".into());
        assert!(!all_accounts_complete(&added, &required));
        assert!(!all_accounts_complete(&BTreeSet::new(), &required));
    }

    #[derive(Clone, Default)]
    struct Fixture(std::cell::RefCell<std::collections::BTreeMap<String, Vec<u8>>>);
    impl Ledger for Fixture {
        fn read<T: serde::de::DeserializeOwned>(&self, name: &str) -> Result<Option<T>> {
            self.0
                .borrow()
                .get(name)
                .map(|bytes| serde_json::from_slice(bytes).map_err(Into::into))
                .transpose()
        }
        fn write<T: Serialize>(&self, name: &str, value: &T) -> Result<()> {
            let mut records = self.0.borrow_mut();
            ensure!(!records.contains_key(name), "fixture record already exists");
            records.insert(name.into(), serde_json::to_vec(value)?);
            Ok(())
        }
        fn entries(&self) -> Result<Vec<String>> {
            Ok(self.0.borrow().keys().cloned().collect())
        }
    }
    fn completion(account: u128) -> Completion {
        Completion {
            schema: 1,
            resume_only: false,
            transaction_id: Uuid::from_u128(account),
            source_request_sha256: format!("{account:064x}"),
            product_manifest_sha256: "2".repeat(64),
            state_sha256: "3".repeat(64),
            receipt_sha256: format!("{account:064x}"),
            installation: ProgramRetirement {
                scope: "fixture".into(),
                executable: Path::new("/fixture/source").into(),
                executable_identity: vec![1],
                uninstaller: None,
                uninstaller_sha256: None,
                root: Path::new("/fixture").into(),
            },
        }
    }
    fn accounts(values: &[&str]) -> BTreeSet<String> {
        values.iter().map(|value| (*value).into()).collect()
    }
    #[test]
    fn newly_discovered_accounts_remain_required_after_profile_disappears() -> Result<()> {
        let ledger = Fixture::default();
        let no_remove =
            |_: &ProgramRetirement| -> Result<()> { anyhow::bail!("must retain source") };
        assert_eq!(
            finish_ledger(
                &completion(1),
                "a",
                accounts(&["a", "b"]),
                &ledger,
                "helper",
                no_remove,
                no_remove
            )?,
            3
        );
        assert_eq!(
            finish_ledger(
                &completion(2),
                "b",
                accounts(&["a", "b", "c"]),
                &ledger,
                "helper",
                no_remove,
                no_remove
            )?,
            3
        );
        // Recreate the fixture from its serialized durable records, then remove c from the live OS inventory.
        let recovered = ledger.clone();
        let mut resumed = completion(1);
        resumed.resume_only = true;
        assert_eq!(
            finish_ledger(
                &resumed,
                "a",
                accounts(&["a", "b"]),
                &recovered,
                "helper",
                no_remove,
                no_remove
            )?,
            3
        );
        assert_eq!(
            finish_ledger(
                &completion(3),
                "c",
                accounts(&["a", "b", "c"]),
                &recovered,
                "helper",
                |_| Ok(()),
                |_| Ok(())
            )?,
            0
        );
        Ok(())
    }
    #[test]
    fn durable_retirement_intent_recovers_removal_before_final_record() -> Result<()> {
        let ledger = Fixture::default();
        let removed = std::cell::Cell::new(false);
        let value = completion(1);
        let error = finish_ledger(
            &value,
            "a",
            accounts(&["a"]),
            &ledger,
            "helper",
            |_| Ok(()),
            |_| {
                removed.set(true);
                anyhow::bail!("injected interruption after exact removal")
            },
        );
        assert!(error.is_err() && removed.get());
        assert!(
            ledger
                .read::<RetirementPhase>("retirement-intent.json")?
                .is_some()
        );
        assert!(ledger.read::<RetirementPhase>("retired.json")?.is_none());
        let recovered = ledger.clone();
        assert_eq!(
            finish_ledger(
                &value,
                "a",
                accounts(&["a"]),
                &recovered,
                "helper",
                |_| anyhow::bail!("removed source cannot be reverified"),
                |_| {
                    ensure!(removed.get(), "fixture changed");
                    Ok(())
                }
            )?,
            0
        );
        assert_eq!(
            finish_ledger(
                &value,
                "a",
                accounts(&["a"]),
                &recovered,
                "helper",
                |_| anyhow::bail!("already retired"),
                |_| anyhow::bail!("already retired")
            )?,
            0
        );
        Ok(())
    }
    #[test]
    fn absent_source_without_intent_and_substituted_retired_evidence_are_rejected() -> Result<()> {
        let ledger = Fixture::default();
        let value = completion(1);
        assert!(
            finish_ledger(
                &value,
                "a",
                accounts(&["a"]),
                &ledger,
                "helper",
                |_| anyhow::bail!("source absent"),
                |_| Ok(())
            )
            .is_err()
        );
        assert!(
            ledger
                .read::<RetirementPhase>("retirement-intent.json")?
                .is_none()
        );
        ledger.write(
            "retired.json",
            &RetirementPhase {
                schema: 1,
                installation_sha256: "wrong".into(),
                helper_sha256: "helper".into(),
                phase: "retired".into(),
            },
        )?;
        assert!(
            finish_ledger(
                &value,
                "a",
                accounts(&["a"]),
                &ledger,
                "helper",
                |_| Ok(()),
                |_| Ok(())
            )
            .is_err()
        );
        Ok(())
    }
}

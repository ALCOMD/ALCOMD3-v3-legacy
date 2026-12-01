//! Private, source-owned macOS retirement worker. Fixtures never request administrator rights.
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{RetirementInventory, RetirementResult};
use crate::{snapshot, storage};

const SOURCE_HELPER: &str = concat!("Contents/MacOS/", env!("CARGO_PKG_NAME"));
const REQUEST_NAME: &str = "macos-retirement-request.json";
const CONTEXT_NAME: &str = "context.json";
const MAX_HELPER: u64 = 256 * 1024 * 1024;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct WorkerRequest {
    schema: u32,
    transaction_id: Uuid,
    retained: PathBuf,
    inventory: RetirementInventory,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct WorkerImage {
    sha256: String,
    identity: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct WorkerContext {
    schema: u32,
    source_request: PathBuf,
    request_sha256: String,
    request: WorkerRequest,
    image: WorkerImage,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "phase", rename_all = "kebab-case", deny_unknown_fields)]
enum WorkerResponse {
    Prepared,
    Retired { result: RetirementResult },
}

trait Cache {
    fn context(&self) -> Result<Option<WorkerContext>>;
    fn image(&self) -> Result<WorkerImage>;
    fn retain(&mut self, source: &Path, expected: &WorkerImage) -> Result<WorkerImage>;
    fn publish_context(&mut self, context: &WorkerContext) -> Result<()>;
}

fn digest_valid(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn transaction_from_retained(path: &Path) -> Result<Uuid> {
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .context("retained application name missing")?;
    let value = name
        .strip_prefix(".alcomd3-retained-")
        .and_then(|name| name.strip_suffix(".app"))
        .context("retirement must target this transaction's retained source application")?;
    let transaction = Uuid::parse_str(value)?;
    ensure!(
        !transaction.is_nil() && transaction.to_string() == value,
        "invalid retained transaction identity"
    );
    Ok(transaction)
}

fn helper_entry(request: &WorkerRequest) -> Result<&super::RetirementEntry> {
    request
        .inventory
        .entries
        .iter()
        .find(|entry| entry.path == Path::new(SOURCE_HELPER))
        .context("confirmed source helper is absent from the retirement inventory")
}

fn validate_request(request: &WorkerRequest) -> Result<()> {
    ensure!(
        request.schema == 1
            && request.transaction_id == transaction_from_retained(&request.retained)?,
        "retirement request belongs to another application"
    );
    super::application_parent(&request.retained)?;
    super::validate_inventory(&request.inventory)?;
    let helper = helper_entry(request)?;
    ensure!(
        helper
            .sha256
            .as_ref()
            .is_some_and(|value| digest_valid(value)),
        "invalid confirmed source helper digest"
    );
    Ok(())
}

fn validate_context(
    context: &WorkerContext,
    request_path: &Path,
    request_sha256: &str,
) -> Result<()> {
    ensure!(
        context.schema == 1
            && digest_valid(request_sha256)
            && context.source_request == request_path
            && context.request_sha256 == request_sha256
            && storage::sha256(&serde_json::to_vec(&context.request)?) == request_sha256,
        "protected retirement context differs from this request"
    );
    validate_request(&context.request)?;
    ensure!(
        context.image.sha256
            == *helper_entry(&context.request)?
                .sha256
                .as_ref()
                .context("source helper digest")?,
        "cached worker differs from the confirmed source helper"
    );
    Ok(())
}

fn prepare(
    cache: &mut impl Cache,
    request_path: &Path,
    request_sha256: &str,
    request: &WorkerRequest,
    source_path: &Path,
    source_image: &WorkerImage,
    verify_original: impl FnOnce() -> Result<()>,
) -> Result<WorkerResponse> {
    validate_request(request)?;
    ensure!(
        digest_valid(request_sha256)
            && storage::sha256(&serde_json::to_vec(request)?) == request_sha256,
        "retirement request digest changed"
    );
    let helper = helper_entry(request)?;
    ensure!(
        helper.sha256.as_ref() == Some(&source_image.sha256)
            && helper.identity == source_image.identity,
        "the protected helper is not the originally confirmed source object"
    );
    if let Some(context) = cache.context()? {
        validate_context(&context, request_path, request_sha256)?;
        ensure!(
            context.request == *request && cache.image()? == context.image,
            "prepared retirement worker changed"
        );
        return Ok(WorkerResponse::Prepared);
    }
    // No deletion can occur before the full original snapshot and protected worker copy are durable.
    verify_original()?;
    let image = cache.retain(source_path, source_image)?;
    ensure!(
        image.sha256 == source_image.sha256,
        "worker bytes changed while entering protected storage"
    );
    let context = WorkerContext {
        schema: 1,
        source_request: request_path.to_owned(),
        request_sha256: request_sha256.into(),
        request: request.clone(),
        image,
    };
    cache.publish_context(&context)?;
    Ok(WorkerResponse::Prepared)
}

fn finish(
    cache: &impl Cache,
    request_path: &Path,
    request_sha256: &str,
    current_image: &WorkerImage,
    clean: impl FnOnce(&Path, &RetirementInventory) -> Result<RetirementResult>,
) -> Result<WorkerResponse> {
    let context = cache
        .context()?
        .context("protected retirement context missing")?;
    validate_context(&context, request_path, request_sha256)?;
    ensure!(
        *current_image == context.image && cache.image()? == context.image,
        "retirement is not executing the exact protected cached worker"
    );
    let result = clean(&context.request.retained, &context.request.inventory)?;
    ensure!(
        result.schema == 1
            && result.original_identity == context.request.inventory.root_identity
            && result.original_sha256 == context.request.inventory.original_sha256,
        "retirement result belongs to another source snapshot"
    );
    Ok(WorkerResponse::Retired { result })
}

#[derive(Clone, Copy)]
struct DirectoryProof {
    uid: u32,
    mode: u32,
    plain_directory: bool,
    device: u64,
    inode: u64,
}

/// This proof uses lstat of the private leaf only. Ordinary clients never open root's 0700 cache.
fn validate_ordinary_cache(parent: DirectoryProof, leaf: DirectoryProof) -> Result<()> {
    ensure!(
        parent.plain_directory
            && parent.uid == 0
            && parent.mode & 0o022 == 0
            && leaf.plain_directory
            && leaf.uid == 0
            && leaf.mode & 0o077 == 0
            && parent.inode != 0
            && leaf.inode != 0
            && parent.device == leaf.device,
        "worker cache is not a private root-owned entry under protected persistent storage"
    );
    Ok(())
}

#[cfg(target_os = "macos")]
mod native {
    use super::*;
    use std::ffi::OsStr;
    use std::fs::{self, OpenOptions};
    use std::io::{Read, Write};
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
    use std::process::{Command, Stdio};

    const CACHE_PREFIX: &str = ".alcomd3-source-retirement-";
    const SYSTEM_CACHE_PARENT: &str = "/private/var/db";

    // Only fixed system tools enter the private cache; a mutable input path is never executed.
    const BOOTSTRAP: &str = r#"set -eu
cache=$1
source=$2
expected=$3
request=$4
request_hash=$5
umask 077
if [ ! -e "$cache" ] && [ ! -L "$cache" ]; then /bin/mkdir -m 700 "$cache"; fi
[ -d "$cache" ] && [ ! -L "$cache" ]
[ "$(/usr/bin/stat -f '%u' "$cache")" = 0 ]
/bin/chmod -N "$cache"
/bin/chmod 700 "$cache"
if [ ! -e "$cache/alcomd3-handoff" ] && [ ! -L "$cache/alcomd3-handoff" ]; then
    temporary=$(/usr/bin/mktemp "$cache/.worker-XXXXXXXX")
    /usr/bin/head -c 268435457 "$source" > "$temporary"
    actual=$(/usr/bin/head -c 268435457 "$temporary" | /usr/bin/shasum -a 256)
    [ "${actual%% *}" = "$expected" ]
    /bin/chmod 500 "$temporary"
    /bin/mv -n "$temporary" "$cache/alcomd3-handoff"
fi
[ -f "$cache/alcomd3-handoff" ] && [ ! -L "$cache/alcomd3-handoff" ]
[ "$(/usr/bin/stat -f '%u' "$cache/alcomd3-handoff")" = 0 ]
[ "$(/usr/bin/stat -f '%l' "$cache/alcomd3-handoff")" = 1 ]
/bin/chmod -N "$cache/alcomd3-handoff"
/bin/chmod 500 "$cache/alcomd3-handoff"
actual=$(/usr/bin/head -c 268435457 "$cache/alcomd3-handoff" | /usr/bin/shasum -a 256)
[ "${actual%% *}" = "$expected" ]
exec "$cache/alcomd3-handoff" --macos-retirement-request "$request" --macos-request-sha256 "$request_hash"
"#;

    fn cache_directory(transaction: Uuid) -> PathBuf {
        Path::new(SYSTEM_CACHE_PARENT).join(format!("{CACHE_PREFIX}{transaction}"))
    }

    fn protected_source(path: &Path, check_requester: bool) -> Result<WorkerImage> {
        let (file, identity) = alcomd_platform::open_plain_file(path)?;
        let metadata = file.metadata()?;
        ensure!(
            metadata.uid() == 0 && metadata.mode() & 0o022 == 0 && metadata.nlink() == 1,
            "source helper is not root protected"
        );
        if check_requester {
            ensure!(
                !super::super::writable(path)?,
                "requester can modify the source helper"
            );
        }
        for directory in path.ancestors().skip(1) {
            let metadata = fs::symlink_metadata(directory)?;
            let system_applications = matches!(
                directory.to_str(),
                Some("/Applications" | "/System/Volumes/Data/Applications")
            ) && metadata.gid() == 80;
            ensure!(
                metadata.is_dir()
                    && !metadata.file_type().is_symlink()
                    && metadata.uid() == 0
                    && (metadata.mode() & 0o022 == 0
                        || system_applications && metadata.mode() & 0o002 == 0),
                "source helper parent is not root protected"
            );
            if check_requester {
                ensure!(
                    !super::super::writable(directory)?,
                    "requester can replace the source helper path"
                );
            }
        }
        ensure!(metadata.len() <= MAX_HELPER, "source helper exceeds limit");
        Ok(WorkerImage {
            sha256: storage::file_sha256(path, MAX_HELPER)?,
            identity,
        })
    }

    fn ordinary_cache(directory: &Path) -> Result<()> {
        ensure!(
            directory.parent() == Some(Path::new(SYSTEM_CACHE_PARENT)),
            "worker cache escaped protected persistent storage"
        );
        alcomd_platform::resolve_plain_storage_directory(Path::new(SYSTEM_CACHE_PARENT))?;
        let parent = fs::symlink_metadata(SYSTEM_CACHE_PARENT)?;
        let leaf = fs::symlink_metadata(directory)?;
        validate_ordinary_cache(
            DirectoryProof {
                uid: parent.uid(),
                mode: parent.mode(),
                plain_directory: parent.is_dir() && !parent.file_type().is_symlink(),
                device: parent.dev(),
                inode: parent.ino(),
            },
            DirectoryProof {
                uid: leaf.uid(),
                mode: leaf.mode(),
                plain_directory: leaf.is_dir() && !leaf.file_type().is_symlink(),
                device: leaf.dev(),
                inode: leaf.ino(),
            },
        )
    }

    fn protected_cache(directory: &Path) -> Result<()> {
        ordinary_cache(directory)?;
        alcomd_platform::resolve_plain_storage_directory(directory)?;
        Ok(())
    }

    struct RootCache {
        directory: PathBuf,
        _lock: std::fs::File,
    }
    impl RootCache {
        fn open(transaction: Uuid, create: bool) -> Result<Self> {
            let directory = cache_directory(transaction);
            if create {
                match fs::DirBuilder::new().mode(0o700).create(&directory) {
                    Ok(()) => alcomd_platform::sync_directory(Path::new(SYSTEM_CACHE_PARENT))?,
                    Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                    Err(error) => return Err(error.into()),
                }
            }
            protected_cache(&directory)?;
            let acl = Command::new("/bin/chmod")
                .arg("-N")
                .arg(&directory)
                .stdin(Stdio::null())
                .status()?;
            ensure!(acl.success(), "cannot protect private worker cache ACL");
            let lock_path = directory.join("worker.lock");
            if !lock_path.try_exists()? {
                storage::write_private_bytes(&directory, "worker.lock", b"")?;
            }
            alcomd_platform::open_owned_installation_record(&lock_path)?;
            let (_, expected) = alcomd_platform::open_plain_file(&lock_path)?;
            let lock = OpenOptions::new().read(true).write(true).open(&lock_path)?;
            ensure!(
                alcomd_platform::open_plain_file(&lock_path)?.1 == expected,
                "worker lock changed"
            );
            lock.try_lock()
                .context("another retirement worker owns this source")?;
            Ok(Self {
                directory,
                _lock: lock,
            })
        }
        fn image_path(&self) -> PathBuf {
            self.directory.join(env!("CARGO_PKG_NAME"))
        }
    }
    impl Cache for RootCache {
        fn context(&self) -> Result<Option<WorkerContext>> {
            storage::read_optional(&self.directory.join(CONTEXT_NAME))
        }
        fn image(&self) -> Result<WorkerImage> {
            protected_cache(&self.directory)?;
            let path = self.image_path();
            let (file, identity) = alcomd_platform::open_plain_file(&path)?;
            let metadata = file.metadata()?;
            ensure!(
                metadata.uid() == 0 && metadata.mode() & 0o022 == 0 && metadata.nlink() == 1,
                "cached worker image is not protected"
            );
            Ok(WorkerImage {
                sha256: storage::file_sha256(&path, MAX_HELPER)?,
                identity,
            })
        }
        fn retain(&mut self, source: &Path, expected: &WorkerImage) -> Result<WorkerImage> {
            if self.image_path().try_exists()? {
                let existing = self.image()?;
                ensure!(
                    existing.sha256 == expected.sha256,
                    "existing cached worker differs from this source"
                );
                return Ok(existing);
            }
            let (mut input, source_identity) = alcomd_platform::open_plain_file(source)?;
            ensure!(
                source_identity == expected.identity,
                "source helper identity changed before caching"
            );
            let temporary = self.directory.join(format!(".worker-{}", Uuid::new_v4()));
            let mut output = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o500)
                .open(&temporary)?;
            let count = std::io::copy(
                &mut Read::by_ref(&mut input).take(MAX_HELPER + 1),
                &mut output,
            )?;
            ensure!(count <= MAX_HELPER, "source helper exceeds cache limit");
            output.flush()?;
            output.sync_all()?;
            drop(output);
            ensure!(
                storage::file_sha256(&temporary, MAX_HELPER)? == expected.sha256
                    && alcomd_platform::open_plain_file(source)?.1 == expected.identity,
                "source helper changed while entering protected cache"
            );
            alcomd_platform::publish_path_no_replace(&temporary, &self.image_path())?;
            alcomd_platform::sync_directory(&self.directory)?;
            self.image()
        }
        fn publish_context(&mut self, context: &WorkerContext) -> Result<()> {
            storage::write_private_json(&self.directory, CONTEXT_NAME, context)?;
            Ok(())
        }
    }

    fn read_request(path: &Path, expected: &str) -> Result<WorkerRequest> {
        ensure!(
            path.is_absolute() && path.file_name() == Some(OsStr::new(REQUEST_NAME)),
            "invalid private retirement request path"
        );
        alcomd_platform::resolve_plain_storage_directory(path.parent().context("request parent")?)?;
        let (file, _) = alcomd_platform::open_plain_file(path)?;
        let mut bytes = Vec::new();
        file.take(storage::RECORD_LIMIT + 1)
            .read_to_end(&mut bytes)?;
        ensure!(
            bytes.len() as u64 <= storage::RECORD_LIMIT && storage::sha256(&bytes) == expected,
            "retirement request bytes changed"
        );
        let request: WorkerRequest = serde_json::from_slice(&bytes)?;
        validate_request(&request)?;
        ensure!(
            storage::sha256(&serde_json::to_vec(&request)?) == expected,
            "retirement request is not the current canonical record"
        );
        Ok(request)
    }

    fn verify_original(request: &WorkerRequest) -> Result<()> {
        let actual = snapshot::capture(&request.retained)?;
        ensure!(
            actual.identity == request.inventory.root_identity
                && actual.content_sha256 == request.inventory.original_sha256,
            "source application changed before privileged retirement preparation"
        );
        Ok(())
    }

    pub(crate) fn run(path: &Path, expected: &str) -> Result<serde_json::Value> {
        let output = Command::new("/usr/bin/id")
            .arg("-u")
            .stdin(Stdio::null())
            .output()?;
        ensure!(
            output.status.success() && output.stdout == b"0\n",
            "retirement worker requires system authorization"
        );
        ensure!(digest_valid(expected), "invalid retirement request digest");
        let executable = std::env::current_exe()?;
        let parent = executable.parent().context("worker executable parent")?;
        if parent.parent() == Some(Path::new(SYSTEM_CACHE_PARENT)) {
            let name = parent
                .file_name()
                .and_then(|value| value.to_str())
                .context("cache name")?;
            let transaction: Uuid = name
                .strip_prefix(CACHE_PREFIX)
                .context("unknown private worker cache")?
                .parse()?;
            let mut cache = RootCache::open(transaction, false)?;
            ensure!(
                executable == cache.image_path(),
                "worker image escaped its protected cache"
            );
            let current = cache.image()?;
            if cache.context()?.is_none() {
                let request = read_request(path, expected)?;
                ensure!(
                    request.transaction_id == transaction,
                    "bootstrap cache belongs to another transaction"
                );
                let source_path = request.retained.join(SOURCE_HELPER);
                let source = protected_source(&source_path, false)?;
                ensure!(
                    current.sha256 == source.sha256,
                    "bootstrap image differs from the protected source helper"
                );
                return Ok(serde_json::to_value(prepare(
                    &mut cache,
                    path,
                    expected,
                    &request,
                    &source_path,
                    &source,
                    || verify_original(&request),
                )?)?);
            }
            return Ok(serde_json::to_value(finish(
                &cache,
                path,
                expected,
                &current,
                |root, inventory| {
                    super::super::remove_application_using(
                        root,
                        inventory,
                        &|file| {
                            alcomd_platform::open_macos_bundle_file_for_deletion(
                                root,
                                &inventory.root_identity,
                                file,
                            )
                        },
                        &|directory, expected_directory, expected_parent| {
                            alcomd_platform::remove_macos_bundle_directory(
                                root,
                                &inventory.root_identity,
                                directory,
                                expected_directory,
                                expected_parent,
                            )
                        },
                    )
                },
            )?)?);
        }
        ensure!(
            executable.ends_with(SOURCE_HELPER),
            "retirement must start from the protected source helper"
        );
        let source_root = executable
            .parent()
            .and_then(Path::parent)
            .and_then(Path::parent)
            .context("source application root")?;
        let transaction = transaction_from_retained(source_root)?;
        let request = read_request(path, expected)?;
        ensure!(
            request.transaction_id == transaction && request.retained == source_root,
            "source helper belongs to another application"
        );
        let source = protected_source(&executable, false)?;
        let mut cache = RootCache::open(transaction, true)?;
        let response = prepare(
            &mut cache,
            path,
            expected,
            &request,
            &executable,
            &source,
            || verify_original(&request),
        )?;
        Ok(serde_json::to_value(response)?)
    }

    pub(crate) fn request(
        transaction: &Path,
        root: &Path,
        inventory: &RetirementInventory,
    ) -> Result<Option<RetirementResult>> {
        let request = WorkerRequest {
            schema: 1,
            transaction_id: transaction_from_retained(root)?,
            retained: root.to_owned(),
            inventory: inventory.clone(),
        };
        validate_request(&request)?;
        let request_path = storage::write_private_json(transaction, REQUEST_NAME, &request)?;
        let request_sha256 = storage::file_sha256(&request_path, storage::RECORD_LIMIT)?;
        let source = root.join(SOURCE_HELPER);
        let cache = cache_directory(request.transaction_id);
        let cache_trusted = ordinary_cache(&cache).is_ok() && !super::super::writable(&cache)?;
        let source_image = if cache_trusted {
            None
        } else {
            protected_source(&source, false).ok()
        };
        if let Some(image) = &source_image {
            let helper = helper_entry(&request)?;
            ensure!(
                helper.sha256.as_ref() == Some(&image.sha256) && helper.identity == image.identity,
                "source helper differs from the originally confirmed protected object"
            );
        }
        if source_image.is_none() && !cache_trusted {
            return Ok(None);
        }
        let source_not_replaceable =
            source_image.is_some() && protected_source(&source, true).is_ok();
        let mut bootstrap = cache_trusted || !source_not_replaceable;
        let mut program = if cache_trusted {
            cache.join(env!("CARGO_PKG_NAME"))
        } else {
            source.clone()
        };
        for _ in 0..2 {
            let mut command = Command::new("/usr/bin/osascript");
            command.args(["-e", super::super::APPLE_SCRIPT]);
            if bootstrap {
                let expected_helper = helper_entry(&request)?
                    .sha256
                    .as_deref()
                    .context("source helper digest")?;
                command
                    .args(["/bin/sh", "-c", BOOTSTRAP, "alcomd3-retirement-bootstrap"])
                    .arg(&cache)
                    .arg(&source)
                    .arg(expected_helper)
                    .arg(&request_path)
                    .arg(&request_sha256);
            } else {
                command
                    .arg(&program)
                    .arg("--macos-retirement-request")
                    .arg(&request_path)
                    .arg("--macos-request-sha256")
                    .arg(&request_sha256);
            }
            let output = command
                .env_clear()
                .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
                .stdin(Stdio::null())
                .output()?;
            ensure!(
                output.status.success() && output.stdout.len() as u64 <= storage::RECORD_LIMIT,
                "source application retirement authorization was cancelled or did not complete"
            );
            let response: WorkerResponse = serde_json::from_slice(&output.stdout)?;
            match response {
                WorkerResponse::Prepared => {
                    ordinary_cache(&cache)?;
                    ensure!(
                        !super::super::writable(&cache)?,
                        "requester can modify the prepared worker cache"
                    );
                    program = cache.join(env!("CARGO_PKG_NAME"));
                    bootstrap = false;
                }
                WorkerResponse::Retired { result } => {
                    ensure!(
                        result.schema == 1
                            && result.original_identity == inventory.root_identity
                            && result.original_sha256 == inventory.original_sha256,
                        "retirement result differs from the confirmed source"
                    );
                    return Ok(Some(result));
                }
            }
        }
        anyhow::bail!("protected retirement worker preparation did not converge")
    }
}

#[cfg(target_os = "macos")]
pub(super) use native::{request, run};

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::fs;

    #[derive(Default)]
    struct FixtureCache {
        context: Option<WorkerContext>,
        image: Option<WorkerImage>,
        corrupt_copy: bool,
        fail_publication: bool,
    }
    impl Cache for FixtureCache {
        fn context(&self) -> Result<Option<WorkerContext>> {
            Ok(self.context.clone())
        }
        fn image(&self) -> Result<WorkerImage> {
            self.image.clone().context("fixture worker missing")
        }
        fn retain(&mut self, _source: &Path, expected: &WorkerImage) -> Result<WorkerImage> {
            if let Some(image) = &self.image {
                return Ok(image.clone());
            }
            let image = WorkerImage {
                sha256: if self.corrupt_copy {
                    "0".repeat(64)
                } else {
                    expected.sha256.clone()
                },
                identity: vec![7; 16],
            };
            self.image = Some(image.clone());
            Ok(image)
        }
        fn publish_context(&mut self, context: &WorkerContext) -> Result<()> {
            ensure!(
                !self.fail_publication,
                "fixture storage exhausted before context publication"
            );
            self.context = Some(context.clone());
            Ok(())
        }
    }

    struct Fixture {
        _directory: tempfile::TempDir,
        request_path: PathBuf,
        request: WorkerRequest,
        source_image: WorkerImage,
    }
    impl Fixture {
        fn new() -> Result<Self> {
            let directory = tempfile::tempdir()?;
            let parent = fs::canonicalize(directory.path())?;
            let transaction_id = Uuid::new_v4();
            let retained = parent.join(format!(".alcomd3-retained-{transaction_id}.app"));
            fs::create_dir_all(retained.join("Contents/MacOS"))?;
            fs::create_dir(retained.join("Empty"))?;
            fs::write(retained.join(SOURCE_HELPER), b"official helper fixture")?;
            fs::write(retained.join("Contents/payload"), b"original application")?;
            let captured = snapshot::capture(&retained)?;
            let inventory = super::super::retirement_inventory(
                &retained,
                &captured.identity,
                &captured.content_sha256,
            )?;
            let request = WorkerRequest {
                schema: 1,
                transaction_id,
                retained,
                inventory,
            };
            let helper = helper_entry(&request)?;
            let source_image = WorkerImage {
                sha256: helper.sha256.clone().context("fixture helper digest")?,
                identity: helper.identity.clone(),
            };
            Ok(Self {
                _directory: directory,
                request_path: parent.join(REQUEST_NAME),
                request,
                source_image,
            })
        }
        fn digest(&self) -> Result<String> {
            Ok(storage::sha256(&serde_json::to_vec(&self.request)?))
        }
        fn prepare(
            &self,
            cache: &mut FixtureCache,
            verified: &Cell<usize>,
        ) -> Result<WorkerResponse> {
            prepare(
                cache,
                &self.request_path,
                &self.digest()?,
                &self.request,
                &self.request.retained.join(SOURCE_HELPER),
                &self.source_image,
                || {
                    verified.set(verified.get() + 1);
                    let captured = snapshot::capture(&self.request.retained)?;
                    ensure!(
                        captured.identity == self.request.inventory.root_identity
                            && captured.content_sha256 == self.request.inventory.original_sha256,
                        "fixture original snapshot changed"
                    );
                    Ok(())
                },
            )
        }
    }

    #[test]
    fn ordinary_cache_proof_accepts_private_root_leaf_without_entering_it_and_rejects_replaceable_entries()
    -> Result<()> {
        let parent = DirectoryProof {
            uid: 0,
            mode: 0o755,
            plain_directory: true,
            device: 1,
            inode: 2,
        };
        let leaf = DirectoryProof {
            uid: 0,
            mode: 0o700,
            plain_directory: true,
            device: 1,
            inode: 3,
        };
        validate_ordinary_cache(parent, leaf)?;
        assert!(
            validate_ordinary_cache(
                DirectoryProof {
                    mode: 0o1777,
                    ..parent
                },
                leaf
            )
            .is_err()
        );
        assert!(
            validate_ordinary_cache(
                DirectoryProof {
                    mode: 0o777,
                    ..parent
                },
                leaf
            )
            .is_err()
        );
        assert!(validate_ordinary_cache(parent, DirectoryProof { uid: 501, ..leaf }).is_err());
        assert!(
            validate_ordinary_cache(
                parent,
                DirectoryProof {
                    mode: 0o777,
                    ..leaf
                }
            )
            .is_err()
        );
        assert!(
            validate_ordinary_cache(
                parent,
                DirectoryProof {
                    plain_directory: false,
                    ..leaf
                }
            )
            .is_err()
        );
        assert!(validate_ordinary_cache(parent, DirectoryProof { device: 9, ..leaf }).is_err());
        Ok(())
    }

    #[test]
    fn prepared_worker_cleans_only_the_confirmed_set_and_retries_after_source_helper_removal()
    -> Result<()> {
        let fixture = Fixture::new()?;
        let mut cache = FixtureCache::default();
        let verified = Cell::new(0);
        assert!(matches!(
            fixture.prepare(&mut cache, &verified)?,
            WorkerResponse::Prepared
        ));
        assert!(fixture.request.retained.join(SOURCE_HELPER).try_exists()?);
        assert_eq!(verified.get(), 1);
        fs::write(fixture.request.retained.join("unknown"), b"must remain")?;
        let image = cache.image()?;
        let response = finish(
            &cache,
            &fixture.request_path,
            &fixture.digest()?,
            &image,
            super::super::remove_application,
        )?;
        let WorkerResponse::Retired { result } = response else {
            anyhow::bail!("fixture did not finish")
        };
        assert!(result.retained_residue);
        assert_eq!(
            fs::read(fixture.request.retained.join("unknown"))?,
            b"must remain"
        );
        assert!(!fixture.request.retained.join(SOURCE_HELPER).try_exists()?);
        let repeated = finish(
            &cache,
            &fixture.request_path,
            &fixture.digest()?,
            &image,
            super::super::remove_application,
        )?;
        let WorkerResponse::Retired { result: repeated } = repeated else {
            anyhow::bail!("fixture retry did not finish")
        };
        assert_eq!(result, repeated);
        assert_eq!(verified.get(), 1);
        Ok(())
    }

    #[test]
    fn source_process_and_replaced_same_digest_cache_cannot_enter_the_cleaning_phase() -> Result<()>
    {
        let fixture = Fixture::new()?;
        let mut cache = FixtureCache::default();
        fixture.prepare(&mut cache, &Cell::new(0))?;
        let invoked = Cell::new(false);
        assert!(
            finish(
                &cache,
                &fixture.request_path,
                &fixture.digest()?,
                &fixture.source_image,
                |_, _| {
                    invoked.set(true);
                    anyhow::bail!("must not execute")
                }
            )
            .is_err()
        );
        let image = cache.image()?;
        cache
            .image
            .as_mut()
            .context("fixture cache missing")?
            .identity = vec![9; 16];
        assert!(
            finish(
                &cache,
                &fixture.request_path,
                &fixture.digest()?,
                &image,
                |_, _| {
                    invoked.set(true);
                    anyhow::bail!("must not execute")
                }
            )
            .is_err()
        );
        assert!(!invoked.get());
        assert!(fixture.request.retained.join(SOURCE_HELPER).try_exists()?);
        Ok(())
    }

    #[test]
    fn failed_context_publication_retains_the_original_and_retries_the_same_candidate() -> Result<()>
    {
        let fixture = Fixture::new()?;
        let mut cache = FixtureCache {
            fail_publication: true,
            ..FixtureCache::default()
        };
        let verified = Cell::new(0);
        assert!(fixture.prepare(&mut cache, &verified).is_err());
        assert!(cache.context.is_none());
        assert!(fixture.request.retained.join(SOURCE_HELPER).try_exists()?);
        cache.fail_publication = false;
        fixture.prepare(&mut cache, &verified)?;
        assert_eq!(verified.get(), 2);
        assert!(cache.context.is_some());
        let image = cache.image()?;
        let response = finish(
            &cache,
            &fixture.request_path,
            &fixture.digest()?,
            &image,
            super::super::remove_application,
        )?;
        let WorkerResponse::Retired { result } = response else {
            anyhow::bail!("fixture did not finish")
        };
        assert!(!result.retained_residue);
        assert!(!fixture.request.retained.try_exists()?);
        Ok(())
    }

    #[test]
    fn corrupted_copy_and_rewritten_request_cannot_publish_or_reuse_a_context() -> Result<()> {
        let fixture = Fixture::new()?;
        let mut cache = FixtureCache {
            corrupt_copy: true,
            ..FixtureCache::default()
        };
        assert!(fixture.prepare(&mut cache, &Cell::new(0)).is_err());
        assert!(cache.context.is_none());
        let mut cache = FixtureCache::default();
        fixture.prepare(&mut cache, &Cell::new(0))?;
        let image = cache.image()?;
        assert!(
            finish(
                &cache,
                &fixture.request_path,
                &"f".repeat(64),
                &image,
                |_, _| anyhow::bail!("must not execute")
            )
            .is_err()
        );
        let mut changed = fixture.request.clone();
        changed.inventory.entries[0].identity = vec![3; 16];
        let changed_digest = storage::sha256(&serde_json::to_vec(&changed)?);
        assert!(
            prepare(
                &mut cache,
                &fixture.request_path,
                &changed_digest,
                &changed,
                &changed.retained.join(SOURCE_HELPER),
                &fixture.source_image,
                || anyhow::bail!("must not reinterpret original")
            )
            .is_err()
        );
        assert!(fixture.request.retained.join(SOURCE_HELPER).try_exists()?);
        Ok(())
    }

    #[test]
    fn swapped_parent_and_unknown_nonempty_directory_are_preserved() -> Result<()> {
        let fixture = Fixture::new()?;
        let mut cache = FixtureCache::default();
        fixture.prepare(&mut cache, &Cell::new(0))?;
        let root = &fixture.request.retained;
        fs::rename(root.join("Contents/MacOS"), root.join("SavedMacOS"))?;
        fs::create_dir(root.join("Contents/MacOS"))?;
        fs::write(root.join(SOURCE_HELPER), b"unrelated replacement")?;
        fs::write(root.join("Empty/new-third-party"), b"unknown data")?;
        let image = cache.image()?;
        let response = finish(
            &cache,
            &fixture.request_path,
            &fixture.digest()?,
            &image,
            super::super::remove_application,
        )?;
        let WorkerResponse::Retired { result } = response else {
            anyhow::bail!("fixture did not finish")
        };
        assert!(result.retained_residue);
        assert_eq!(
            fs::read(root.join(SOURCE_HELPER))?,
            b"unrelated replacement"
        );
        assert_eq!(
            fs::read(root.join("SavedMacOS/alcomd3-handoff"))?,
            b"official helper fixture"
        );
        assert_eq!(
            fs::read(root.join("Empty/new-third-party"))?,
            b"unknown data"
        );
        Ok(())
    }
}

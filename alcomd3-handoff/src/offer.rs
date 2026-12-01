//! Signed, source-specific declarations consumed only by the 3.5.0 handoff.
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use chrono::{DateTime, Utc};
use futures::StreamExt as _;
use minisign_verify::{PublicKey, Signature};
use semver::Version;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use url::Url;

pub const MAX_MANIFEST_BYTES: usize = 32 * 1024;
pub const MAX_SIGNATURE_BYTES: usize = 4096;
pub const MAX_ASSET_BYTES: u64 = 512 * 1024 * 1024;
pub const WINDOWS_ASSET_BYTES: u64 = 256 * 1024 * 1024;
pub const MAX_SERIAL: u64 = 9_007_199_254_740_991;

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Asset {
    pub name: String,
    pub url: String,
    pub bytes: u64,
    pub sha256: String,
    pub signature: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Manifest {
    pub schema: u32,
    pub purpose: String,
    pub source_product: String,
    pub source_version: String,
    pub target_product: String,
    pub target_version: String,
    pub channel: String,
    pub target: String,
    pub format: String,
    pub serial: u64,
    pub issued_at: String,
    pub expires_at: String,
    pub asset: Asset,
    pub product_manifest_sha256: String,
    pub discord_package_sha256: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AcceptedOffer {
    pub channel: String,
    pub target: String,
    pub format: String,
    pub serial: u64,
    pub manifest_sha256: String,
}

pub struct OfferContext<'a> {
    pub channel: &'a str,
    pub target: &'a str,
    pub format: &'a str,
    pub allowed_hosts: &'a [&'a str],
    pub now: DateTime<Utc>,
    pub previous: Option<&'a AcceptedOffer>,
    /// Only a persisted, exact manifest may ignore expiry during recovery.
    pub resume_manifest_sha256: Option<&'a str>,
}

#[derive(Clone, Debug)]
pub struct VerifiedOffer {
    pub manifest: Manifest,
    pub accepted: AcceptedOffer,
    pub raw_manifest: Vec<u8>,
    pub signature: String,
}

pub fn digest(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn is_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn safe_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 200
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        && name != "."
        && name != ".."
}

pub fn checked_url(value: &str, allowed_hosts: &[&str]) -> Result<Url> {
    ensure!(value.len() <= 2048, "handoff URL exceeds its limit");
    let url = Url::parse(value).context("invalid handoff URL")?;
    ensure!(
        url.scheme() == "https"
            && url.username().is_empty()
            && url.password().is_none()
            && url.fragment().is_none()
            && url.port_or_known_default() == Some(443)
            && url
                .host_str()
                .is_some_and(|host| allowed_hosts.contains(&host)),
        "handoff URL is outside the configured HTTPS origins"
    );
    Ok(url)
}

/// No debug override is permitted for the handoff trust boundary.
pub fn verify_signature(
    bytes: &[u8],
    signature_text: &str,
    encoded_public_key: &str,
    file_name: &str,
    purpose: &str,
) -> Result<()> {
    ensure!(
        signature_text.len() <= MAX_SIGNATURE_BYTES,
        "handoff signature exceeds its limit"
    );
    let key_text = String::from_utf8(STANDARD.decode(encoded_public_key.trim())?)?;
    let key = PublicKey::decode(&key_text).context("invalid handoff public key")?;
    let signature = Signature::decode(signature_text).context("invalid handoff signature")?;
    key.verify(bytes, &signature, true)
        .context("handoff signature verification failed")?;
    let comment = signature.trusted_comment();
    let mut file = None;
    let mut intent = None;
    for part in comment.split_whitespace() {
        if let Some(value) = part.strip_prefix("file:") {
            ensure!(
                file.replace(value).is_none(),
                "duplicate handoff signature file"
            );
        }
        if let Some(value) = part.strip_prefix("purpose:") {
            ensure!(
                intent.replace(value).is_none(),
                "duplicate handoff signature purpose"
            );
        }
    }
    ensure!(
        file == Some(file_name) && intent == Some(purpose),
        "handoff signature has a different purpose or file"
    );
    Ok(())
}

pub fn verify_offer(
    raw_manifest: &[u8],
    signature: &str,
    encoded_public_key: &str,
    context: &OfferContext<'_>,
) -> Result<VerifiedOffer> {
    ensure!(
        raw_manifest.len() <= MAX_MANIFEST_BYTES,
        "handoff manifest exceeds its limit"
    );
    ensure!(
        matches!(context.channel, "stable" | "beta"),
        "invalid handoff channel"
    );
    verify_signature(
        raw_manifest,
        signature,
        encoded_public_key,
        &format!("{}.json", context.channel),
        "handoff-manifest",
    )?;
    let manifest: Manifest =
        serde_json::from_slice(raw_manifest).context("invalid handoff manifest")?;
    validate_manifest(&manifest, context)?;
    let manifest_sha256 = digest(raw_manifest);
    let accepted = AcceptedOffer {
        channel: manifest.channel.clone(),
        target: manifest.target.clone(),
        format: manifest.format.clone(),
        serial: manifest.serial,
        manifest_sha256: manifest_sha256.clone(),
    };
    if let Some(previous) = context.previous {
        ensure!(
            previous.channel == accepted.channel
                && previous.target == accepted.target
                && previous.format == accepted.format,
            "handoff acceptance belongs to a different stream"
        );
        ensure!(
            accepted.serial >= previous.serial
                && (accepted.serial != previous.serial
                    || accepted.manifest_sha256 == previous.manifest_sha256),
            "handoff manifest is a replay or a conflicting sequence"
        );
    }
    let issued = DateTime::parse_from_rfc3339(&manifest.issued_at)?;
    let expires = DateTime::parse_from_rfc3339(&manifest.expires_at)?;
    ensure!(
        issued.offset().local_minus_utc() == 0
            && expires.offset().local_minus_utc() == 0
            && manifest.issued_at.ends_with('Z')
            && manifest.expires_at.ends_with('Z')
            && issued < expires
            && expires.signed_duration_since(issued).num_seconds() <= 7 * 24 * 3600,
        "invalid handoff validity window"
    );
    if let Some(resume_digest) = context.resume_manifest_sha256 {
        ensure!(
            resume_digest == manifest_sha256,
            "handoff recovery manifest changed"
        );
        let previous = context
            .previous
            .context("handoff recovery requires durable acceptance")?;
        ensure!(previous == &accepted, "handoff recovery acceptance differs");
    } else {
        ensure!(
            issued.with_timezone(&Utc) <= context.now && context.now < expires.with_timezone(&Utc),
            "handoff manifest is not currently valid"
        );
    }
    Ok(VerifiedOffer {
        manifest,
        accepted,
        raw_manifest: raw_manifest.to_vec(),
        signature: signature.to_owned(),
    })
}

fn validate_manifest(manifest: &Manifest, context: &OfferContext<'_>) -> Result<()> {
    ensure!(
        manifest.schema == 1
            && manifest.purpose == "v4-handoff"
            && manifest.source_product == "ALCOMD3"
            && manifest.source_version == "3.5.0"
            && manifest.target_product == "alcomd"
            && manifest.channel == context.channel
            && manifest.target == context.target
            && manifest.format == context.format,
        "handoff manifest does not match this source, channel or platform"
    );
    ensure!(
        manifest
            .discord_package_sha256
            .as_deref()
            .is_none_or(is_digest),
        "invalid Discord package digest"
    );
    let version = Version::parse(&manifest.target_version)?;
    ensure!(
        version.major == 4
            && version.build.is_empty()
            && (context.channel == "beta" || version.pre.is_empty()),
        "handoff target version is outside the requested channel"
    );
    ensure!(
        matches!(
            (manifest.target.as_str(), manifest.format.as_str()),
            ("windows-x86_64", "inno")
                | ("darwin-aarch64", "dmg")
                | ("linux-x86_64", "appimage" | "deb")
        ),
        "unsupported handoff platform or format"
    );
    ensure!(
        (1..=MAX_SERIAL).contains(&manifest.serial)
            && safe_name(&manifest.asset.name)
            && manifest.asset.bytes > 0
            && manifest.asset.bytes <= MAX_ASSET_BYTES
            && is_digest(&manifest.asset.sha256)
            && is_digest(&manifest.product_manifest_sha256)
            && !manifest.asset.signature.is_empty()
            && manifest.asset.signature.len() <= MAX_SIGNATURE_BYTES,
        "invalid handoff asset or sequence"
    );
    ensure!(
        manifest.target != "windows-x86_64" || manifest.asset.bytes <= WINDOWS_ASSET_BYTES,
        "Windows handoff asset exceeds the approved download limit"
    );
    let url = checked_url(&manifest.asset.url, context.allowed_hosts)?;
    ensure!(
        url.path_segments().and_then(|mut parts| parts.next_back())
            == Some(manifest.asset.name.as_str())
            && url.query().is_none(),
        "handoff asset URL does not identify the signed file"
    );
    Ok(())
}

fn client() -> Result<reqwest::Client> {
    Ok(reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(15))
        .timeout(Duration::from_secs(300))
        .build()?)
}

async fn fetch_bytes(
    client: &reqwest::Client,
    mut url: Url,
    allowed_hosts: &[&str],
    limit: usize,
    allow_empty: bool,
) -> Result<Option<Vec<u8>>> {
    for redirects in 0..=4 {
        checked_url(url.as_str(), allowed_hosts)?;
        let response = client
            .get(url.clone())
            .header(reqwest::header::ACCEPT_ENCODING, "identity")
            .send()
            .await?;
        if response.status().is_redirection() {
            ensure!(redirects < 4, "too many handoff redirects");
            let location = response
                .headers()
                .get(reqwest::header::LOCATION)
                .context("handoff redirect has no destination")?
                .to_str()?;
            url = url.join(location)?;
            checked_url(url.as_str(), allowed_hosts)?;
            continue;
        }
        if allow_empty && response.status() == reqwest::StatusCode::NO_CONTENT {
            return Ok(None);
        }
        ensure!(
            response.status() == reqwest::StatusCode::OK,
            "handoff download failed"
        );
        ensure!(
            response
                .content_length()
                .is_none_or(|length| length <= limit as u64),
            "handoff response exceeds its limit"
        );
        let mut stream = response.bytes_stream();
        let mut bytes = Vec::new();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk?;
            ensure!(
                bytes
                    .len()
                    .checked_add(chunk.len())
                    .is_some_and(|length| length <= limit),
                "handoff response exceeds its limit"
            );
            bytes.extend_from_slice(&chunk);
        }
        return Ok(Some(bytes));
    }
    unreachable!("the redirect budget is bounded")
}

pub async fn fetch_offer(
    endpoint: &str,
    encoded_public_key: &str,
    context: &OfferContext<'_>,
) -> Result<Option<VerifiedOffer>> {
    let url = checked_url(endpoint, context.allowed_hosts)?;
    ensure!(
        url.query().is_none()
            && url.path_segments().and_then(|mut p| p.next_back())
                == Some(format!("{}.json", context.channel).as_str()),
        "invalid handoff declaration endpoint"
    );
    let client = client()?;
    let Some(bytes) = fetch_bytes(
        &client,
        url.clone(),
        context.allowed_hosts,
        MAX_MANIFEST_BYTES,
        true,
    )
    .await?
    else {
        return Ok(None);
    };
    let signature_url = checked_url(&format!("{endpoint}.sig"), context.allowed_hosts)?;
    let signature = fetch_bytes(
        &client,
        signature_url,
        context.allowed_hosts,
        MAX_SIGNATURE_BYTES,
        false,
    )
    .await?
    .context("handoff signature missing")?;
    let signature =
        std::str::from_utf8(&signature).context("invalid handoff signature encoding")?;
    Ok(Some(verify_offer(
        &bytes,
        signature,
        encoded_public_key,
        context,
    )?))
}

pub async fn download_asset(
    offer: &VerifiedOffer,
    encoded_public_key: &str,
    allowed_hosts: &[&str],
) -> Result<Vec<u8>> {
    let asset = &offer.manifest.asset;
    let url = checked_url(&asset.url, allowed_hosts)?;
    let bytes = fetch_bytes(
        &client()?,
        url,
        allowed_hosts,
        asset.bytes.try_into()?,
        false,
    )
    .await?
    .context("handoff asset missing")?;
    verify_asset(&bytes, offer, encoded_public_key)?;
    Ok(bytes)
}

pub fn verify_asset(bytes: &[u8], offer: &VerifiedOffer, encoded_public_key: &str) -> Result<()> {
    let asset = &offer.manifest.asset;
    ensure!(
        bytes.len() as u64 == asset.bytes && digest(bytes) == asset.sha256,
        "handoff asset differs from its signed size or digest"
    );
    verify_signature(
        bytes,
        &asset.signature,
        encoded_public_key,
        &asset.name,
        "handoff-asset",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    fn manifest() -> Manifest {
        Manifest {
            schema: 1,
            purpose: "v4-handoff".into(),
            source_product: "ALCOMD3".into(),
            source_version: "3.5.0".into(),
            target_product: "alcomd".into(),
            target_version: "4.0.0".into(),
            channel: "stable".into(),
            target: "linux-x86_64".into(),
            format: "deb".into(),
            serial: 1,
            issued_at: "2026-12-01T00:00:00Z".into(),
            expires_at: "2026-12-02T00:00:00Z".into(),
            asset: Asset {
                name: "bridge.tar.gz".into(),
                url: "https://example.test/bridge.tar.gz".into(),
                bytes: 1,
                sha256: "01".repeat(32),
                signature: "signature".into(),
            },
            product_manifest_sha256: "02".repeat(32),
            discord_package_sha256: None,
        }
    }
    fn context<'a>() -> OfferContext<'a> {
        OfferContext {
            channel: "stable",
            target: "linux-x86_64",
            format: "deb",
            allowed_hosts: &["example.test"],
            now: DateTime::parse_from_rfc3339("2026-12-01T12:00:00Z")
                .unwrap()
                .with_timezone(&Utc),
            previous: None,
            resume_manifest_sha256: None,
        }
    }
    fn signed(
        data: &Manifest,
        key: &minisign::KeyPair,
        purpose: &str,
    ) -> (Vec<u8>, String, String) {
        let bytes = serde_json::to_vec(data).unwrap();
        let signature = minisign::sign(
            Some(&key.pk),
            &key.sk,
            std::io::Cursor::new(&bytes),
            Some(&format!("file:stable.json purpose:{purpose}")),
            Some("synthetic test"),
        )
        .unwrap();
        let public = STANDARD.encode(key.pk.to_box().unwrap().to_string());
        (bytes, signature.to_string(), public)
    }
    #[test]
    fn verifies_signatures_before_parsing_and_binds_purpose_and_file() {
        let key = minisign::KeyPair::generate_unencrypted_keypair().unwrap();
        let (bytes, signature, public) = signed(&manifest(), &key, "handoff-manifest");
        let offer = verify_offer(&bytes, &signature, &public, &context()).unwrap();
        assert_eq!(offer.accepted.manifest_sha256, digest(&bytes));
        let mut corrupt = bytes.clone();
        corrupt[0] = b'[';
        assert!(verify_offer(&corrupt, &signature, &public, &context()).is_err());
        let (_, wrong_purpose, _) = signed(&manifest(), &key, "release");
        assert!(verify_offer(&bytes, &wrong_purpose, &public, &context()).is_err());
        let other = minisign::KeyPair::generate_unencrypted_keypair().unwrap();
        let other_public = STANDARD.encode(other.pk.to_box().unwrap().to_string());
        assert!(verify_offer(&bytes, &signature, &other_public, &context()).is_err());
    }
    #[test]
    fn replay_expiry_and_exact_offline_resume_are_independent() {
        let key = minisign::KeyPair::generate_unencrypted_keypair().unwrap();
        let (bytes, signature, public) = signed(&manifest(), &key, "handoff-manifest");
        let offer = verify_offer(&bytes, &signature, &public, &context()).unwrap();
        let mut request = context();
        let expired = DateTime::parse_from_rfc3339("2026-12-03T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        request.now = expired;
        request.previous = Some(&offer.accepted);
        assert!(verify_offer(&bytes, &signature, &public, &request).is_err());
        request.resume_manifest_sha256 = Some(&offer.accepted.manifest_sha256);
        verify_offer(&bytes, &signature, &public, &request).unwrap();
        request.resume_manifest_sha256 = Some("wrong");
        assert!(verify_offer(&bytes, &signature, &public, &request).is_err());
        let mut changed = manifest();
        changed.asset.bytes = 2;
        let (other, other_signature, _) = signed(&changed, &key, "handoff-manifest");
        request = context();
        request.previous = Some(&offer.accepted);
        assert!(verify_offer(&other, &other_signature, &public, &request).is_err());
        changed.serial = 2;
        let (next, next_signature, _) = signed(&changed, &key, "handoff-manifest");
        verify_offer(&next, &next_signature, &public, &request).unwrap();
    }
    #[test]
    fn asset_signature_does_not_authorize_a_manifest_or_different_bytes() {
        let key = minisign::KeyPair::generate_unencrypted_keypair().unwrap();
        let asset = b"synthetic executable";
        let mut data = manifest();
        data.asset.bytes = asset.len() as u64;
        data.asset.sha256 = digest(asset);
        data.asset.signature = minisign::sign(
            Some(&key.pk),
            &key.sk,
            std::io::Cursor::new(asset),
            Some("file:bridge.tar.gz purpose:handoff-asset"),
            Some("synthetic test"),
        )
        .unwrap()
        .to_string();
        let (bytes, signature, public) = signed(&data, &key, "handoff-manifest");
        let verified = verify_offer(&bytes, &signature, &public, &context()).unwrap();
        verify_asset(asset, &verified, &public).unwrap();
        assert!(verify_asset(b"changed", &verified, &public).is_err());
        assert!(verify_offer(&bytes, &data.asset.signature, &public, &context()).is_err());
    }

    #[test]
    fn matches_only_the_single_source_and_exact_platform() {
        let mut data = manifest();
        validate_manifest(&data, &context()).unwrap();
        data.source_version = "3.4.0".into();
        assert!(validate_manifest(&data, &context()).is_err());
        data.source_version = "3.5.0".into();
        data.format = "appimage".into();
        assert!(validate_manifest(&data, &context()).is_err());
        data.format = "deb".into();
        data.target_version = "4.0.0-beta.1".into();
        assert!(validate_manifest(&data, &context()).is_err());
    }
    #[test]
    fn discord_consent_and_windows_download_limits_remain_explicit() {
        let mut data = manifest();
        data.discord_package_sha256 = Some("ab".repeat(32));
        validate_manifest(&data, &context()).unwrap();
        data.discord_package_sha256 = Some("unbound".into());
        assert!(validate_manifest(&data, &context()).is_err());
        data.discord_package_sha256 = None;
        data.target = "windows-x86_64".into();
        data.format = "inno".into();
        data.asset.bytes = WINDOWS_ASSET_BYTES + 1;
        let mut request = context();
        request.target = "windows-x86_64";
        request.format = "inno";
        assert!(validate_manifest(&data, &request).is_err());
        data.asset.bytes = WINDOWS_ASSET_BYTES;
        validate_manifest(&data, &request).unwrap();
    }

    #[test]
    fn rejects_host_paths_asset_names_and_oversized_inputs() {
        for url in [
            "http://example.test/x",
            "https://example.test.evil/x",
            "https://user@example.test/x",
            "https://example.test:444/x",
            "https://example.test/x#fragment",
        ] {
            assert!(checked_url(url, &["example.test"]).is_err(), "{url}");
        }
        let mut data = manifest();
        data.asset.name = "../bridge".into();
        assert!(validate_manifest(&data, &context()).is_err());
        data.asset.name = "bridge.tar.gz".into();
        data.asset.bytes = MAX_ASSET_BYTES + 1;
        assert!(validate_manifest(&data, &context()).is_err());
        assert!(verify_offer(&vec![0; MAX_MANIFEST_BYTES + 1], "", "", &context()).is_err());
    }
    #[test]
    fn refuses_unknown_and_duplicate_contract_fields() {
        let json = serde_json::to_string(&manifest()).unwrap();
        assert!(
            serde_json::from_str::<Manifest>(&json.replacen("{", r#"{"schema":1,"#, 1)).is_err()
        );
        assert!(
            serde_json::from_str::<Manifest>(&json.replacen("{", r#"{"command":"unsafe","#, 1))
                .is_err()
        );
    }
}

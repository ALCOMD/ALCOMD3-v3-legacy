# ALCOMD3 3.5.0 release plan

3.5.0 is a development target. The two v3 update domains serve the signed 3.4.0
manifest built from this repository's `main` branch. Publish 3.5.0 only after
the official 4.0.0 release and verification of its installer assets and signatures.

## Finish the migration against the final v4 source

1. Use the existing update controls in v3.5.0. Offer 3.5.0 directly to earlier v3
   releases and offer only 4.0.0 to 3.5.0. Keep the v3 Minisign format for package
   verification. Embed each package URL and signature in the v3 update JSON.
2. Use the standard v4 installer for each supported package format. Reconcile
   Windows installation registration, product paths, and the settings DTOs with
   the final v4 source. Build the paired state initializer from that signed commit
   and bind its digest. Keep the development pair in `alcomd3.config.json`.
3. Windows current-user installs can retire v3 after verified data transfer.
   Windows all-user installs, Linux AppImage/DEB and macOS try a one-time import
   for the current account and keep the old application. Keep any data that lacks
   consent for transfer, including Discord preferences.
4. Verify the original 3.0.0, 3.3.0 and 3.4.0 clients against a local HTTPS
   deployment and confirm they upgrade directly to 3.5.0. Use installed 3.5.0
   to verify that 4.0.0 installs and migrated data is readable. Test rejection
   of any other v4 version and test the supported platform and format matrix.

## Prepare and publish

1. Verify the published official 4.0.0 assets and their signatures in
   `ALCOMD/ALCOMD`. Use the exact signed release source SHA when preparing
   3.5.0. Create the dated changelog entry, localized updater summary JSON and
   `release-metadata/v4-source.json` during `release-prepare`.
2. Prepare and verify the 3.5.0 packages and their signatures in both
   repositories. Use `ALCOMD/ALCOMD` for download URLs. Keep the 3.4.0
   release assets in both repositories.
3. Update the release workflow to generate the standalone v3 site manifest,
   then place the verified result in [`update-site/manifest.json`](../update-site/manifest.json).
   Remove the workflow's old website publication step before releasing 3.5.0.
4. Verify the Cloudflare Pages build from GitHub and each of the four update URLs. The top
   level offers 3.5.0, and `handoff` offers only the fixed 4.0.0.

The [update site README](../update-site/README.md) records the Cloudflare Pages
build settings.

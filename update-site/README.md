# ALCOMD v3 update site

Cloudflare Pages builds this directory from the archive repository's `main` branch.
Set the Pages root to `update-site`, the build command to `node build.mjs`,
and the build output directory to `dist`. The project serves the custom domains
`alcomd3.cqmhv.com` and `alcomd.cqmhv.com`.

`manifest.json` contains the original public signed 3.4.0 update manifest.
The build copies its bytes to the two legacy and two versioned update paths.
A request for any other file, including the site root, returns 404.

Publish 3.5.0 after the official 4.0.0 release and verification of its
installers and signatures. Then use the verified update manifest from the
archive repository's release workflow as the input for the deployment of
`main`. The installer URLs point to the canonical ALCOMD GitHub releases.

See the [3.5.0 release plan](../docs/V35-RELEASE-PLAN.md) for the remaining work.

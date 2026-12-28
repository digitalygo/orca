# Digitalygo release guide

Operational guide for `digitalygo/orca` release preparation. Workflows prepare artifacts only; automated publication, release tokens, and trigger workflows are not configured yet.

See [ci-spec.md](ci-spec.md) for local CI policy limits and [CONTRIBUTING.md](CONTRIBUTING.md) for upstream conventions.

## Current status

| Target             | Workflow                                                                                           | State                | Output and blockers                                                                                                   |
| ------------------ | -------------------------------------------------------------------------------------------------- | -------------------- | --------------------------------------------------------------------------------------------------------------------- |
| Release preflight  | [workflows/digitalygo-release-preflight.yml](workflows/digitalygo-release-preflight.yml)           | Exists (manual only) | Verifies server Node artifacts and Linux dry-run packages; no publish side effects                                    |
| Server tarball     | [workflows/orca-server-artifact.yml](workflows/orca-server-artifact.yml)                           | Exists (x64, arm64)  | Actions artifact only (`tar.gz` and `.sha256`, 7-day retention)                                                       |
| Linux desktop      | [workflows/digitalygo-linux-package.yml](workflows/digitalygo-linux-package.yml)                   | Build-only dry run   | **Not publishable.** Upstream ID/endpoints remain; managed RPM/GI prerequisites unproven                              |
| Android direct APK | [workflows/digitalygo-android-apk.yml](workflows/digitalygo-android-apk.yml)                       | Prepared (unrun)     | Actions artifact only (no publication job); Expo config passed locally; Gradle, signing, and device checks unverified |
| macOS and iOS      | Paused                                                                                             | Not implemented      | No Apple credentials or Digitalygo signing workflows                                                                  |
| Vulnerability scan | [workflows/digitalygo-weekly-vulnerabilities.yml](workflows/digitalygo-weekly-vulnerabilities.yml) | Exists (source only) | Scans lockfiles with Trivy; no artifact coverage                                                                      |

No Windows target is required for this fork.

## Operational steps and blockers

### 1. Run release preflight

[workflows/digitalygo-release-preflight.yml](workflows/digitalygo-release-preflight.yml) runs on `workflow_dispatch` from `digitalygo/orca`'s default branch only. It pins the 40-character event SHA, calls `orca-server-artifact.yml` (`standalone_bun: false`) and `digitalygo-linux-package.yml`, verifies checksums and expected files, and writes a summary without creating tags, releases, or dispatches.

- Server artifacts (`orca-server-linux-x64.tar.gz`, `orca-server-linux-arm64.tar.gz`, and `.sha256` files) pass when `packed=true` and `sha256sum --check` succeeds.
- Linux desktop artifacts (`latest-linux*.yml`, AppImage, `.deb`, `.rpm`) are verified as build-only dry-run outputs. They are **not publishable**.

### 2. Unblock Linux desktop packaging

[workflows/digitalygo-linux-package.yml](workflows/digitalygo-linux-package.yml) runs with `--publish never` and uploads 7-day Actions artifacts only. It forbids host package management (`apt`) and `sudo`.

Current blockers:

- **Unproven runner prerequisites**: managed runner readiness is unproven for `rpmbuild`, `rpm2cpio`, `cpio`, Docker daemon, Electron shared libraries, and Python GI/AT-SPI bindings (`python3-gi`, `gir1.2-atspi-2.0`). The workflow fails fast if any are missing.
- **Upstream identity and endpoints**: packaged builds still retain `com.stablyai.orca`, upstream GitHub update endpoints, and upstream plugin/release links. Telemetry build constants are cleared to empty strings.

Do not distribute dry-run Linux desktop artifacts.

### 3. Configure and verify Android direct APK

[workflows/digitalygo-android-apk.yml](workflows/digitalygo-android-apk.yml) builds `it.digitalygo.orca` (`ORCA_ANDROID_FLAVOR=digitalygo` in [../mobile/app.config.js](../mobile/app.config.js)) on `ubuntu-24.04` via `workflow_dispatch` on the default branch.

- **Disabled in fork builds**: Android auto-update, feedback, and push/FCM (`allowUpstreamFcm: false`, `googleServicesFile` removed). Direct LAN and Tailscale pairing stay enabled.
- **Artifact-only output**: the workflow prepares and uploads `digitalygo-android-apk-v<versionCode>` as an Actions artifact only. It contains no `publish_github_release` input and no publication job; no GitHub release creation, tag creation, or store publication is permitted until prospective approval and verification.

Required live GitHub configuration (unverified in this local checkout snapshot):

1. Configure a protected GitHub environment named `android-signing` with both of these mandatory controls:
   - Restrict deployment branches strictly to the exact branch `main`.
   - Set required reviewers before any job can access environment secrets.
2. Add these 4 secrets to the `android-signing` environment:
   - `ORCA_ANDROID_KEYSTORE_BASE64`
   - `ORCA_ANDROID_KEYSTORE_PASSWORD`
   - `ORCA_ANDROID_KEY_ALIAS`
   - `ORCA_ANDROID_KEY_PASSWORD`
3. Set repository variable `ORCA_ANDROID_SIGNER_SHA256` to the expected 64-hex-character SHA-256 certificate digest of the signing key. The workflow strips colons, spaces, and hyphens before comparing against the built APK.
4. Generate and back up the keystore offline in at least two separate secure locations. Never commit keys, never send signing keys or secrets in chat, and never reuse the upstream `dev.orca.app` signing key.

Local snapshot vs live state: this checkout contains repository files only. Expo config/prebuild version and flavor verification passed locally. Gradle builds, real APK signing runs, device verification, live GitHub environment rules, required reviewers, secrets, and `ORCA_ANDROID_SIGNER_SHA256` remain unverified remotely.

### 4. Keep Apple targets paused

macOS desktop and iOS mobile releases are paused and not implemented for actual signing in `digitalygo/orca`. No Apple credentials are configured.

Required credential names if Apple signing is later approved:

- **macOS Developer ID**: `MAC_CERTS`, `MAC_CERTS_PASSWORD`, `APPLE_ID`, `APPLE_APP_SPECIFIC_PASSWORD`, `APPLE_TEAM_ID`.
- **iOS App Store Connect and Distribution**: `ASC_KEY_ID`, `ASC_ISSUER_ID`, `ASC_API_KEY_P8`, `APPLE_TEAM_ID`, `IOS_DIST_CERT_P12`, `IOS_DIST_CERT_PASSWORD`.

Future Digitalygo Apple workflows must use protected environments, separate test workflows, and Digitalygo bundle/app IDs without referencing upstream secrets.

### 5. Confirm upstream signing guards

All inherited upstream release signing workflows now guard jobs with `github.repository == 'stablyai/orca'`:

- [workflows/release-mac-build.yml](workflows/release-mac-build.yml)
- [workflows/adhoc-mac-build.yml](workflows/adhoc-mac-build.yml)
- [workflows/hourly-mac-build.yml](workflows/hourly-mac-build.yml)
- [workflows/publish-mac-daemon-jit-runtime.yml](workflows/publish-mac-daemon-jit-runtime.yml)
- [workflows/release-cut.yml](workflows/release-cut.yml)
- [workflows/mobile-ios-release.yml](workflows/mobile-ios-release.yml)
- [workflows/mobile-android-release.yml](workflows/mobile-android-release.yml)

### 6. Vulnerability monitoring scope

[workflows/digitalygo-weekly-vulnerabilities.yml](workflows/digitalygo-weekly-vulnerabilities.yml) runs weekly (`cron: '17 5 * * 1'`) and on `workflow_dispatch` using pinned Trivy against [../.security/vulnerabilities.json](../.security/vulnerabilities.json). It covers source lockfiles only and does not scan built release artifacts.

## Gate before external publication

Complete these checks before moving past preparation:

1. Replace upstream app identity, update endpoints, and telemetry decisions for Linux desktop (and any future Apple target).
2. Prove managed runner RPM/GI prerequisites for `digitalygo-linux-package.yml` without host mutation.
3. Confirm the live `android-signing` environment and `ORCA_ANDROID_SIGNER_SHA256` (see section 3), then run [workflows/digitalygo-android-apk.yml](workflows/digitalygo-android-apk.yml).
4. Verify the real build, signer digest, package ID, device install, and direct LAN/Tailscale pairing. Do not assume a real APK is signed until verified.
5. Verify the full released artifact inventory (checksums, target platforms, no stray upstream URLs or update feeds) and confirm artifact vulnerability scanning coverage.
6. Obtain prospective approval and verification before enabling any GitHub release, tag, store publication, release token, or trigger workflow. No policy exception is approved or implied by this guide.

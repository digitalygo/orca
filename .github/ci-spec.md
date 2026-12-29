# Local CI specification supplement

This document records fork-specific CI rules and current verification state for `digitalygo/orca`. It supplements upstream `.github/CONTRIBUTING.md` and workflow definitions without altering upstream policy or recording unverified states as approved.

## Runner and execution policy

- **Hosted runners only**: fork workflows run on public GitHub-hosted runners (`ubuntu-24.04` and `ubuntu-24.04-arm`). No self-hosted runners are assumed or required.
- **No host mutation in packaging**: Linux Debian and RPM packaging in `.github/workflows/digitalygo-linux-package.yml` requires managed runner prerequisites to be present before the build. Host package management (`apt`) and `sudo` are forbidden in that workflow.
- **No Windows requirement**: Windows release and signing targets are not required for this fork.

## Activation and publication state

- **Additive preparation only**: fork workflows prepare artifacts only. No release token, canonical release automation, desktop auto-publisher, or trigger-based release workflow exists yet.
- **Manual dispatch defaults**: [workflows/digitalygo-android-apk.yml](workflows/digitalygo-android-apk.yml) runs only via `workflow_dispatch` on `main` and prepares the signed APK Actions artifact only. It has no `publish_github_release` input and no publication job; no GitHub release, tag, or store publication is permitted until prospective approval and verification.
- **Android signing environment**: live `android-signing` configuration must restrict deployment branches to exact `main`, require reviewers, and hold the 4 signing secrets. Repository variable `ORCA_ANDROID_SIGNER_SHA256` must hold the expected certificate digest. Never send signing keys or secrets in chat. Live environment rules, secrets, variables, and real APK signing runs are unverified in this local checkout snapshot.
- **Release preflight**: [workflows/digitalygo-release-preflight.yml](workflows/digitalygo-release-preflight.yml) runs via `workflow_dispatch` on the default branch only, pins the event SHA, verifies server Node artifacts and Linux build-only outputs, and has no release or publish side effects.
- **Build-only Linux desktop**: [workflows/digitalygo-linux-package.yml](workflows/digitalygo-linux-package.yml) runs with `--publish never` and produces non-distributable dry-run artifacts retaining upstream identity and URLs. Managed runner RPM/GI prerequisites (`rpmbuild`, `rpm2cpio`, `cpio`, `python3-gi`, `gir1.2-atspi-2.0`) remain unproven.
- **Apple targets paused**: macOS and iOS signing are paused and not implemented for actual signing in this fork.
- **No Docker publishing or cutover**: binary targets (Android APK, server tarball, Linux desktop) do not publish Docker images, and no Docker cutover is part of this setup.

See [digitalygo-releases.md](digitalygo-releases.md) for operational steps and pre-publication gates.

## Vulnerability monitoring

- [workflows/digitalygo-weekly-vulnerabilities.yml](workflows/digitalygo-weekly-vulnerabilities.yml) runs weekly (`cron: '17 5 * * 1'`) and via `workflow_dispatch` on the default branch only.
- It performs a source-only lockfile scan using pinned Trivy (`aquasec/trivy:0.76.1`) against [../.security/vulnerabilities.json](../.security/vulnerabilities.json) and opens or updates a GitHub issue.
- It does not scan built release artifacts and publishes no build or release artifacts.

## Inherited upstream workflows

All inherited upstream release signing workflows guard jobs with `github.repository == 'stablyai/orca'`:

- [workflows/release-mac-build.yml](workflows/release-mac-build.yml)
- [workflows/adhoc-mac-build.yml](workflows/adhoc-mac-build.yml)
- [workflows/hourly-mac-build.yml](workflows/hourly-mac-build.yml)
- [workflows/publish-mac-daemon-jit-runtime.yml](workflows/publish-mac-daemon-jit-runtime.yml)
- [workflows/release-cut.yml](workflows/release-cut.yml)
- [workflows/mobile-ios-release.yml](workflows/mobile-ios-release.yml)
- [workflows/mobile-android-release.yml](workflows/mobile-android-release.yml)

The upstream R2 mirror and signed Linux APT/RPM publication, Bun Linux server release publisher, and macOS daemon JIT publisher are upstream-repository-only. The Bun Linux server PR build remains unprivileged and available. Upstream mobile web page signing and forwarding of its signing key are upstream-repository-only; Digitalygo has not approved a fork page-signing key or publication. The newly added automatic issue-kind labeler is also upstream-only. The inherited PR-linked-issue sweep retains its existing fork-removal scope (the first 100 queried comments); the expanded deletion of unloaded comments is upstream-only. This does not disable pre-existing fork CI validation.

## Exceptions and approval status

- No policy exceptions are approved or recorded in this document.
- Local snapshot vs live state: this checkout tracks local repository files only. Expo config/prebuild version and flavor verification passed locally. Gradle builds, real APK signing, device verification, live workflow runs, released artifact inventory, live GitHub environment protections (`android-signing` exact `main` branch restriction and required reviewers), signing credentials, and managed Linux runner RPM/GI readiness are unverified here.

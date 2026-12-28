# Weekly vulnerability monitoring

This slice adds independent weekly monitoring for executable source distributed
from the trusted default branch. It does not scan or claim coverage for release
artifacts, published images, installers, or mobile store builds. The repository
has no release tags at the reviewed revision, so the only supported subjects are
the tracked source lockfiles bound to the scanned commit and their SHA-256
digests.

The workflow is `.github/workflows/digitalygo-weekly-vulnerabilities.yml`.
It runs on a weekly schedule and trusted manual dispatch of the default branch.
Both jobs reject any other ref before checkout, accept no workflow inputs, and
have no pull request, fork, or push trigger. The scan job runs on GitHub-hosted
Ubuntu as requested and has only `contents: read`; the separate reporter job has
only `contents: read` and `issues: write`. No release or deployment credentials
are used.

## Scanning and evaluation

The scan job checks out the exact event commit with credentials not persisted and
uses Python 3.12.16 pinned in `.python-version`. `weekly_scan.py`:

1. Loads `inventory.json` and rejects unknown or missing schema fields.
2. Verifies the checkout commit matches the event commit, inventoried lockfiles
   and manifests match `HEAD`, every inventoried lockfile and manifest is
   tracked, and every tracked lockfile is classified in the inventory.
3. Validates each lockfile format and computes its SHA-256 digest. It stages
   only the verified lockfile bytes in a clean job-temp source tree.
4. Runs pinned `aquasec/trivy:0.76.1@sha256:790fd66d1697395d8693d1acaa1ea702406a20f109b6fc7bac8db623eca6c06c`
   with a fresh, job-temp vulnerability database cache at
   `$RUNNER_TEMP/weekly-trivy-cache` and a clean container working directory.
   The workspace is mounted read-only only at the staged source directory. Trivy
   scans vulnerabilities only with all severities, no ignore filters, no VEX,
   and development dependencies included for pnpm lockfiles. No Trivy cache or
   report is uploaded or saved across jobs.
5. Verifies the JSON report schema and that Trivy recognizes the expected
   ecosystem target with at least one parsed package before accepting the scan.
6. Evaluates each complete report with the unchanged canonical evaluator from
   `digitalygo-ci-templates` v2.1.0 (`evaluate_trivy.py`) against the reviewed
   empty register `.security/vulnerabilities.json`.
7. Emits only sanitized structured status. Confirmed actionable HIGH/CRITICAL
   findings keep the scan job successful. Any scanner, coverage, integrity,
   inventory, evaluator, or register failure fails the scan job and is recorded
   separately from findings. Confirmed findings are preserved when another
   subject fails.

The canonical evaluator only suppresses alerts on exact scoped, unexpired,
unmodified records. LOW and MEDIUM findings are collected in the raw report but
do not open or update the issue on severity alone. Raw reports are used only in
job-local temp storage and are discarded by GitHub-hosted runner teardown.

## Inventory

Scanned source subjects are listed in `inventory.json` and verified by every
run:

| Artifact                                   | Lockfile                                 | Ecosystem | Coverage                                                            |
| ------------------------------------------ | ---------------------------------------- | --------- | ------------------------------------------------------------------- |
| `source/root-pnpm`                         | `pnpm-lock.yaml`                         | pnpm      | Desktop, CLI, orcad/server host, and root workspace packages        |
| `source/mobile-pnpm`                       | `mobile/pnpm-lock.yaml`                  | pnpm      | Mobile app, native modules, and mobile workspace packages           |
| `source/cloud-pnpm`                        | `cloud/pnpm-lock.yaml`                   | pnpm      | Cloud relay, push, relay-edge, connector-wake, and cloud workspaces |
| `source/native-orca-sidecar-cargo`         | `native/orca-sidecar/Cargo.lock`         | cargo     | Shipped filesystem watcher sidecar                                  |
| `source/native-orca-terminal-host-cargo`   | `native/orca-terminal-host/Cargo.lock`   | cargo     | Shipped PTY host                                                    |
| `source/native-windows-agent-hook-cargo`   | `native/windows-agent-hook/Cargo.lock`   | cargo     | Shipped Windows agent hook                                          |
| `source/native-windows-cli-launcher-cargo` | `native/windows-cli-launcher/Cargo.lock` | cargo     | Shipped Windows CLI launcher helpers                                |

Excluded lockfiles are verified as tracked but not scanned:

| Lockfile                            | Reason                                                           |
| ----------------------------------- | ---------------------------------------------------------------- |
| `docs/site/pnpm-lock.yaml`          | Documentation site is not a distributed executable artifact      |
| `config/audit-tools/pnpm-lock.yaml` | Isolated developer audit tooling is not distributed              |
| `mobile/Gemfile.lock`               | Fastlane and CocoaPods release tooling is not shipped at runtime |

The following ecosystem and pin gaps are explicit in `inventory.json`:

- Android Gradle dependencies in `mobile/**/android/build.gradle` have no
  committed Gradle lockfile. The manifests pin or constrain direct and transitive
  coordinates including `com.google.mlkit:genai-speech-recognition:1.0.0-alpha1`,
  `com.google.guava:guava:33.8.0-android`, `org.brotli:dec:0.1.2`,
  `androidx.webkit:webkit:1.14.0`, `org.json:json:20240303`, and
  `junit:junit:4.13.2`. Commit a reproducible lock or resolved SBOM and verify
  Trivy coverage before adding a Gradle subject.
- iOS CocoaPods dependencies are generated by Expo prebuild and have no committed
  `Podfile.lock`. Add the published iOS release SBOM or committed lock under the
  artifact hook when it exists.
- `native/computer-use-macos/Package.swift` has local targets only and no
  external Swift packages, but Swift toolchain and SDK inputs are not scanned.
- C, Objective-C, Swift, and `binding.gyp` native helpers, plus Python helper
  scripts, have no package-manager lockfiles. System libraries and compiler
  inputs are not covered.
- Product runtime and toolchain pins are Node 24 (`cloud/.node-version` 24.22.2),
  pnpm 12.18.0, Bun 1.5.0 (`config/.bun-version`), and Rust 1.101.0
  (`native/rust-toolchain.toml`). Lockfile scanning does not evaluate compiler or
  runtime CVEs.
- Electron 45.8.2 package metadata is in the pnpm lockfile, but bundled Electron
  Chromium/Node binaries, prebuilt/downloaded binaries, and platform addons are
  not individually scanned.
- Container base images and OS packages in the cloud, Wayland clipboard, and E2E
  fixture Dockerfiles are not covered by source lockfile scanning. The cloud JS
  dependency graph is covered by `source/cloud-pnpm` only.
- Benchmark and E2E fixture manifests are not distributed product artifacts.

## Published artifacts hook

`inventory.json` has an empty `published_artifacts` array. Scanning the default
branch is not a proxy for a release: a lockfile scan of main is source monitoring
only and never claims coverage of a released binary, package, image, or store
build.

The parent release monitor should extend this slice by adding reviewed entries
to `published_artifacts` only after resolving the actual published artifact or
matching SBOM for each supported release and platform. Each future entry has the
schema `{artifact, release, platform, subject, scan_input, scan_name}` where
`artifact` is a safe artifact key, `release` is the exact published release or
tag, `platform` is the shipped platform, `subject` is an exact immutable digest
or package release/checksum, `scan_input` is the verified published SBOM or
immutable artifact input, and `scan_name` is the independently known expected
Trivy ArtifactName. This source-only scanner intentionally fails closed with
`published_artifacts_not_implemented` when the array is non-empty. The parent
must add the corresponding scanner path and tests rather than relabeling a main
snapshot as a released artifact.

## Issue reporting

`weekly_report.py` consumes only the sanitized status payload and never reads
raw scanner reports or logs. It does not check out or execute pull request or
fork code, deploy, publish, or approve exceptions. When actionable findings or
operational failures exist it:

- Uses the exact branch marker
  `<!-- weekly-vulnerability-scan:refs/heads/<branch> -->` and the stable label
  `weekly-security-scan`.
- Confirms the official GitHub Actions app and bot identity through the GitHub
  API (`/apps/github-actions` and `/user/41898282`) before looking up issues.
- Matches open issues only when they are non-pull-request issues created by the
  confirmed GitHub Actions bot account, carry the expected label, and contain
  the exact branch marker line. Issues are never matched by title. Human or
  otherwise unowned issues are filtered out before duplicate-marker counting;
  multiple owned matching open issues fail closed.
- Opens one issue for the branch when no open issue exists, including after a
  prior issue was manually closed.
- Updates only the automation-owned block between the automation markers in
  place, preserving human notes outside the block and leaving comments intact.
- Records the branch, scanned commit, whether vulnerabilities were found, whether
  the scan could not complete, or both, plus sanitized per-subject coverage and
  counts. Raw reports, scanner output, secrets, and untrusted text are not copied
  into the issue.
- Leaves the issue untouched on a clean run, opens no issue, and never
  auto-closes an open issue.
- Treats a publishing failure as a reporter failure and exits non-zero.

Concurrency is serialized per repository and branch with
`cancel-in-progress: false`, so overlapping completions cannot race. The
reporter is idempotent for repeated alerts and updates the same open issue in
place.

## Register and offline proof

`.security/vulnerabilities.json` is the reviewed register and starts as
`{"version": 1, "exceptions": []}`. Entries are never created or edited by this
workflow. Review register changes through a pull request, scope each entry to
exact artifact, subject, target, package type, advisory, package, and installed
version, and use expiring `not_affected`, `mitigated`, or `risk_accepted`
dispositions.

Run the offline tests without network access:

```bash
ORCA_BACKGROUND_LAUNCH=1 python3 -m unittest discover \
  -s config/scripts/dependency-security/weekly-monitoring/tests -v
```

The tests cover the canonical evaluator cases (unfixed HIGH, valid accepted
risk, expiry boundary, newly available fix, scope and severity changes,
LOW/MEDIUM non-alerting, and operational validation failures), inventory
integrity and unknown lockfile detection, status aggregation and failure
mapping, and the full issue lifecycle through the real reporter against a local
fake GitHub HTTP API (open, update in place preserving human notes, one issue per
branch, clean no-op, reopen after manual closure, operational failure and both
findings plus failure, exact marker matching, confirmed GitHub Actions issue
ownership filtering for human and unlabeled spoof markers, and publication
failure).

## Known scope gaps

- This slice monitors source lockfiles at the default branch only. It does not
  scan release artifacts, container images, mobile store builds, OS packages,
  bundled Electron/native binaries, or unsupported ecosystems listed above.
- The fixed Trivy ref matches the repository's existing `cloud-verify.yml` pin
  (0.76.1); upstream latest at implementation time was 0.77.0. Scanner upgrades
  require a reviewed pin and rerun of the offline tests.
- The hosted Ubuntu runner placement and weekly monitoring flow are recorded in
  the repository
  [local CI specification](../../../../.github/ci-spec.md#vulnerability-monitoring).
- No workflow was activated, dispatched, or manually triggered during
  implementation, and no issue was opened.

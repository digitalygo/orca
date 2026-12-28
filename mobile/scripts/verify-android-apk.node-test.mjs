import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join, parse } from 'node:path'
import process from 'node:process'
import { afterEach, test as nodeTest } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  normalizeFingerprint,
  parseApksignerVerification,
  parseArgs,
  resolveStageDirectory,
  stageReleaseArtifact,
  validateExpectedInputs,
  verifyAaptBadging,
  verifyExpectedSha256,
  verifyReleaseMetadata
} from './verify-android-apk.mjs'

const CLI_PATH = fileURLToPath(new URL('./verify-android-apk.mjs', import.meta.url))
const SIGNER_HEX = 'AB'.repeat(32)
const COMMIT = '0123456789abcdef0123456789abcdef01234567'
const VERSION = '0.0.83'
const VERSION_CODE = '47'
const PACKAGE = 'it.digitalygo.orca'
const TAG = `digitalygo-android-apk-v${VERSION_CODE}`
const APK_NAME = `orca-android-${VERSION}-${VERSION_CODE}.apk`
const FAKE_TOOL_SKIP =
  process.platform === 'win32' ? 'fake shebang tools require a POSIX platform' : false

const tempDirs = []

afterEach(() => {
  for (const dir of tempDirs.splice(0)) {
    rmSync(dir, { recursive: true, force: true })
  }
})

function tempDir() {
  const dir = mkdtempSync(join(tmpdir(), 'orca-verify-apk-'))
  tempDirs.push(dir)
  return dir
}

function validArgObject(overrides = {}) {
  return {
    apk: '/tmp/app-release.apk',
    'expected-package': PACKAGE,
    'expected-version': VERSION,
    'expected-version-code': VERSION_CODE,
    'expected-signer-sha256': SIGNER_HEX,
    commit: COMMIT,
    tag: TAG,
    ...overrides
  }
}

function toArgv(values) {
  return Object.entries(values).flatMap(([key, value]) => [`--${key}`, value])
}

function validArgs(overrides = {}) {
  return parseArgs(toArgv(validArgObject(overrides)))
}

function apksignerOutput(digest = SIGNER_HEX) {
  const formatted = digest.toLowerCase().match(/../g)?.join(':')
  return [
    'Verifies',
    'Verified using v1 scheme (JAR signing): false',
    'Verified using v2 scheme (APK Signature Scheme v2): true',
    'Verified using v3 scheme (APK Signature Scheme v3): true',
    'Verified using v3.1 scheme (APK Signature Scheme v3.1): false',
    'Verified using v4 scheme (APK Signature Scheme v4): false',
    'Number of signers: 1',
    'Signer #1 certificate DN: CN=Digitalygo',
    `Signer #1 certificate SHA-256 digest: ${formatted}`,
    'Signer #1 certificate SHA-1 digest: 00:11:22'
  ].join('\n')
}

const VALID_BADGING = [
  "package: name='it.digitalygo.orca' versionCode='47' versionName='0.0.83' compileSdkVersion='37'",
  "sdkVersion:'24'",
  "targetSdkVersion:'36'",
  "application-label:'Orca'"
].join('\n')

function releaseMetadata(sha256 = 'a'.repeat(64)) {
  return {
    commit: COMMIT,
    tag: TAG,
    package: PACKAGE,
    version: VERSION,
    versionCode: Number(VERSION_CODE),
    apkFile: APK_NAME,
    sha256,
    signerSha256: SIGNER_HEX
  }
}

function writeMetadataFixture(
  dir,
  metadata,
  sidecar = `${metadata.sha256} *${metadata.apkFile}\n`
) {
  const metadataPath = join(dir, 'release-metadata.json')
  writeFileSync(metadataPath, `${JSON.stringify(metadata, null, 2)}\n`)
  writeFileSync(join(dir, `${metadata.apkFile}.sha256`), sidecar)
  return metadataPath
}

function writeExecutableTool(
  dir,
  name,
  { stdout = '', stderr = '', status = 0, shebang = '#!/usr/bin/env node' } = {}
) {
  const file = join(dir, name)
  writeFileSync(
    file,
    [
      shebang,
      `process.stdout.write(${JSON.stringify(stdout)})`,
      `process.stderr.write(${JSON.stringify(stderr)})`,
      `process.exit(${status})`
    ].join('\n')
  )
  chmodSync(file, 0o755)
  return file
}

function envWithoutSdk(overrides = {}) {
  const env = { ...process.env, ...overrides }
  if (!('ANDROID_SDK_ROOT' in overrides)) {
    delete env.ANDROID_SDK_ROOT
  }
  if (!('ANDROID_HOME' in overrides)) {
    delete env.ANDROID_HOME
  }
  delete env.GITHUB_OUTPUT
  return env
}

function runCli(args, env = process.env) {
  return spawnSync(process.execPath, [CLI_PATH, ...args], { encoding: 'utf8', env })
}

nodeTest('validates expected inputs and normalizes fingerprints', () => {
  const formatted = SIGNER_HEX.toLowerCase().match(/../g).join(':')
  assert.equal(normalizeFingerprint(formatted), SIGNER_HEX)
  assert.equal(normalizeFingerprint(SIGNER_HEX.toLowerCase().replace(/../g, '$& ')), SIGNER_HEX)
  assert.throws(
    () => normalizeFingerprint('not-a-digest'),
    /expected signer SHA-256 must be a 64-character hex digest/
  )

  assert.deepEqual(validateExpectedInputs(validArgs()), {
    expectedPackage: PACKAGE,
    expectedVersion: VERSION,
    expectedVersionCode: VERSION_CODE,
    expectedSigner: SIGNER_HEX,
    commit: COMMIT,
    tag: TAG,
    expectedSha: null
  })
  assert.equal(
    validateExpectedInputs(validArgs({ 'expected-sha256': 'a'.repeat(64) })).expectedSha,
    'a'.repeat(64)
  )
})

nodeTest('rejects malformed inputs, metadata flags, and CLI arguments', () => {
  const missing = validArgs()
  missing.delete('expected-package')
  assert.throws(() => validateExpectedInputs(missing), /missing --expected-package/)

  const empty = validArgs()
  empty.set('expected-package', '')
  assert.throws(() => validateExpectedInputs(empty), /missing --expected-package/)

  const nonString = validArgs()
  nonString.set('expected-package', 42)
  assert.throws(() => validateExpectedInputs(nonString), /missing --expected-package/)

  assert.throws(
    () => validateExpectedInputs(validArgs({ 'expected-package': 'it.digitalygo.orca; id' })),
    /bounded Android package/
  )
  assert.throws(
    () => validateExpectedInputs(validArgs({ 'expected-package': `${'a'.repeat(255)}.b` })),
    /bounded Android package/
  )
  assert.throws(
    () => validateExpectedInputs(validArgs({ 'expected-version': '0.0.83.1' })),
    /bounded x\.y\.z/
  )
  assert.throws(
    () => validateExpectedInputs(validArgs({ 'expected-version': '1.2.123456' })),
    /bounded x\.y\.z/
  )
  assert.throws(
    () => validateExpectedInputs(validArgs({ 'expected-version-code': '0' })),
    /positive bounded integer/
  )
  assert.throws(
    () => validateExpectedInputs(validArgs({ 'expected-version-code': '2100000001' })),
    /positive bounded integer/
  )
  assert.throws(
    () => validateExpectedInputs(validArgs({ 'expected-signer-sha256': 'nope' })),
    /expected signer SHA-256/
  )
  assert.throws(
    () => validateExpectedInputs(validArgs({ commit: 'A'.repeat(40) })),
    /40-character lowercase/
  )
  assert.throws(
    () => validateExpectedInputs(validArgs({ tag: 'digitalygo-android-apk-v48' })),
    /tag must match/
  )
  assert.throws(
    () => validateExpectedInputs(validArgs({ 'expected-sha256': 'A'.repeat(64) })),
    /64-character lowercase/
  )

  assert.doesNotThrow(() => verifyExpectedSha256('a'.repeat(64), null))
  assert.doesNotThrow(() => verifyExpectedSha256('a'.repeat(64), undefined))
  assert.doesNotThrow(() => verifyExpectedSha256('a'.repeat(64), 'a'.repeat(64)))
  assert.throws(() => verifyExpectedSha256('a'.repeat(64), 'b'.repeat(64)), /APK SHA-256 differs/)
  assert.throws(
    () => verifyExpectedSha256('a'.repeat(64), 'B'.repeat(64)),
    /64-character lowercase/
  )

  assert.throws(() => parseArgs('--apk'), /invalid argument list/)
  assert.throws(() => parseArgs(['--apk']), /invalid argument list near --apk/)
  assert.throws(
    () => parseArgs(Array.from({ length: 34 }, (_, index) => (index % 2 === 0 ? '--apk' : 'x'))),
    /exceeds 32 entries/
  )
  assert.throws(() => parseArgs([1, 'x']), /invalid flag/)
  assert.throws(() => parseArgs(['bad', 'x']), /invalid flag/)
  assert.throws(() => parseArgs(['--unknown', 'x']), /unknown flag/)
  assert.throws(() => parseArgs(['--apk', 'a', '--apk', 'b']), /duplicate flag/)
  assert.throws(() => parseArgs(['--apk', '']), /missing value/)
  assert.throws(() => parseArgs(['--apk', 5]), /missing value/)
  assert.throws(() => parseArgs(['--apk', 'x'.repeat(4097)]), /exceeds 4096/)
  assert.throws(() => parseArgs(['--apk', 'line\nbreak']), /control characters/)
  assert.deepEqual(parseArgs([]), new Map())
  assert.equal(parseArgs(['--apk', 'a', '--aapt', 'b']).get('aapt'), 'b')
})

nodeTest('parses verified apksigner output and rejects malformed signatures', () => {
  assert.equal(parseApksignerVerification(apksignerOutput(), SIGNER_HEX), SIGNER_HEX)
  assert.equal(
    parseApksignerVerification(apksignerOutput().replace(/\n/g, '\r\n'), SIGNER_HEX),
    SIGNER_HEX
  )
  assert.throws(
    () => parseApksignerVerification(apksignerOutput(), 'CD'.repeat(32)),
    /signer certificate SHA-256 mismatch/
  )
  assert.throws(
    () => parseApksignerVerification(apksignerOutput().replace('Verifies', ''), SIGNER_HEX),
    /did not report a verified APK/
  )
  assert.throws(
    () =>
      parseApksignerVerification(
        apksignerOutput().replace('Number of signers: 1\n', ''),
        SIGNER_HEX
      ),
    /expected exactly one APK signer, got unknown/
  )
  assert.throws(
    () =>
      parseApksignerVerification(
        apksignerOutput().replace('Number of signers: 1', 'Number of signers: 2'),
        SIGNER_HEX
      ),
    /expected exactly one APK signer, got 2/
  )
  assert.throws(
    () =>
      parseApksignerVerification(
        apksignerOutput().replace(
          'v2 scheme (APK Signature Scheme v2): true',
          'v2 scheme (APK Signature Scheme v2): false'
        ),
        SIGNER_HEX
      ),
    /missing v2 signature verification/
  )
  assert.throws(
    () =>
      parseApksignerVerification(
        apksignerOutput().replace(
          'v3 scheme (APK Signature Scheme v3): true',
          'v3 scheme (APK Signature Scheme v3): false'
        ),
        SIGNER_HEX
      ),
    /missing v3 signature verification/
  )
  assert.throws(
    () =>
      parseApksignerVerification(
        apksignerOutput().replace(/Signer #1 certificate SHA-256 digest:.*\n/, ''),
        SIGNER_HEX
      ),
    /expected one signer certificate SHA-256 digest, found 0/
  )
  assert.throws(
    () =>
      parseApksignerVerification(
        `${apksignerOutput()}\nSigner #2 certificate SHA-256 digest: ${SIGNER_HEX}`,
        SIGNER_HEX
      ),
    /expected one signer certificate SHA-256 digest, found 2/
  )
  assert.throws(
    () =>
      parseApksignerVerification(
        apksignerOutput().replace(
          /Signer #1 certificate SHA-256 digest:.*/,
          'Signer #1 certificate SHA-256 digest: forged'
        ),
        SIGNER_HEX
      ),
    /digest is malformed/
  )
})

nodeTest('verifies aapt badging and rejects debug or mismatched packages', () => {
  const expected = validateExpectedInputs(validArgs())
  assert.deepEqual(verifyAaptBadging(VALID_BADGING, expected), {
    packageName: PACKAGE,
    versionCode: VERSION_CODE,
    versionName: VERSION
  })
  assert.deepEqual(verifyAaptBadging(VALID_BADGING.replace(/\n/g, '\r\n'), expected), {
    packageName: PACKAGE,
    versionCode: VERSION_CODE,
    versionName: VERSION
  })
  assert.throws(
    () => verifyAaptBadging(`${VALID_BADGING}\napplication-debuggable`, expected),
    /debuggable/
  )
  assert.throws(() => verifyAaptBadging("sdkVersion:'24'", expected), /no package line/)
  assert.throws(
    () => verifyAaptBadging(`${VALID_BADGING}\n${VALID_BADGING.split('\n')[0]}`, expected),
    /multiple package lines/
  )
  assert.throws(
    () =>
      verifyAaptBadging(
        VALID_BADGING.replace("name='it.digitalygo.orca'", "name='com.other.app'"),
        expected
      ),
    /package mismatch/
  )
  assert.throws(
    () =>
      verifyAaptBadging(VALID_BADGING.replace("versionCode='47'", "versionCode='48'"), expected),
    /versionCode mismatch/
  )
  assert.throws(
    () =>
      verifyAaptBadging(
        VALID_BADGING.replace("versionName='0.0.83'", "versionName='0.0.84'"),
        expected
      ),
    /versionName mismatch/
  )
  assert.throws(
    () => verifyAaptBadging("package: versionCode='47' versionName='0.0.83'", expected),
    /package mismatch: expected it\.digitalygo\.orca, got <missing>/
  )
  assert.throws(
    () => verifyAaptBadging("package: name='it.digitalygo.orca' versionName='0.0.83'", expected),
    /versionCode mismatch: expected 47, got <missing>/
  )
  assert.throws(
    () => verifyAaptBadging("package: name='it.digitalygo.orca' versionCode='47'", expected),
    /versionName mismatch: expected 0\.0\.83, got <missing>/
  )
})

nodeTest('resolves fresh stage paths and rejects unsafe or existing paths', () => {
  const dir = tempDir()
  const fresh = join(dir, 'fresh')
  assert.equal(resolveStageDirectory(fresh), fresh)
  assert.throws(
    () => resolveStageDirectory(parse(process.cwd()).root),
    /refusing unsafe --stage-dir/
  )
  assert.throws(() => resolveStageDirectory(process.cwd()), /refusing unsafe --stage-dir/)

  const existing = join(dir, 'existing')
  mkdirSync(existing)
  writeFileSync(join(existing, 'sentinel.txt'), 'keep')
  assert.throws(() => resolveStageDirectory(existing), /--stage-dir already exists/)
  assert.equal(readFileSync(join(existing, 'sentinel.txt'), 'utf8'), 'keep')

  const existingFile = join(dir, 'not-a-directory')
  writeFileSync(existingFile, 'content')
  assert.throws(() => resolveStageDirectory(existingFile), /--stage-dir already exists/)

  if (process.platform !== 'win32') {
    const blocker = join(dir, 'blocker')
    writeFileSync(blocker, 'content')
    assert.throws(() => resolveStageDirectory(join(blocker, 'child')), /cannot inspect --stage-dir/)
  }
})

nodeTest('stages release artifacts and reports staging errors without deleting paths', () => {
  const dir = tempDir()
  const bytes = Buffer.from('signed-apk-bytes')
  const apk = join(dir, 'app-release.apk')
  writeFileSync(apk, bytes)
  const sha256 = createHash('sha256').update(bytes).digest('hex')
  const metadata = releaseMetadata(sha256)

  const fresh = join(dir, 'fresh')
  assert.equal(resolveStageDirectory(fresh), fresh)
  assert.equal(
    stageReleaseArtifact({ apk, apkName: APK_NAME, metadata, sha256, target: fresh }),
    fresh
  )
  assert.equal(readFileSync(join(fresh, APK_NAME)).equals(bytes), true)
  if (process.platform !== 'win32') {
    assert.equal(statSync(join(fresh, APK_NAME)).mode & 0o777, 0o644)
  }
  assert.equal(readFileSync(join(fresh, `${APK_NAME}.sha256`), 'utf8'), `${sha256} *${APK_NAME}\n`)
  assert.deepEqual(JSON.parse(readFileSync(join(fresh, 'release-metadata.json'), 'utf8')), metadata)

  const existing = join(dir, 'existing')
  mkdirSync(join(existing, 'nested'), { recursive: true })
  writeFileSync(join(existing, 'nested', 'sentinel.txt'), 'keep')
  assert.throws(() => resolveStageDirectory(existing), /--stage-dir already exists/)
  assert.equal(readFileSync(join(existing, 'nested', 'sentinel.txt'), 'utf8'), 'keep')

  const raced = join(dir, 'raced')
  const racedTarget = resolveStageDirectory(raced)
  mkdirSync(racedTarget)
  writeFileSync(join(racedTarget, 'sentinel.txt'), 'keep')
  assert.throws(
    () => stageReleaseArtifact({ apk, apkName: APK_NAME, metadata, sha256, target: racedTarget }),
    /--stage-dir already exists/
  )
  assert.equal(readFileSync(join(racedTarget, 'sentinel.txt'), 'utf8'), 'keep')

  const missingParentTarget = join(dir, 'missing-parent', 'child')
  assert.equal(resolveStageDirectory(missingParentTarget), missingParentTarget)
  assert.throws(
    () =>
      stageReleaseArtifact({
        apk,
        apkName: APK_NAME,
        metadata,
        sha256,
        target: missingParentTarget
      }),
    /cannot create --stage-dir/
  )
})

nodeTest('verifies release metadata and rejects malformed or mismatched artifacts', () => {
  const dir = tempDir()
  const metadata = releaseMetadata()
  const metadataPath = writeMetadataFixture(dir, metadata)
  const apkPath = join(dir, APK_NAME)

  assert.deepEqual(verifyReleaseMetadata({ apkPath, metadataPath, metadata }), metadata)
  assert.deepEqual(
    verifyReleaseMetadata({
      apkPath,
      metadataPath: join(dir, 'nested', '..', 'release-metadata.json'),
      metadata
    }),
    metadata
  )
  assert.throws(
    () =>
      verifyReleaseMetadata({
        apkPath: join(dir, 'other.apk'),
        metadataPath,
        metadata
      }),
    /APK filename must match/
  )
  assert.throws(
    () =>
      verifyReleaseMetadata({
        apkPath,
        metadataPath: join(dir, 'missing-metadata.json'),
        metadata
      }),
    /cannot read --verify-metadata/
  )

  writeFileSync(metadataPath, '{')
  assert.throws(
    () => verifyReleaseMetadata({ apkPath, metadataPath, metadata }),
    /cannot read --verify-metadata/
  )
  for (const invalid of ['null', '[]', '"text"']) {
    writeFileSync(metadataPath, invalid)
    assert.throws(
      () => verifyReleaseMetadata({ apkPath, metadataPath, metadata }),
      /must be a JSON object/
    )
  }

  writeFileSync(metadataPath, `${JSON.stringify({ ...metadata, version: '0.0.84' })}\n`)
  assert.throws(
    () => verifyReleaseMetadata({ apkPath, metadataPath, metadata }),
    /release metadata mismatch for version/
  )
  writeFileSync(metadataPath, `${JSON.stringify({ ...metadata, unexpected: true })}\n`)
  assert.throws(
    () => verifyReleaseMetadata({ apkPath, metadataPath, metadata }),
    /missing or unexpected fields/
  )
  const missingField = { ...metadata }
  delete missingField.sha256
  writeFileSync(metadataPath, `${JSON.stringify(missingField)}\n`)
  assert.throws(
    () => verifyReleaseMetadata({ apkPath, metadataPath, metadata }),
    /missing or unexpected fields/
  )

  writeMetadataFixture(dir, metadata, `${metadata.sha256}  ${metadata.apkFile}\n`)
  assert.throws(
    () => verifyReleaseMetadata({ apkPath, metadataPath, metadata }),
    /sidecar does not match/
  )
  rmSync(join(dir, `${APK_NAME}.sha256`))
  assert.throws(
    () => verifyReleaseMetadata({ apkPath, metadataPath, metadata }),
    /missing SHA-256 sidecar/
  )
})

nodeTest('runs the CLI end to end with fake Android tool output', { skip: FAKE_TOOL_SKIP }, () => {
  const dir = tempDir()
  const bytes = Buffer.from('signed-apk-bytes')
  const apk = join(dir, 'app-release.apk')
  writeFileSync(apk, bytes)
  const sha256 = createHash('sha256').update(bytes).digest('hex')
  const bin = join(dir, 'bin')
  mkdirSync(bin)
  const apksigner = writeExecutableTool(bin, 'apksigner', { stdout: apksignerOutput() })
  const aapt = writeExecutableTool(bin, 'aapt', { stdout: VALID_BADGING })
  const stageDir = join(dir, 'stage')
  const outputPath = join(dir, 'github-output.txt')

  const staged = runCli(
    toArgv(
      validArgObject({
        apk,
        'expected-sha256': sha256,
        apksigner,
        aapt,
        'stage-dir': stageDir
      })
    ),
    { ...process.env, GITHUB_OUTPUT: outputPath }
  )
  assert.equal(staged.status, 0, staged.stderr)
  assert.equal(staged.stderr, '')
  assert.match(staged.stdout, /Verified orca-android-0\.0\.83-47\.apk/)
  assert.equal(readFileSync(join(stageDir, APK_NAME)).equals(bytes), true)
  assert.equal(
    readFileSync(join(stageDir, `${APK_NAME}.sha256`), 'utf8'),
    `${sha256} *${APK_NAME}\n`
  )
  assert.deepEqual(
    JSON.parse(readFileSync(join(stageDir, 'release-metadata.json'), 'utf8')),
    releaseMetadata(sha256)
  )
  assert.equal(
    readFileSync(outputPath, 'utf8'),
    [`apk_name=${APK_NAME}`, `sha256=${sha256}`, `stage=${stageDir}`, ''].join('\n')
  )

  const secondStageDir = join(dir, 'stage-without-output')
  const secondStaged = runCli(
    toArgv(validArgObject({ apk, apksigner, aapt, 'stage-dir': secondStageDir })),
    envWithoutSdk()
  )
  assert.equal(secondStaged.status, 0, secondStaged.stderr)
  assert.equal(readFileSync(join(secondStageDir, APK_NAME)).equals(bytes), true)

  const metadataCheck = runCli(
    toArgv(
      validArgObject({
        apk: join(stageDir, APK_NAME),
        'expected-sha256': sha256,
        apksigner,
        aapt,
        'verify-metadata': join(stageDir, 'release-metadata.json')
      })
    ),
    envWithoutSdk()
  )
  assert.equal(metadataCheck.status, 0, metadataCheck.stderr)
  assert.equal(metadataCheck.stderr, '')
})

nodeTest(
  'reports CLI verification and release errors with exit code 1',
  { skip: FAKE_TOOL_SKIP },
  () => {
    const dir = tempDir()
    const apk = join(dir, 'app-release.apk')
    writeFileSync(apk, 'signed-apk-bytes')
    const bin = join(dir, 'bin')
    mkdirSync(bin)
    const goodApksigner = writeExecutableTool(bin, 'apksigner-ok', { stdout: apksignerOutput() })
    const goodAapt = writeExecutableTool(bin, 'aapt-ok', { stdout: VALID_BADGING })
    const runWithOverrides = (overrides = {}, env = envWithoutSdk()) =>
      runCli(
        toArgv(validArgObject({ apk, apksigner: goodApksigner, aapt: goodAapt, ...overrides })),
        env
      )

    const wrongSigner = runWithOverrides({ 'expected-signer-sha256': 'CD'.repeat(32) })
    assert.equal(wrongSigner.status, 1)
    assert.match(wrongSigner.stderr, /signer certificate SHA-256 mismatch/)

    const wrongSha = runWithOverrides({ 'expected-sha256': 'f'.repeat(64) })
    assert.equal(wrongSha.status, 1)
    assert.match(wrongSha.stderr, /APK SHA-256 differs/)

    const debugAapt = writeExecutableTool(bin, 'aapt-debug', {
      stdout: `${VALID_BADGING}\napplication-debuggable`
    })
    const debugBuild = runWithOverrides({ aapt: debugAapt })
    assert.equal(debugBuild.status, 1)
    assert.match(debugBuild.stderr, /debuggable/)

    const failingApksigner = writeExecutableTool(bin, 'apksigner-fail', {
      stderr: 'boom',
      stdout: 'extra detail',
      status: 2
    })
    const failedTool = runWithOverrides({ apksigner: failingApksigner })
    assert.equal(failedTool.status, 1)
    assert.match(failedTool.stderr, /apksigner verify failed with exit code 2: boom/)
    assert.match(failedTool.stderr, /extra detail/)

    const silentFailure = writeExecutableTool(bin, 'apksigner-silent', { status: 3 })
    const silentFailed = runWithOverrides({ apksigner: silentFailure })
    assert.equal(silentFailed.status, 1)
    assert.equal(
      silentFailed.stderr.trim(),
      'verify-android-apk: apksigner verify failed with exit code 3'
    )

    const brokenTool = writeExecutableTool(bin, 'apksigner-broken', {
      stdout: apksignerOutput(),
      shebang: '#!/nonexistent/interpreter'
    })
    const startFailure = runWithOverrides({ apksigner: brokenTool })
    assert.equal(startFailure.status, 1)
    assert.match(startFailure.stderr, /apksigner verify failed to start/)

    const missingApk = runWithOverrides({ apk: join(dir, 'missing.apk') })
    assert.equal(missingApk.status, 1)
    assert.match(missingApk.stderr, /APK is not readable/)

    const emptyApk = join(dir, 'empty.apk')
    writeFileSync(emptyApk, '')
    const emptyApkResult = runWithOverrides({ apk: emptyApk })
    assert.equal(emptyApkResult.status, 1)
    assert.match(emptyApkResult.stderr, /APK is empty or not a file/)

    const existingStage = join(dir, 'existing-stage')
    mkdirSync(existingStage)
    const existingStageResult = runWithOverrides({ 'stage-dir': existingStage })
    assert.equal(existingStageResult.status, 1)
    assert.match(existingStageResult.stderr, /--stage-dir already exists/)

    const unsafeStage = runWithOverrides({ 'stage-dir': process.cwd() })
    assert.equal(unsafeStage.status, 1)
    assert.match(unsafeStage.stderr, /refusing unsafe --stage-dir/)

    const staged = runWithOverrides({ 'stage-dir': join(dir, 'stage') })
    assert.equal(staged.status, 0, staged.stderr)
    const metadataPath = join(dir, 'stage', 'release-metadata.json')
    const tampered = JSON.parse(readFileSync(metadataPath, 'utf8'))
    tampered.version = '0.0.84'
    writeFileSync(metadataPath, `${JSON.stringify(tampered, null, 2)}\n`)
    const badMetadata = runWithOverrides({
      apk: join(dir, 'stage', APK_NAME),
      'verify-metadata': metadataPath
    })
    assert.equal(badMetadata.status, 1)
    assert.match(badMetadata.stderr, /release metadata mismatch for version/)
  }
)

nodeTest(
  'locates build-tools from the Android SDK and reports missing tools',
  { skip: FAKE_TOOL_SKIP },
  () => {
    const dir = tempDir()
    const apk = join(dir, 'app-release.apk')
    writeFileSync(apk, 'signed-apk-bytes')
    const baseArgs = toArgv(validArgObject({ apk }))

    const missingSdk = runCli(baseArgs, envWithoutSdk())
    assert.equal(missingSdk.status, 1)
    assert.match(missingSdk.stderr, /ANDROID_SDK_ROOT or ANDROID_HOME is not set/)

    const missingBuildTools = runCli(
      baseArgs,
      envWithoutSdk({ ANDROID_SDK_ROOT: join(dir, 'missing-sdk') })
    )
    assert.equal(missingBuildTools.status, 1)
    assert.match(missingBuildTools.stderr, /build-tools directory is unavailable/)

    const emptySdk = join(dir, 'empty-sdk')
    mkdirSync(join(emptySdk, 'build-tools'), { recursive: true })
    const emptyBuildTools = runCli(baseArgs, envWithoutSdk({ ANDROID_HOME: emptySdk }))
    assert.equal(emptyBuildTools.status, 1)
    assert.match(emptyBuildTools.stderr, /build-tools directory is empty/)

    const sdk = join(dir, 'sdk')
    mkdirSync(join(sdk, 'build-tools', '34.0.0'), { recursive: true })
    mkdirSync(join(sdk, 'build-tools', '36.0.0'), { recursive: true })
    writeFileSync(join(sdk, 'build-tools', 'README'), 'not a version')
    const bin = join(dir, 'bin')
    mkdirSync(bin)
    const locatedApksigner = writeExecutableTool(bin, 'apksigner', { stdout: apksignerOutput() })
    const locatedAapt = writeExecutableTool(bin, 'aapt', { stdout: VALID_BADGING })
    writeFileSync(join(sdk, 'build-tools', '34.0.0', 'apksigner'), readFileSync(locatedApksigner))
    chmodSync(join(sdk, 'build-tools', '34.0.0', 'apksigner'), 0o755)
    writeFileSync(join(sdk, 'build-tools', '36.0.0', 'aapt2'), readFileSync(locatedAapt))
    chmodSync(join(sdk, 'build-tools', '36.0.0', 'aapt2'), 0o755)
    const autoTools = runCli(baseArgs, envWithoutSdk({ ANDROID_HOME: sdk }))
    assert.equal(autoTools.status, 0, autoTools.stderr)
    assert.match(autoTools.stdout, /Verified orca-android-0\.0\.83-47\.apk/)

    const missingToolSdk = join(dir, 'missing-tool-sdk')
    mkdirSync(join(missingToolSdk, 'build-tools', '34.0.0'), { recursive: true })
    const missingTool = runCli(baseArgs, envWithoutSdk({ ANDROID_SDK_ROOT: missingToolSdk }))
    assert.equal(missingTool.status, 1)
    assert.match(missingTool.stderr, /Android build-tools apksigner not found under/)

    const missingOverride = runCli(
      toArgv(
        validArgObject({
          apk,
          apksigner: join(dir, 'missing-apksigner'),
          aapt: join(dir, 'missing-aapt')
        })
      ),
      envWithoutSdk()
    )
    assert.equal(missingOverride.status, 1)
    assert.match(missingOverride.stderr, /--apksigner is not readable/)
  }
)

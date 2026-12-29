import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { mkdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { join, parse } from 'node:path'
import process from 'node:process'
import { test as nodeTest } from 'node:test'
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
import {
  APK_NAME,
  COMMIT,
  PACKAGE,
  SIGNER_HEX,
  TAG,
  VALID_BADGING,
  VERSION,
  VERSION_CODE,
  apksignerOutput,
  releaseMetadata,
  tempDir,
  validArgs,
  writeMetadataFixture
} from './verify-android-apk.test-fixtures.mjs'
// Keep the existing Node test entry point running both groups of assertions.
import './verify-android-apk.cli-node-cases.mjs'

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

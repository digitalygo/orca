import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { chmodSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import process from 'node:process'
import { test as nodeTest } from 'node:test'
import {
  APK_NAME,
  FAKE_TOOL_SKIP,
  VALID_BADGING,
  apksignerOutput,
  envWithoutSdk,
  releaseMetadata,
  runCli,
  tempDir,
  toArgv,
  validArgObject,
  writeExecutableTool
} from './verify-android-apk.test-fixtures.mjs'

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

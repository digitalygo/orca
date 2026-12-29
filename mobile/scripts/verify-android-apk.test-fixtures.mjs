import { spawnSync } from 'node:child_process'
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import process from 'node:process'
import { afterEach } from 'node:test'
import { fileURLToPath } from 'node:url'
import { parseArgs } from './verify-android-apk.mjs'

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

export {
  APK_NAME,
  COMMIT,
  FAKE_TOOL_SKIP,
  PACKAGE,
  SIGNER_HEX,
  TAG,
  VALID_BADGING,
  VERSION,
  VERSION_CODE,
  apksignerOutput,
  envWithoutSdk,
  releaseMetadata,
  runCli,
  tempDir,
  toArgv,
  validArgObject,
  validArgs,
  writeExecutableTool,
  writeMetadataFixture
}

#!/usr/bin/env node

import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import fs from 'node:fs'
import path from 'node:path'
import process from 'node:process'

const ALLOWED_FLAGS = new Set([
  'apk',
  'expected-package',
  'expected-version',
  'expected-version-code',
  'expected-signer-sha256',
  'commit',
  'tag',
  'apksigner',
  'aapt',
  'expected-sha256',
  'stage-dir',
  'verify-metadata'
])
const MAX_ARGUMENTS = 32
const MAX_ARGUMENT_LENGTH = 4096
const MAX_PACKAGE_LENGTH = 255
const MAX_VERSION_CODE = 2_100_000_000
const VERSION_PATTERN = /^\d{1,5}\.\d{1,5}\.\d{1,5}$/
const PACKAGE_PATTERN = /^[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)+$/
const CONTROL_CHARACTER = /[\0\r\n]/
const SIGNER_DIGEST_LINE = /^Signer #\d+ certificate SHA-256 digest: (.*)$/
const SHA256 = /^[0-9a-f]{64}$/
const COMMIT_SHA = /^[0-9a-f]{40}$/
const VERSION_CODE = /^[1-9][0-9]{0,9}$/

function fail(message) {
  throw new Error(message)
}

function errorMessage(error) {
  return error instanceof Error ? error.message : String(error)
}

export function parseArgs(values) {
  if (!Array.isArray(values)) {
    fail('invalid argument list')
  }
  if (values.length % 2 !== 0) {
    fail(`invalid argument list near ${values.at(-1) ?? '<end>'}`)
  }
  if (values.length > MAX_ARGUMENTS) {
    fail(`argument list exceeds ${MAX_ARGUMENTS} entries`)
  }
  const parsed = new Map()
  for (let index = 0; index < values.length; index += 2) {
    const flag = values[index]
    const value = values[index + 1]
    if (typeof flag !== 'string' || !/^--[a-z][a-z0-9-]*$/.test(flag)) {
      fail(`invalid flag: ${String(flag)}`)
    }
    const name = flag.slice(2)
    if (!ALLOWED_FLAGS.has(name)) {
      fail(`unknown flag: ${flag}`)
    }
    if (parsed.has(name)) {
      fail(`duplicate flag: ${flag}`)
    }
    if (typeof value !== 'string' || value.length === 0) {
      fail(`missing value for ${flag}`)
    }
    if (value.length > MAX_ARGUMENT_LENGTH) {
      fail(`value for ${flag} exceeds ${MAX_ARGUMENT_LENGTH} characters`)
    }
    if (CONTROL_CHARACTER.test(value)) {
      fail(`value for ${flag} contains control characters`)
    }
    parsed.set(name, value)
  }
  return parsed
}

function required(args, name) {
  const value = args.get(name)
  if (typeof value !== 'string' || value.length === 0) {
    fail(`missing --${name}`)
  }
  return value
}

function assertFile(file, label) {
  let stat
  try {
    stat = fs.statSync(file)
  } catch {
    fail(`${label} is not readable: ${file}`)
  }
  if (!stat.isFile() || stat.size === 0) {
    fail(`${label} is empty or not a file: ${file}`)
  }
}

export function normalizeFingerprint(value) {
  const normalized = value.replace(/[\s:-]/g, '').toUpperCase()
  if (!/^[0-9A-F]{64}$/.test(normalized)) {
    fail('expected signer SHA-256 must be a 64-character hex digest')
  }
  return normalized
}

export function validateExpectedInputs(args) {
  const expectedPackage = required(args, 'expected-package')
  if (expectedPackage.length > MAX_PACKAGE_LENGTH || !PACKAGE_PATTERN.test(expectedPackage)) {
    fail('expected package must be a bounded Android package name')
  }
  const expectedVersion = required(args, 'expected-version')
  if (!VERSION_PATTERN.test(expectedVersion)) {
    fail('expected version must use bounded x.y.z format')
  }
  const expectedVersionCode = required(args, 'expected-version-code')
  if (!VERSION_CODE.test(expectedVersionCode) || Number(expectedVersionCode) > MAX_VERSION_CODE) {
    fail('expected versionCode must be a positive bounded integer')
  }
  const expectedSigner = normalizeFingerprint(required(args, 'expected-signer-sha256'))
  const commit = required(args, 'commit')
  if (!COMMIT_SHA.test(commit)) {
    fail('commit must be a 40-character lowercase Git SHA')
  }
  const tag = required(args, 'tag')
  const expectedTag = `digitalygo-android-apk-v${expectedVersionCode}`
  if (tag !== expectedTag) {
    fail(`tag must match ${expectedTag}`)
  }
  const expectedSha = args.get('expected-sha256')
  if (expectedSha !== undefined && !SHA256.test(expectedSha)) {
    fail('expected SHA-256 must be a 64-character lowercase hex digest')
  }
  return {
    expectedPackage,
    expectedVersion,
    expectedVersionCode,
    expectedSigner,
    commit,
    tag,
    expectedSha: expectedSha ?? null
  }
}

function buildToolsDir(env) {
  const sdk = env.ANDROID_SDK_ROOT || env.ANDROID_HOME
  if (!sdk) {
    fail('ANDROID_SDK_ROOT or ANDROID_HOME is not set; cannot locate Android build-tools')
  }
  const root = path.join(sdk, 'build-tools')
  let entries
  try {
    entries = fs.readdirSync(root, { withFileTypes: true })
  } catch {
    fail(`Android SDK build-tools directory is unavailable: ${root}`)
  }
  const directories = entries
    .filter((entry) => entry.isDirectory())
    .map((entry) => entry.name)
    .sort((left, right) => right.localeCompare(left, undefined, { numeric: true }))
  if (directories.length === 0) {
    fail(`Android SDK build-tools directory is empty: ${root}`)
  }
  return { root, directories }
}

function resolveTool(flag, names, args, env) {
  const override = args.get(flag)
  if (override) {
    assertFile(override, `--${flag}`)
    return override
  }
  const { root, directories } = buildToolsDir(env)
  for (const directory of directories) {
    for (const name of names) {
      const candidate = path.join(root, directory, name)
      try {
        fs.accessSync(candidate, fs.constants.X_OK)
        return candidate
      } catch {
        // Try the next tool/version.
      }
    }
  }
  fail(`Android build-tools ${names.join(' or ')} not found under ${root}`)
}

function run(command, commandArgs, label) {
  const result = spawnSync(command, commandArgs, {
    encoding: 'utf8',
    maxBuffer: 16 * 1024 * 1024
  })
  if (result.error) {
    fail(`${label} failed to start: ${result.error.message}`)
  }
  if (result.status !== 0) {
    const details = `${result.stderr ?? ''}\n${result.stdout ?? ''}`.trim()
    fail(`${label} failed with exit code ${result.status}${details ? `: ${details}` : ''}`)
  }
  return result.stdout ?? ''
}

function badgingAttribute(packageLine, key) {
  const match = new RegExp(`(?:^|\\s)${key}='([^']*)'`).exec(packageLine)
  return match?.[1] ?? null
}

export function parseApksignerVerification(output, expectedSigner) {
  const lines = output.split(/\r?\n/).map((line) => line.trimEnd())
  if (!lines.includes('Verifies')) {
    fail('apksigner did not report a verified APK')
  }
  const signerCount = /^Number of signers: (\d+)$/m.exec(output)?.[1]
  if (signerCount !== '1') {
    fail(`expected exactly one APK signer, got ${signerCount ?? 'unknown'}`)
  }
  for (const scheme of ['v2', 'v3']) {
    const expectedLine = `Verified using ${scheme} scheme (APK Signature Scheme ${scheme}): true`
    if (!lines.includes(expectedLine)) {
      fail(`APK is missing ${scheme} signature verification`)
    }
  }
  const digestLines = lines
    .filter((line) => line.startsWith('Signer #'))
    .map((line) => SIGNER_DIGEST_LINE.exec(line))
    .filter((match) => match !== null)
  if (digestLines.length !== 1) {
    fail(`expected one signer certificate SHA-256 digest, found ${digestLines.length}`)
  }
  const digest = digestLines[0][1].replace(/[\s:-]/g, '').toUpperCase()
  if (!/^[0-9A-F]{64}$/.test(digest)) {
    fail('signer certificate SHA-256 digest is malformed')
  }
  if (digest !== expectedSigner) {
    fail(`signer certificate SHA-256 mismatch: expected ${expectedSigner}, got ${digest}`)
  }
  return digest
}

export function verifyAaptBadging(output, expected) {
  const lines = output.split(/\r?\n/)
  if (lines.some((line) => /^application-debuggable\b/.test(line))) {
    fail('APK is debuggable; refusing a debug build')
  }
  const packageLines = lines.filter((line) => line.startsWith('package: '))
  if (packageLines.length === 0) {
    fail('aapt output has no package line')
  }
  if (packageLines.length !== 1) {
    fail('aapt output has multiple package lines')
  }
  const packageLine = packageLines[0]
  const packageName = badgingAttribute(packageLine, 'name')
  const versionCode = badgingAttribute(packageLine, 'versionCode')
  const versionName = badgingAttribute(packageLine, 'versionName')
  if (packageName !== expected.expectedPackage) {
    fail(
      `APK package mismatch: expected ${expected.expectedPackage}, got ${packageName ?? '<missing>'}`
    )
  }
  if (versionCode !== expected.expectedVersionCode) {
    fail(
      `APK versionCode mismatch: expected ${expected.expectedVersionCode}, got ${versionCode ?? '<missing>'}`
    )
  }
  if (versionName !== expected.expectedVersion) {
    fail(
      `APK versionName mismatch: expected ${expected.expectedVersion}, got ${versionName ?? '<missing>'}`
    )
  }
  return { packageName, versionCode, versionName }
}

export function verifyExpectedSha256(actualSha, expectedSha) {
  if (expectedSha === null || expectedSha === undefined) {
    return
  }
  if (!SHA256.test(expectedSha)) {
    fail('expected SHA-256 must be a 64-character lowercase hex digest')
  }
  if (actualSha !== expectedSha) {
    fail('APK SHA-256 differs from the verified build artifact')
  }
}

export function resolveStageDirectory(stageDir) {
  const target = path.resolve(stageDir)
  if (target === path.parse(target).root || target === process.cwd()) {
    fail('refusing unsafe --stage-dir')
  }
  try {
    fs.lstatSync(target)
  } catch (error) {
    if (error?.code === 'ENOENT') {
      return target
    }
    fail(`cannot inspect --stage-dir ${target}: ${errorMessage(error)}`)
  }
  fail(`--stage-dir already exists: ${target}`)
}

export function stageReleaseArtifact({ apk, apkName, metadata, sha256, target }) {
  try {
    fs.mkdirSync(target)
  } catch (error) {
    if (error?.code === 'EEXIST') {
      fail(`--stage-dir already exists: ${target}`)
    }
    fail(`cannot create --stage-dir ${target}: ${errorMessage(error)}`)
  }
  const stagedApk = path.join(target, apkName)
  fs.copyFileSync(apk, stagedApk)
  fs.chmodSync(stagedApk, 0o644)
  fs.writeFileSync(`${stagedApk}.sha256`, `${sha256} *${apkName}\n`)
  fs.writeFileSync(
    path.join(target, 'release-metadata.json'),
    `${JSON.stringify(metadata, null, 2)}\n`
  )
  return target
}

export function verifyReleaseMetadata({ apkPath, metadataPath, metadata }) {
  if (path.basename(apkPath) !== metadata.apkFile) {
    fail(`APK filename must match ${metadata.apkFile}`)
  }
  let existing
  try {
    existing = JSON.parse(fs.readFileSync(metadataPath, 'utf8'))
  } catch (error) {
    fail(`cannot read --verify-metadata: ${errorMessage(error)}`)
  }
  if (existing === null || typeof existing !== 'object' || Array.isArray(existing)) {
    fail('release metadata must be a JSON object')
  }
  const keys = Object.keys(metadata)
  if (Object.keys(existing).sort().join(',') !== [...keys].sort().join(',')) {
    fail('release metadata has missing or unexpected fields')
  }
  for (const key of keys) {
    if (existing[key] !== metadata[key]) {
      fail(`release metadata mismatch for ${key}`)
    }
  }
  const sidecarPath = path.join(
    path.dirname(path.resolve(metadataPath)),
    `${metadata.apkFile}.sha256`
  )
  let sidecar
  try {
    sidecar = fs.readFileSync(sidecarPath, 'utf8')
  } catch {
    fail(`missing SHA-256 sidecar: ${sidecarPath}`)
  }
  if (sidecar !== `${metadata.sha256} *${metadata.apkFile}\n`) {
    fail('SHA-256 sidecar does not match the APK')
  }
  return existing
}

function writeOutputs(values, env) {
  const outputPath = env.GITHUB_OUTPUT
  if (!outputPath) {
    return
  }
  for (const [key, value] of Object.entries(values)) {
    fs.appendFileSync(outputPath, `${key}=${value}\n`)
  }
}

export function main(argv = process.argv.slice(2), env = process.env) {
  const args = parseArgs(argv)
  const apk = path.resolve(required(args, 'apk'))
  assertFile(apk, 'APK')
  const identity = validateExpectedInputs(args)
  const stageArg = args.get('stage-dir')
  const stageTarget = stageArg === undefined ? null : resolveStageDirectory(stageArg)

  const apksigner = resolveTool('apksigner', ['apksigner'], args, env)
  const aapt = resolveTool('aapt', ['aapt', 'aapt2'], args, env)

  const verification = run(
    apksigner,
    ['verify', '--verbose', '--print-certs', apk],
    'apksigner verify'
  )
  parseApksignerVerification(verification, identity.expectedSigner)

  const badging = run(aapt, ['dump', 'badging', apk], `${path.basename(aapt)} dump badging`)
  verifyAaptBadging(badging, identity)

  const sha256 = createHash('sha256').update(fs.readFileSync(apk)).digest('hex')
  verifyExpectedSha256(sha256, identity.expectedSha)

  const apkName = `orca-android-${identity.expectedVersion}-${identity.expectedVersionCode}.apk`
  const metadata = {
    commit: identity.commit,
    tag: identity.tag,
    package: identity.expectedPackage,
    version: identity.expectedVersion,
    versionCode: Number(identity.expectedVersionCode),
    apkFile: apkName,
    sha256,
    signerSha256: identity.expectedSigner
  }

  if (stageTarget !== null) {
    stageReleaseArtifact({ apk, apkName, metadata, sha256, target: stageTarget })
    writeOutputs({ apk_name: apkName, sha256, stage: stageTarget }, env)
  }

  const metadataPath = args.get('verify-metadata')
  if (metadataPath) {
    verifyReleaseMetadata({ apkPath: apk, metadataPath, metadata })
  }

  console.log(
    `Verified ${apkName}: package ${identity.expectedPackage}, version ${identity.expectedVersion}, ` +
      `versionCode ${identity.expectedVersionCode}, signer SHA-256 ${identity.expectedSigner}, sha256 ${sha256}`
  )
}

if (process.argv[1] && path.resolve(process.argv[1]) === import.meta.filename) {
  try {
    main()
  } catch (error) {
    console.error(`verify-android-apk: ${errorMessage(error)}`)
    process.exitCode = 1
  }
}

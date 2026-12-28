// Bare expo-notifications defaults to sandbox entitlements while non-dev push-token.ts reports production, silently losing TestFlight/App Store pushes.
// Derive APNs mode from release workflow env; Expo still supplies app.json, including Fastlane version/buildNumber rewrites, for everything else.
const APS_ENVIRONMENT =
  process.env.ORCA_IOS_APS_ENVIRONMENT === 'production' ? 'production' : 'development'

const DIGITALYGO_ANDROID_FLAVOR = 'digitalygo'
const DIGITALYGO_ANDROID_PACKAGE = 'it.digitalygo.orca'

function resolveAndroidFlavor(env) {
  const value = String(env.ORCA_ANDROID_FLAVOR ?? '').trim()
  if (value === '' || value === DIGITALYGO_ANDROID_FLAVOR) {
    return value
  }
  throw new Error(
    `Unsupported ORCA_ANDROID_FLAVOR "${value}": only "${DIGITALYGO_ANDROID_FLAVOR}" is supported`
  )
}

function digitalygoForkConfig() {
  return {
    flavor: DIGITALYGO_ANDROID_FLAVOR,
    androidPackage: DIGITALYGO_ANDROID_PACKAGE,
    release: {
      androidUpdate: { enabled: false },
      feedback: { enabled: false },
      push: { enabled: false }
    },
    build: { allowUpstreamFcm: false }
  }
}

module.exports = ({ config }) => {
  const flavor = resolveAndroidFlavor(process.env)
  const base = {
    ...config,
    // `expo run` installs a dev-client build cached for the current native fingerprint instead of
    // rebuilding; scripts/native-client.mjs populates the cache.
    buildCacheProvider: { plugin: './scripts/native-build-cache.cjs' },
    ios: {
      ...config.ios,
      entitlements: { ...config.ios?.entitlements, 'aps-environment': APS_ENVIRONMENT }
    },
    plugins: (config.plugins ?? []).map((plugin) =>
      plugin === 'expo-notifications'
        ? [
            'expo-notifications',
            {
              enableBackgroundRemoteNotifications: true,
              mode: APS_ENVIRONMENT,
              icon: './assets/notification-icon.png'
            }
          ]
        : plugin
    )
  }
  if (flavor === '') {
    return base
  }
  if (!config.android || typeof config.android !== 'object') {
    throw new Error('ORCA_ANDROID_FLAVOR=digitalygo requires expo.android in app.json')
  }
  // Upstream's google-services.json targets upstream packages; the fork ships without upstream FCM.
  const android = { ...config.android }
  delete android.googleServicesFile
  return {
    ...base,
    android: {
      ...android,
      package: DIGITALYGO_ANDROID_PACKAGE
    },
    extra: {
      ...config.extra,
      orcaFork: digitalygoForkConfig()
    }
  }
}

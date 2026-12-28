import Constants from 'expo-constants'

export const DIGITALYGO_ANDROID_PACKAGE = 'it.digitalygo.orca'

export function isDigitalygoAndroidPackage(): boolean {
  return Constants.expoConfig?.android?.package === DIGITALYGO_ANDROID_PACKAGE
}

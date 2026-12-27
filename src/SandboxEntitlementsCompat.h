#pragma once
// SandboxEntitlementsCompat.h
// Sideload / Ad-Hoc Re-Signing Compatibility Layer for DLS27 (iOS arm64).
// Neutralizes 6 Team-ID Entitlement & ODR blocking sources during GameLoad:
//   1) Keychain Access Group (-34018 errSecMissingEntitlement)
//   2) ICloudProtocol (CKContainer hang / m_bInitialising stuck YES)
//   3) _TtC7FTTCore23CFTTIPhoneUserAge_Swift / FTTUserAge (DeclaredAgeRange)
//   4) AppleProtocol (Sign in with Apple BootLogin hang)
//   5) GameCenterProtocol & GKLocalPlayer (authenticateHandler stall)
//   6) NSBundleResourceRequest (App Store ODR -> instant fallback to AWS CDN)

#ifdef __cplusplus
extern "C" {
#endif

void InstallSandboxEntitlementsCompatHooks(void);

#ifdef __cplusplus
}
#endif

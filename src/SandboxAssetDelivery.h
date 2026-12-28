// SandboxAssetDelivery.h
// Native-Safe DLS 2027 v27.040 Extra Resource / AssetPack ODR Streaming Engine (v4.7):
//   - Cleans up any legacy `SUPPORT:AssetPack_Config.dat` override pre-main so `FTTAssetDelivery::Init`
//     always uses iOS-native `CFTTAssetPack_iPhone` (eliminating `CFTTAssetPack_HTTP` multi-pack RAM
//     spikes and VFS race crashes on first cold-boot `NEWUSER` Captain Selection).
//   - Streams all 370 `assetmanifest.dat` packs directly to disk via bounded-concurrency 4-CDN
//     `NSURLSessionDownloadTask` with live throttled `NSProgress`, 64 KiB chunked CRC32 verification,
//     and `-[NSBundle pathForResource:ofType:]` `.pak` resolution.

#pragma once

#import <Foundation/Foundation.h>

#ifdef __cplusplus
extern "C" {
#endif

// Marks an NSURLSessionConfiguration so swizzled `-protocolClasses` leaves it 100% native.
void SandboxMarkCleanURLSessionConfiguration(NSURLSessionConfiguration *cfg);

// Prepares clean iOS-native `CFTTAssetPack_iPhone` (ODR) asset delivery state before `main()`
// by removing any legacy `AssetPack_Config.dat` override that would force in-RAM `CFTTAssetPack_HTTP`.
void SandboxSeedNativeAwsAssetPackConfig(const char *appSupportDirUtf8);

// Installs `-[NSBundle pathForResource:ofType:]` `.pak` fallback and preloads `assetmanifest.dat`.
void SandboxInstallAssetDeliveryBridgeHooks(void);

// MRC-safe C entrypoints called from `SandboxEntitlementsCompat.mm` ODR swizzles.
void SandboxHandleODRConditionallyBegin(NSBundleResourceRequest *request,
                                        void (^completionHandler)(BOOL resourcesAvailable));

void SandboxHandleODRBeginAccessing(NSBundleResourceRequest *request,
                                    void (^completionHandler)(NSError *error));

#ifdef __cplusplus
}
#endif

// SandboxAssetDelivery.h
// Dual-Layer DLS 2027 v27.040 Extra Resource / AssetPack Download Engine (v4.3):
//   1. Pre-main `SUPPORT:AssetPack_Config.dat` binary seeder activating native C++
//      `CFTTAssetPack_HTTP` across all 4 weighted official FTG CDNs (`AllowAWS=1, AllowAppStore=0`).
//   2. Streaming 4-CDN `NSBundleResourceRequest` (ODR) download bridge with live `NSProgress`,
//      chunked zlib CRC32 verification against `PKG:assetmanifest.dat`, and `NSBundle` `.pak` lookup.

#pragma once

#import <Foundation/Foundation.h>

#ifdef __cplusplus
extern "C" {
#endif

// Marks an NSURLSessionConfiguration so swizzled `-protocolClasses` leaves it 100% native.
void SandboxMarkCleanURLSessionConfiguration(NSURLSessionConfiguration *cfg);

// Writes `Library/Application Support/AssetPack_Config.dat` (v3 binary schema) before `main()`
// so `FTTAssetDelivery::Init` instantiates native `CFTTAssetPack_HTTP` downloaders for all packs.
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

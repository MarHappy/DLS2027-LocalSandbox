// SandboxEntitlementsCompat.mm
// Non-Jailbroken Re-Signed IPA Sideload Entitlement Compatibility Layer (MRC: -fno-objc-arc).
// Zero implicit ARC retain/release; defers Swift/Host class swizzling until UIApplication launch.

#import "SandboxEntitlementsCompat.h"
#import "SandboxAssetDelivery.h"
#import <Foundation/Foundation.h>
#import <Security/Security.h>
#import <UIKit/UIKit.h>
#import <objc/message.h>
#import <objc/runtime.h>
#include <atomic>
#include <cstdint>
#include <mutex>
#include <string>
#include "MachORebind.hpp"
#include "SandboxServer.hpp"

namespace {

inline void SetBoolIvar(id obj, Class cls, const char* ivarName, BOOL value) {
    if (!obj || !cls || !ivarName) return;
    Ivar ivar = class_getInstanceVariable(cls, ivarName);
    if (!ivar) return;
    ptrdiff_t offset = ivar_getOffset(ivar);
    uint8_t* ptr = reinterpret_cast<uint8_t*>(obj) + offset;
    *ptr = value ? 1 : 0;
}

// ==================== 1. Keychain C-Layer & ObjC Compat ====================

OSStatus (*orig_SecItemCopyMatching)(CFDictionaryRef, CFTypeRef*) = nullptr;
OSStatus (*orig_SecItemAdd)(CFDictionaryRef, CFTypeRef*) = nullptr;
OSStatus (*orig_SecItemUpdate)(CFDictionaryRef, CFDictionaryRef) = nullptr;
OSStatus (*orig_SecItemDelete)(CFDictionaryRef) = nullptr;

inline CFMutableDictionaryRef CopyDictStrippingAccessGroup(CFDictionaryRef src, const char* apiName) {
    if (src == nullptr || !CFDictionaryContainsKey(src, kSecAttrAccessGroup)) return nullptr;
    CFMutableDictionaryRef mut = CFDictionaryCreateMutableCopy(kCFAllocatorDefault, 0, src);
    if (mut != nullptr) {
        CFDictionaryRemoveValue(mut, kSecAttrAccessGroup);
        sandbox::server::BootTraceLogger::Instance().Log(
            "Keychain", std::string(apiName) + ": stripped kSecAttrAccessGroup");
    }
    return mut;
}

OSStatus hook_SecItemCopyMatching(CFDictionaryRef query, CFTypeRef* result) {
    CFMutableDictionaryRef clean = CopyDictStrippingAccessGroup(query, "SecItemCopyMatching");
    OSStatus st = orig_SecItemCopyMatching ? orig_SecItemCopyMatching(clean ? clean : query, result) : errSecUnimplemented;
    if (clean != nullptr) CFRelease(clean);
    return st;
}

OSStatus hook_SecItemAdd(CFDictionaryRef attributes, CFTypeRef* result) {
    CFMutableDictionaryRef clean = CopyDictStrippingAccessGroup(attributes, "SecItemAdd");
    OSStatus st = orig_SecItemAdd ? orig_SecItemAdd(clean ? clean : attributes, result) : errSecUnimplemented;
    if (clean != nullptr) CFRelease(clean);
    return st;
}

OSStatus hook_SecItemUpdate(CFDictionaryRef query, CFDictionaryRef attributesToUpdate) {
    CFMutableDictionaryRef cq = CopyDictStrippingAccessGroup(query, "SecItemUpdate(q)");
    CFMutableDictionaryRef ca = CopyDictStrippingAccessGroup(attributesToUpdate, "SecItemUpdate(a)");
    OSStatus st = orig_SecItemUpdate ? orig_SecItemUpdate(cq ? cq : query, ca ? ca : attributesToUpdate) : errSecUnimplemented;
    if (cq != nullptr) CFRelease(cq);
    if (ca != nullptr) CFRelease(ca);
    return st;
}

OSStatus hook_SecItemDelete(CFDictionaryRef query) {
    CFMutableDictionaryRef clean = CopyDictStrippingAccessGroup(query, "SecItemDelete");
    OSStatus st = orig_SecItemDelete ? orig_SecItemDelete(clean ? clean : query) : errSecUnimplemented;
    if (clean != nullptr) CFRelease(clean);
    return st;
}

typedef id (*Init0IMP)(id, SEL);

// ==================== 2. ICloudProtocol Offline Compat ====================
// Keep original -[ICloudProtocol init:subscriptionRecord:] intact so all ivars (m_pTempFileName, etc.)
// are natively initialized; only neutralize methods that touch [CKContainer defaultContainer].

Class g_icloudCls = Nil;

static void hooked_ICloud_noop(id selfObj, SEL _cmd) {
    if (selfObj != nil && g_icloudCls != Nil) {
        SetBoolIvar(selfObj, g_icloudCls, "m_bIsOn", NO);
        SetBoolIvar(selfObj, g_icloudCls, "m_bInitialising", NO);
    }
    const char* s = sel_getName(_cmd);
    sandbox::server::BootTraceLogger::Instance().Log("ICloudProtocol", std::string(s ? s : "op") + " -> offline no-op");
}

static void hooked_ICloud_void_ptr1(id selfObj, SEL _cmd, __unused const void* a0) {
    hooked_ICloud_noop(selfObj, _cmd);
}

static void hooked_ICloud_void_ptr3(id selfObj, SEL _cmd, __unused const void* a0, __unused const void* a1, __unused const void* a2) {
    hooked_ICloud_noop(selfObj, _cmd);
}

static void hooked_ICloud_void_ptr4(id selfObj, SEL _cmd, __unused const void* a0, __unused const void* a1, __unused const void* a2, __unused const void* a3) {
    hooked_ICloud_noop(selfObj, _cmd);
}

static void hooked_ICloud_TurnOn(id selfObj, __unused SEL _cmd, BOOL turnOnVal) {
    if (selfObj != nil && g_icloudCls != Nil) {
        SetBoolIvar(selfObj, g_icloudCls, "m_bIsOn", NO);
        SetBoolIvar(selfObj, g_icloudCls, "m_bInitialising", NO);
    }
    sandbox::server::BootTraceLogger::Instance().Log("ICloudProtocol", std::string("TurnOn:") + (turnOnVal ? "1" : "0") + " -> NO");
}

static BOOL hooked_ReturnNO(__unused id selfObj, __unused SEL _cmd) {
    return NO;
}

// ==================== 3. Swift UserAge Gate (IsEligible + GetUserAge) ====================

static void hooked_IsEligibleWithCompletion(__unused id selfObj, __unused SEL _cmd, void (^completionHandler)(BOOL)) {
    sandbox::server::BootTraceLogger::Instance().Log("UserAge", "IsEligibleWithCompletionHandler: -> NO");
    if (completionHandler == nil) return;
    void (^cbCopy)(BOOL) = [completionHandler copy];
    dispatch_async(dispatch_get_main_queue(), ^{
        cbCopy(NO);
        [cbCopy release];
    });
}

static void hooked_GetUserAge(__unused id selfObj,
                              __unused SEL _cmd,
                              __unused const void* rawVC,
                              void (^successCB)(NSInteger, NSInteger),
                              __unused void (^failCB)(NSInteger),
                              __unused void (^blockCB)(void),
                              void (^completionHandler)(void)) {
    sandbox::server::BootTraceLogger::Instance().Log("UserAge", "GetUserAgeWithViewController: -> (21, 99)");
    void (^sCopy)(NSInteger, NSInteger) = successCB ? [successCB copy] : nil;
    void (^cCopy)(void) = completionHandler ? [completionHandler copy] : nil;
    dispatch_async(dispatch_get_main_queue(), ^{
        if (sCopy) { sCopy(21, 99); [sCopy release]; }
        if (cCopy) { cCopy(); [cCopy release]; }
    });
}

// ==================== 4. GameCenterProtocol (AppleProtocol left 100% native!) ====================

Class g_gameCenterCls = Nil;
IMP g_orig_GameCenter_init = nullptr;
std::mutex g_gcMutex;
id g_activeGameCenterInstance = nil;

static id hooked_GameCenter_init(id selfObj, SEL _cmd) {
    id res = g_orig_GameCenter_init ? ((Init0IMP)g_orig_GameCenter_init)(selfObj, _cmd) : selfObj;
    if (res != nil && g_gameCenterCls != Nil) {
        SetBoolIvar(res, g_gameCenterCls, "m_bSigningIn", NO);
        std::lock_guard<std::mutex> lk(g_gcMutex);
        g_activeGameCenterInstance = res;
    }
    sandbox::server::BootTraceLogger::Instance().Log("GameCenter", "init -> m_bSigningIn=NO");
    return res;
}

typedef void (*GKSetAuthHandlerIMP)(id, SEL, void (^)(UIViewController*, NSError*));
GKSetAuthHandlerIMP g_orig_GKSetAuth = nullptr;

static void hooked_GKLocalPlayer_setAuthenticateHandler(id selfObj, SEL _cmd, void (^handler)(UIViewController*, NSError*)) {
    if (handler == nil) {
        if (g_orig_GKSetAuth) g_orig_GKSetAuth(selfObj, _cmd, nil);
        return;
    }
    sandbox::server::BootTraceLogger::Instance().Log("GameCenter", "GKLocalPlayer setAuthenticateHandler: 1.0s watchdog");
    void (^origH)(UIViewController*, NSError*) = [handler copy];
    NSLock* onceLock = [[NSLock alloc] init];
    __block BOOL done = NO;

    void (^wrapper)(UIViewController*, NSError*) = ^(UIViewController* vc, NSError* err) {
        BOOL fire = NO;
        [onceLock lock];
        if (!done) { done = YES; fire = YES; }
        [onceLock unlock];
        if (!fire) return;
        {
            std::lock_guard<std::mutex> lk(g_gcMutex);
            if (g_activeGameCenterInstance && g_gameCenterCls) SetBoolIvar(g_activeGameCenterInstance, g_gameCenterCls, "m_bSigningIn", NO);
        }
        if (origH) origH((vc != nil) ? nil : vc, err);
    };
    if (g_orig_GKSetAuth) g_orig_GKSetAuth(selfObj, _cmd, [[wrapper copy] autorelease]);

    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.0 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        BOOL timedOut = NO;
        [onceLock lock];
        if (!done) { done = YES; timedOut = YES; }
        [onceLock unlock];
        if (timedOut) {
            {
                std::lock_guard<std::mutex> lk(g_gcMutex);
                if (g_activeGameCenterInstance && g_gameCenterCls) SetBoolIvar(g_activeGameCenterInstance, g_gameCenterCls, "m_bSigningIn", NO);
            }
            sandbox::server::BootTraceLogger::Instance().Log("GameCenter", "1.0s watchdog -> guest fallback");
            NSError* e = [NSError errorWithDomain:@"GKErrorDomain" code:6 userInfo:nil];
            if (origH) origH(nil, e);
        }
        [origH release];
        [onceLock release];
    });
}

// ==================== 5. AdMobProtocol In-Game / Half-Time / Banner Ad Suppressor ====================
// Verified from DLS v27.040 ARM64 objc_class AdMobProtocol @ 0x1020b19d0 (ro @ 0x101fc62c0):
//   - -[StartPreloadingInterstitial] / -[StopPreloadingInterstitial] / -[PlayInterstitial] : 'v16@0:8'
//   - -[IsInterstitialAvailable] / -[IsInterstitialDisplayed] / -[GetBannerLoaded]         : 'B16@0:8'
//   - -[GetBannerHeight]                                                                   : 'f16@0:8' (float!)
//   - -[LoadBannerAd]                                                                      : 'v16@0:8'
//   - -[addBannerViewToView:]                                                              : 'v24@0:8@16'
// Rewarded video methods (StartPreloadingRewarded / IsRewardedAvailable / PlayVideo:) are intentionally
// left native so optional rewarded actions remain safe.

Class g_admobCls = Nil;
std::atomic<uint32_t> g_admobSkipLogCount{0};

static void hooked_AdMob_StartPreloadingInterstitial(id selfObj, __unused SEL _cmd) {
    if (selfObj != nil && g_admobCls != Nil) {
        SetBoolIvar(selfObj, g_admobCls, "m_bInterstitialEnabled", NO);
        SetBoolIvar(selfObj, g_admobCls, "m_bStartedPreloadingInterstitial", NO);
        SetBoolIvar(selfObj, g_admobCls, "m_bInterstitialDisplayed", NO);
    }
}

static void hooked_AdMob_StopPreloadingInterstitial(id selfObj, __unused SEL _cmd) {
    if (selfObj != nil && g_admobCls != Nil) {
        SetBoolIvar(selfObj, g_admobCls, "m_bStartedPreloadingInterstitial", NO);
        SetBoolIvar(selfObj, g_admobCls, "m_bInterstitialDisplayed", NO);
    }
}

static void hooked_AdMob_PlayInterstitial(id selfObj, __unused SEL _cmd) {
    if (selfObj != nil && g_admobCls != Nil) {
        SetBoolIvar(selfObj, g_admobCls, "m_bInterstitialEnabled", NO);
        SetBoolIvar(selfObj, g_admobCls, "m_bInterstitialDisplayed", NO);
    }
    if (g_admobSkipLogCount.fetch_add(1, std::memory_order_relaxed) < 5u) {
        sandbox::server::BootTraceLogger::Instance().Log("AdMob", "PlayInterstitial -> suppressed (0ms skip)");
    }
}

static float hooked_AdMob_GetBannerHeight(__unused id selfObj, __unused SEL _cmd) {
    return 0.0f;
}

static void hooked_AdMob_LoadBannerAd(id selfObj, __unused SEL _cmd) {
    if (selfObj != nil && g_admobCls != Nil) {
        SetBoolIvar(selfObj, g_admobCls, "m_bBannerEnabled", NO);
    }
}

static void hooked_AdMob_addBannerViewToView(id selfObj, __unused SEL _cmd, __unused id targetView) {
    if (selfObj != nil && g_admobCls != Nil) {
        SetBoolIvar(selfObj, g_admobCls, "m_bBannerEnabled", NO);
    }
}

// ==================== 6. NSBundleResourceRequest (ODR) 4-CDN Streaming Bridge ====================

static void hooked_ODR_conditionallyBegin(NSBundleResourceRequest* selfObj, __unused SEL _cmd, void (^cb)(BOOL)) {
    SandboxHandleODRConditionallyBegin(selfObj, cb);
}

static void hooked_ODR_beginAccessing(NSBundleResourceRequest* selfObj, __unused SEL _cmd, void (^cb)(NSError*)) {
    SandboxHandleODRBeginAccessing(selfObj, cb);
}

inline void SwizzleInstanceMethod(Class cls, const char* selName, IMP newImp, IMP* outOrig) {
    if (cls == Nil || selName == nullptr || newImp == nullptr) return;
    SEL sel = sel_registerName(selName);
    Method m = class_getInstanceMethod(cls, sel);
    if (m == nullptr) return;
    IMP prev = method_setImplementation(m, newImp);
    if (outOrig != nullptr) *outOrig = prev;
}

static void InstallHostAndSwiftClassHooksOnce(void) {
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        auto& trace = sandbox::server::BootTraceLogger::Instance();
        trace.Log("Compat", "Installing host ObjC & Swift runtime hooks post-main...");

        g_icloudCls = objc_getClass("ICloudProtocol");
        if (g_icloudCls != Nil) {
            // Leave init:subscriptionRecord: native so m_pTempFileName is initialized properly;
            // neutralize every method that touches [CKContainer defaultContainer].
            SwizzleInstanceMethod(g_icloudCls, "CloudAvailabilityCheck:", reinterpret_cast<IMP>(&hooked_ICloud_void_ptr1), nullptr);
            SwizzleInstanceMethod(g_icloudCls, "CloudAvailabilityNotificationCheck:", reinterpret_cast<IMP>(&hooked_ICloud_void_ptr1), nullptr);
            SwizzleInstanceMethod(g_icloudCls, "DeleteAllSubscriptions", reinterpret_cast<IMP>(&hooked_ICloud_noop), nullptr);
            SwizzleInstanceMethod(g_icloudCls, "FileAddToCloud:user:key:recordType:", reinterpret_cast<IMP>(&hooked_ICloud_void_ptr4), nullptr);
            SwizzleInstanceMethod(g_icloudCls, "SaveRecord:keyString:assetURL:", reinterpret_cast<IMP>(&hooked_ICloud_void_ptr3), nullptr);
            SwizzleInstanceMethod(g_icloudCls, "FileCopyFromCloud:key:assetURL:", reinterpret_cast<IMP>(&hooked_ICloud_void_ptr3), nullptr);
            SwizzleInstanceMethod(g_icloudCls, "FileDeleteFromCloud:", reinterpret_cast<IMP>(&hooked_ICloud_void_ptr1), nullptr);
            SwizzleInstanceMethod(g_icloudCls, "TurnOn:", reinterpret_cast<IMP>(&hooked_ICloud_TurnOn), nullptr);
            SwizzleInstanceMethod(g_icloudCls, "IsInitialising", reinterpret_cast<IMP>(&hooked_ReturnNO), nullptr);
            SwizzleInstanceMethod(g_icloudCls, "IsAvailable", reinterpret_cast<IMP>(&hooked_ReturnNO), nullptr);
            trace.Log("Compat", "Hooked all CKContainer methods on ICloudProtocol (native init preserved)");
        }

        @try {
            Class ageSwiftCls = objc_getClass("_TtC7FTTCore23CFTTIPhoneUserAge_Swift");
            if (ageSwiftCls != Nil) {
                SwizzleInstanceMethod(ageSwiftCls, "IsEligibleWithCompletionHandler:", reinterpret_cast<IMP>(&hooked_IsEligibleWithCompletion), nullptr);
                SwizzleInstanceMethod(ageSwiftCls, "GetUserAgeWithViewController:successCB:failCB:blockCB:completionHandler:",
                                      reinterpret_cast<IMP>(&hooked_GetUserAge), nullptr);
                trace.Log("Compat", "Hooked Swift UserAge (IsEligible + GetUserAge)");
            }
        } @catch (...) {
            trace.Log("Compat", "Caught exception hooking Swift UserAge");
        }

        // AppleProtocol is intentionally NOT swizzled: its native BootLogin: initializes m_pKeychainName
        // and m_pKeychain, queries Keychain (sanitized by hook_SecItem*), and safely exits when no Apple ID is stored.

        g_gameCenterCls = objc_getClass("GameCenterProtocol");
        if (g_gameCenterCls != Nil) {
            SwizzleInstanceMethod(g_gameCenterCls, "init", reinterpret_cast<IMP>(&hooked_GameCenter_init), &g_orig_GameCenter_init);
            SwizzleInstanceMethod(g_gameCenterCls, "SigningIn", reinterpret_cast<IMP>(&hooked_ReturnNO), nullptr);
        }

        Class gkCls = objc_getClass("GKLocalPlayer");
        if (gkCls != Nil) {
            IMP prevGK = nullptr;
            SwizzleInstanceMethod(gkCls, "setAuthenticateHandler:", reinterpret_cast<IMP>(&hooked_GKLocalPlayer_setAuthenticateHandler), &prevGK);
            g_orig_GKSetAuth = reinterpret_cast<GKSetAuthHandlerIMP>(prevGK);
        }

        g_admobCls = objc_getClass("AdMobProtocol");
        if (g_admobCls != Nil) {
            SwizzleInstanceMethod(g_admobCls, "StartPreloadingInterstitial", reinterpret_cast<IMP>(&hooked_AdMob_StartPreloadingInterstitial), nullptr);
            SwizzleInstanceMethod(g_admobCls, "StopPreloadingInterstitial", reinterpret_cast<IMP>(&hooked_AdMob_StopPreloadingInterstitial), nullptr);
            SwizzleInstanceMethod(g_admobCls, "PlayInterstitial", reinterpret_cast<IMP>(&hooked_AdMob_PlayInterstitial), nullptr);
            SwizzleInstanceMethod(g_admobCls, "IsInterstitialAvailable", reinterpret_cast<IMP>(&hooked_ReturnNO), nullptr);
            SwizzleInstanceMethod(g_admobCls, "IsInterstitialDisplayed", reinterpret_cast<IMP>(&hooked_ReturnNO), nullptr);
            SwizzleInstanceMethod(g_admobCls, "GetBannerHeight", reinterpret_cast<IMP>(&hooked_AdMob_GetBannerHeight), nullptr);
            SwizzleInstanceMethod(g_admobCls, "GetBannerLoaded", reinterpret_cast<IMP>(&hooked_ReturnNO), nullptr);
            SwizzleInstanceMethod(g_admobCls, "LoadBannerAd", reinterpret_cast<IMP>(&hooked_AdMob_LoadBannerAd), nullptr);
            SwizzleInstanceMethod(g_admobCls, "addBannerViewToView:", reinterpret_cast<IMP>(&hooked_AdMob_addBannerViewToView), nullptr);
            trace.Log("Compat", "Hooked AdMobProtocol (in-game/half-time interstitials & banners disabled)");
        }
        trace.Log("Compat", "All host & Swift entitlement hooks active");
    });
}

typedef BOOL (*AppLaunchIMP)(id, SEL, id, id);
typedef void (*SceneConnectIMP)(id, SEL, id, id, id);
IMP g_orig_willFinish = nullptr;
IMP g_orig_didFinish = nullptr;
IMP g_orig_sceneConnect = nullptr;

static BOOL hooked_app_willFinish(id s, SEL c, id app, id opts) {
    InstallHostAndSwiftClassHooksOnce();
    return g_orig_willFinish ? ((AppLaunchIMP)g_orig_willFinish)(s, c, app, opts) : YES;
}
static BOOL hooked_app_didFinish(id s, SEL c, id app, id opts) {
    InstallHostAndSwiftClassHooksOnce();
    return g_orig_didFinish ? ((AppLaunchIMP)g_orig_didFinish)(s, c, app, opts) : YES;
}
static void hooked_scene_willConnect(id s, SEL c, id sc, id sess, id opts) {
    InstallHostAndSwiftClassHooksOnce();
    if (g_orig_sceneConnect) ((SceneConnectIMP)g_orig_sceneConnect)(s, c, sc, sess, opts);
}

} // namespace

void InstallSandboxEntitlementsCompatHooks(void) {
    sandbox::hook::InstallRebindings({
        {"SecItemCopyMatching", reinterpret_cast<void*>(&hook_SecItemCopyMatching), reinterpret_cast<void**>(&orig_SecItemCopyMatching)},
        {"SecItemAdd", reinterpret_cast<void*>(&hook_SecItemAdd), reinterpret_cast<void**>(&orig_SecItemAdd)},
        {"SecItemUpdate", reinterpret_cast<void*>(&hook_SecItemUpdate), reinterpret_cast<void**>(&orig_SecItemUpdate)},
        {"SecItemDelete", reinterpret_cast<void*>(&hook_SecItemDelete), reinterpret_cast<void**>(&orig_SecItemDelete)}
    });
    Class odrCls = [NSBundleResourceRequest class];
    SwizzleInstanceMethod(odrCls, "conditionallyBeginAccessingResourcesWithCompletionHandler:", reinterpret_cast<IMP>(&hooked_ODR_conditionallyBegin), nullptr);
    SwizzleInstanceMethod(odrCls, "beginAccessingResourcesWithCompletionHandler:", reinterpret_cast<IMP>(&hooked_ODR_beginAccessing), nullptr);

    Class appDel = objc_getClass("FTTIPhoneGraphicsAppDelegate");
    if (appDel != Nil) {
        SwizzleInstanceMethod(appDel, "application:willFinishLaunchingWithOptions:", reinterpret_cast<IMP>(&hooked_app_willFinish), &g_orig_willFinish);
        SwizzleInstanceMethod(appDel, "application:didFinishLaunchingWithOptions:", reinterpret_cast<IMP>(&hooked_app_didFinish), &g_orig_didFinish);
    }
    Class scDel = objc_getClass("FTTIPhoneSceneDelegate");
    if (scDel != Nil) {
        SwizzleInstanceMethod(scDel, "scene:willConnectToSession:options:", reinterpret_cast<IMP>(&hooked_scene_willConnect), &g_orig_sceneConnect);
    }
    sandbox::server::BootTraceLogger::Instance().Log("Compat", "Constructor stage: SecItem* + ODR + AppDelegate launch triggers armed");
}

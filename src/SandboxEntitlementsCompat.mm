// SandboxEntitlementsCompat.mm
// Non-Jailbroken Re-Signed IPA Sideload Entitlement Compatibility Layer (MRC: -fno-objc-arc).
// Zero implicit ARC retain/release; defers Swift/Host class swizzling until UIApplication launch.

#import "SandboxEntitlementsCompat.h"
#import <Foundation/Foundation.h>
#import <Security/Security.h>
#import <UIKit/UIKit.h>
#import <objc/message.h>
#import <objc/runtime.h>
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

inline std::string DescribeTags(NSSet<NSString*>* tags) {
    if (!tags || [tags count] == 0) return "(none)";
    NSString* joined = [[tags allObjects] componentsJoinedByString:@","];
    return joined ? std::string([joined UTF8String]) : "(none)";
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
typedef id (*Init2IMP)(id, SEL, const void*, const void*);

Class g_keychainCls = Nil;
IMP g_orig_Keychain_init = nullptr;

static id hooked_Keychain_initWithService_withGroup(id selfObj, SEL _cmd, const void* rawService, const void* rawGroup) {
    if (rawGroup != nullptr) {
        sandbox::server::BootTraceLogger::Instance().Log("Keychain", "initWithService:withGroup: forced group=nil");
    }
    if (g_orig_Keychain_init != nullptr) {
        return ((Init2IMP)g_orig_Keychain_init)(selfObj, _cmd, rawService, nullptr);
    }
    return selfObj;
}

// ==================== 2. ICloudProtocol Offline Compat ====================

Class g_icloudCls = Nil;

static id hooked_ICloud_init_subscriptionRecord(id selfObj, __unused SEL _cmd, __unused const void* a0, __unused const void* a1) {
    struct objc_super sup = { selfObj, (g_icloudCls != Nil && class_getSuperclass(g_icloudCls) != Nil)
                                           ? class_getSuperclass(g_icloudCls)
                                           : [NSObject class] };
    id res = ((id (*)(struct objc_super*, SEL))objc_msgSendSuper)(&sup, @selector(init));
    if (res != nil && g_icloudCls != Nil) {
        SetBoolIvar(res, g_icloudCls, "m_bIsOn", NO);
        SetBoolIvar(res, g_icloudCls, "m_bInitialising", NO);
    }
    sandbox::server::BootTraceLogger::Instance().Log("ICloudProtocol", "init:subscriptionRecord: skipped CKContainer (m_bInitialising=NO)");
    return res;
}

static void hooked_ICloud_void_ptr1(id selfObj, SEL _cmd, __unused const void* rawArg0) {
    if (selfObj != nil && g_icloudCls != Nil) {
        SetBoolIvar(selfObj, g_icloudCls, "m_bIsOn", NO);
        SetBoolIvar(selfObj, g_icloudCls, "m_bInitialising", NO);
    }
    const char* s = sel_getName(_cmd);
    sandbox::server::BootTraceLogger::Instance().Log("ICloudProtocol", std::string(s ? s : "call") + " skipped");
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

// ==================== 4. AppleProtocol & 5. GameCenterProtocol ====================

Class g_appleCls = Nil;
Class g_gameCenterCls = Nil;
IMP g_orig_GameCenter_init = nullptr;
std::mutex g_gcMutex;
id g_activeGameCenterInstance = nil;

static void hooked_Apple_BootLogin(id selfObj, __unused SEL _cmd, __unused const void* rawArg0) {
    if (selfObj != nil && g_appleCls != Nil) {
        SetBoolIvar(selfObj, g_appleCls, "m_bLoggingIn", NO);
        SetBoolIvar(selfObj, g_appleCls, "m_bLoggedIn", NO);
    }
    sandbox::server::BootTraceLogger::Instance().Log("AppleProtocol", "BootLogin: skipped (m_bLoggingIn=NO)");
}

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

// ==================== 6. NSBundleResourceRequest (ODR) Fast Fallback ====================

static void hooked_ODR_conditionallyBegin(NSBundleResourceRequest* selfObj, __unused SEL _cmd, void (^cb)(BOOL)) {
    sandbox::server::BootTraceLogger::Instance().Log("ODR", "conditionallyBegin tags=[" + DescribeTags([selfObj tags]) + "] -> NO");
    if (!cb) return;
    void (^c)(BOOL) = [cb copy];
    dispatch_async(dispatch_get_main_queue(), ^{ c(NO); [c release]; });
}

static void hooked_ODR_beginAccessing(NSBundleResourceRequest* selfObj, __unused SEL _cmd, void (^cb)(NSError*)) {
    sandbox::server::BootTraceLogger::Instance().Log("ODR", "beginAccessing tags=[" + DescribeTags([selfObj tags]) + "] -> 4994 AWS fallback");
    if (!cb) return;
    void (^c)(NSError*) = [cb copy];
    dispatch_async(dispatch_get_main_queue(), ^{
        NSDictionary* info = @{NSLocalizedDescriptionKey: @"ODR unavailable in sideload sandbox"};
        c([NSError errorWithDomain:NSCocoaErrorDomain code:4994 userInfo:info]);
        [c release];
    });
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

        g_keychainCls = objc_getClass("Keychain");
        if (g_keychainCls != Nil) {
            SwizzleInstanceMethod(g_keychainCls, "initWithService:withGroup:",
                                  reinterpret_cast<IMP>(&hooked_Keychain_initWithService_withGroup), &g_orig_Keychain_init);
        }

        g_icloudCls = objc_getClass("ICloudProtocol");
        if (g_icloudCls != Nil) {
            SwizzleInstanceMethod(g_icloudCls, "init:subscriptionRecord:", reinterpret_cast<IMP>(&hooked_ICloud_init_subscriptionRecord), nullptr);
            SwizzleInstanceMethod(g_icloudCls, "CloudAvailabilityCheck:", reinterpret_cast<IMP>(&hooked_ICloud_void_ptr1), nullptr);
            SwizzleInstanceMethod(g_icloudCls, "CloudAvailabilityNotificationCheck:", reinterpret_cast<IMP>(&hooked_ICloud_void_ptr1), nullptr);
            SwizzleInstanceMethod(g_icloudCls, "TurnOn:", reinterpret_cast<IMP>(&hooked_ICloud_TurnOn), nullptr);
            SwizzleInstanceMethod(g_icloudCls, "IsInitialising", reinterpret_cast<IMP>(&hooked_ReturnNO), nullptr);
            SwizzleInstanceMethod(g_icloudCls, "IsAvailable", reinterpret_cast<IMP>(&hooked_ReturnNO), nullptr);
            SwizzleInstanceMethod(g_icloudCls, "IsOn", reinterpret_cast<IMP>(&hooked_ReturnNO), nullptr);
            trace.Log("Compat", "Hooked ICloudProtocol (MRC + TurnOn:BOOL safe)");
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

        g_appleCls = objc_getClass("AppleProtocol");
        if (g_appleCls != Nil) {
            SwizzleInstanceMethod(g_appleCls, "BootLogin:", reinterpret_cast<IMP>(&hooked_Apple_BootLogin), nullptr);
            SwizzleInstanceMethod(g_appleCls, "LoggingIn", reinterpret_cast<IMP>(&hooked_ReturnNO), nullptr);
        }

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

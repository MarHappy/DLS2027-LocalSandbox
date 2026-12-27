// SandboxEntitlementsCompat.mm
// Non-Jailbroken Re-Signed IPA Sideload Entitlement Compatibility Layer.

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

// ==================== Ivar Helpers ====================

inline void SetBoolIvar(id obj, Class cls, const char* ivarName, BOOL value) {
    if (!obj || !cls || !ivarName) return;
    Ivar ivar = class_getInstanceVariable(cls, ivarName);
    if (!ivar) return;
    ptrdiff_t offset = ivar_getOffset(ivar);
    uint8_t* ptr = reinterpret_cast<uint8_t*>((__bridge void*)obj) + offset;
    *ptr = value ? 1 : 0;
}

inline std::string DescribeTags(NSSet<NSString*>* tags) {
    if (!tags || tags.count == 0) return "(none)";
    NSArray<NSString*>* arr = [tags allObjects];
    NSString* joined = [arr componentsJoinedByString:@","];
    return joined ? std::string(joined.UTF8String) : "(none)";
}

// ==================== 1. Keychain C-Layer & ObjC Compat ====================

OSStatus (*orig_SecItemCopyMatching)(CFDictionaryRef, CFTypeRef*) = nullptr;
OSStatus (*orig_SecItemAdd)(CFDictionaryRef, CFTypeRef*) = nullptr;
OSStatus (*orig_SecItemUpdate)(CFDictionaryRef, CFDictionaryRef) = nullptr;
OSStatus (*orig_SecItemDelete)(CFDictionaryRef) = nullptr;

inline CFMutableDictionaryRef CopyDictStrippingAccessGroup(CFDictionaryRef src, const char* apiName) {
    if (src == nullptr || !CFDictionaryContainsKey(src, kSecAttrAccessGroup)) {
        return nullptr;
    }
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
    OSStatus st = orig_SecItemCopyMatching
                      ? orig_SecItemCopyMatching(clean ? clean : query, result)
                      : errSecUnimplemented;
    if (clean != nullptr) CFRelease(clean);
    return st;
}

OSStatus hook_SecItemAdd(CFDictionaryRef attributes, CFTypeRef* result) {
    CFMutableDictionaryRef clean = CopyDictStrippingAccessGroup(attributes, "SecItemAdd");
    OSStatus st = orig_SecItemAdd
                      ? orig_SecItemAdd(clean ? clean : attributes, result)
                      : errSecUnimplemented;
    if (clean != nullptr) CFRelease(clean);
    return st;
}

OSStatus hook_SecItemUpdate(CFDictionaryRef query, CFDictionaryRef attributesToUpdate) {
    CFMutableDictionaryRef cleanQuery = CopyDictStrippingAccessGroup(query, "SecItemUpdate(query)");
    CFMutableDictionaryRef cleanAttrs = CopyDictStrippingAccessGroup(attributesToUpdate, "SecItemUpdate(attrs)");
    OSStatus st = orig_SecItemUpdate
                      ? orig_SecItemUpdate(cleanQuery ? cleanQuery : query,
                                           cleanAttrs ? cleanAttrs : attributesToUpdate)
                      : errSecUnimplemented;
    if (cleanQuery != nullptr) CFRelease(cleanQuery);
    if (cleanAttrs != nullptr) CFRelease(cleanAttrs);
    return st;
}

OSStatus hook_SecItemDelete(CFDictionaryRef query) {
    CFMutableDictionaryRef clean = CopyDictStrippingAccessGroup(query, "SecItemDelete");
    OSStatus st = orig_SecItemDelete
                      ? orig_SecItemDelete(clean ? clean : query)
                      : errSecUnimplemented;
    if (clean != nullptr) CFRelease(clean);
    return st;
}

typedef void* (*RawInit0IMP)(void*, SEL);
typedef void* (*RawInit2IMP)(void*, SEL, void*, void*);

Class g_keychainCls = Nil;
IMP g_orig_Keychain_initWithService_withGroup = nullptr;

static id __attribute__((ns_returns_retained))
hooked_Keychain_initWithService_withGroup(__attribute__((ns_consumed)) id selfObj,
                                          SEL _cmd,
                                          id service,
                                          id group) {
    if (group != nil) {
        sandbox::server::BootTraceLogger::Instance().Log(
            "Keychain", "initWithService:withGroup: forced group=nil to bypass -34018");
    }
    if (g_orig_Keychain_initWithService_withGroup != nullptr) {
        void* rawSelf = (__bridge_retained void*)selfObj;
        void* rawRes = ((RawInit2IMP)g_orig_Keychain_initWithService_withGroup)(
            rawSelf, _cmd, (__bridge void*)service, nullptr);
        id res = (__bridge_transfer id)rawRes;
        if (res != nil && g_keychainCls != Nil) {
            Ivar grpIvar = class_getInstanceVariable(g_keychainCls, "m_pGroup");
            if (grpIvar != nullptr) {
                object_setIvar(res, grpIvar, nil);
            }
        }
        return res;
    }
    return selfObj;
}

// ==================== 2. ICloudProtocol Offline Bypass ====================

Class g_icloudCls = Nil;

static id __attribute__((ns_returns_retained))
hooked_ICloud_init_subscriptionRecord(__attribute__((ns_consumed)) id selfObj,
                                      SEL _cmd,
                                      id arg0,
                                      id subscriptionRecord) {
    Class superCls = (g_icloudCls != Nil) ? class_getSuperclass(g_icloudCls) : [NSObject class];
    if (superCls == Nil) superCls = [NSObject class];
    IMP superInit = class_getMethodImplementation(superCls, @selector(init));

    id res = selfObj;
    if (superInit != nullptr) {
        void* rawSelf = (__bridge_retained void*)selfObj;
        void* rawRes = ((RawInit0IMP)superInit)(rawSelf, @selector(init));
        res = (__bridge_transfer id)rawRes;
    }
    if (res != nil && g_icloudCls != Nil) {
        SetBoolIvar(res, g_icloudCls, "m_bIsOn", NO);
        SetBoolIvar(res, g_icloudCls, "m_bInitialising", NO);
    }
    sandbox::server::BootTraceLogger::Instance().Log(
        "ICloudProtocol", "init:subscriptionRecord: bypassed CKContainer, m_bIsOn=NO m_bInitialising=NO");
    return res;
}

static void hooked_ICloud_void_arg1(id selfObj, SEL _cmd, __unused id arg0) {
    if (selfObj != nil && g_icloudCls != Nil) {
        SetBoolIvar(selfObj, g_icloudCls, "m_bIsOn", NO);
        SetBoolIvar(selfObj, g_icloudCls, "m_bInitialising", NO);
    }
    const char* selName = sel_getName(_cmd);
    sandbox::server::BootTraceLogger::Instance().Log(
        "ICloudProtocol", std::string(selName ? selName : "action") + " bypassed (m_bIsOn=NO)");
}

static BOOL hooked_ICloud_returnNO(__unused id selfObj, __unused SEL _cmd) {
    return NO;
}

// ==================== 3. User Age Range Gate Instant Pass ====================

static void hooked_GetUserAge(__unused id selfObj,
                              __unused SEL _cmd,
                              __unused UIViewController* vc,
                              void (^successCB)(NSInteger, NSInteger),
                              __unused void (^failCB)(NSInteger),
                              __unused void (^blockCB)(void),
                              void (^completionHandler)(void)) {
    sandbox::server::BootTraceLogger::Instance().Log(
        "UserAge", "GetUserAgeWithViewController: bypassed DeclaredAgeRange -> adult range (21, 99)");
    void (^successCopy)(NSInteger, NSInteger) = [successCB copy];
    void (^compCopy)(void) = [completionHandler copy];
    dispatch_async(dispatch_get_main_queue(), ^{
        if (successCopy != nil) {
            successCopy(21, 99);
        }
        if (compCopy != nil) {
            compCopy();
        }
    });
}

// ==================== 4. AppleProtocol Silent BootLogin Bypass ====================

Class g_appleCls = Nil;

static void hooked_Apple_BootLogin(id selfObj, __unused SEL _cmd, __unused id arg0) {
    if (selfObj != nil && g_appleCls != Nil) {
        SetBoolIvar(selfObj, g_appleCls, "m_bLoggingIn", NO);
        SetBoolIvar(selfObj, g_appleCls, "m_bLoggedIn", NO);
    }
    sandbox::server::BootTraceLogger::Instance().Log(
        "AppleProtocol", "BootLogin: bypassed SignInWithApple, m_bLoggingIn=NO m_bLoggedIn=NO");
}

static BOOL hooked_Apple_LoggingIn(__unused id selfObj, __unused SEL _cmd) {
    return NO;
}

// ==================== 5. GameCenterProtocol & GKLocalPlayer Watchdog ====================

Class g_gameCenterCls = Nil;
IMP g_orig_GameCenter_init = nullptr;
std::mutex g_gcMutex;
__weak id g_activeGameCenterInstance = nil;

static id __attribute__((ns_returns_retained))
hooked_GameCenter_init(__attribute__((ns_consumed)) id selfObj, SEL _cmd) {
    id res = selfObj;
    if (g_orig_GameCenter_init != nullptr) {
        void* rawSelf = (__bridge_retained void*)selfObj;
        void* rawRes = ((RawInit0IMP)g_orig_GameCenter_init)(rawSelf, _cmd);
        res = (__bridge_transfer id)rawRes;
    }
    if (res != nil && g_gameCenterCls != Nil) {
        SetBoolIvar(res, g_gameCenterCls, "m_bSigningIn", NO);
        std::lock_guard<std::mutex> lk(g_gcMutex);
        g_activeGameCenterInstance = res;
    }
    sandbox::server::BootTraceLogger::Instance().Log(
        "GameCenter", "GameCenterProtocol init completed with m_bSigningIn=NO");
    return res;
}

static BOOL hooked_GameCenter_SigningIn(__unused id selfObj, __unused SEL _cmd) {
    return NO;
}

typedef void (*GKSetAuthHandlerIMP)(id, SEL, void (^)(UIViewController*, NSError*));
GKSetAuthHandlerIMP g_orig_GKLocalPlayer_setAuthenticateHandler = nullptr;

static void hooked_GKLocalPlayer_setAuthenticateHandler(id selfObj,
                                                        SEL _cmd,
                                                        void (^handler)(UIViewController*, NSError*)) {
    if (handler == nil) {
        if (g_orig_GKLocalPlayer_setAuthenticateHandler != nullptr) {
            g_orig_GKLocalPlayer_setAuthenticateHandler(selfObj, _cmd, nil);
        }
        return;
    }

    sandbox::server::BootTraceLogger::Instance().Log(
        "GameCenter", "GKLocalPlayer setAuthenticateHandler: wrapped with 1.0s sideload watchdog");

    void (^origHandler)(UIViewController*, NSError*) = [handler copy];
    __block BOOL finished = NO;
    NSLock* onceLock = [[NSLock alloc] init];

    void (^safeWrapper)(UIViewController*, NSError*) = ^(UIViewController* vc, NSError* err) {
        BOOL shouldInvoke = NO;
        [onceLock lock];
        if (!finished) {
            finished = YES;
            shouldInvoke = YES;
        }
        [onceLock unlock];
        if (!shouldInvoke) return;

        if (vc != nil || err != nil) {
            // In sideloaded packages, do not present Game Center login UI or stall boot
            id gcInst = nil;
            {
                std::lock_guard<std::mutex> lk(g_gcMutex);
                gcInst = g_activeGameCenterInstance;
            }
            if (gcInst != nil && g_gameCenterCls != Nil) {
                SetBoolIvar(gcInst, g_gameCenterCls, "m_bSigningIn", NO);
            }
        }
        if (origHandler != nil) {
            origHandler(nil, err);
        }
    };

    if (g_orig_GKLocalPlayer_setAuthenticateHandler != nullptr) {
        g_orig_GKLocalPlayer_setAuthenticateHandler(selfObj, _cmd, safeWrapper);
    }

    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.0 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{
        BOOL timedOut = NO;
        [onceLock lock];
        if (!finished) {
            finished = YES;
            timedOut = YES;
        }
        [onceLock unlock];
        if (!timedOut) return;

        id gcInst = nil;
        {
            std::lock_guard<std::mutex> lk(g_gcMutex);
            gcInst = g_activeGameCenterInstance;
        }
        if (gcInst != nil && g_gameCenterCls != Nil) {
            SetBoolIvar(gcInst, g_gameCenterCls, "m_bSigningIn", NO);
        }
        sandbox::server::BootTraceLogger::Instance().Log(
            "GameCenter", "1.0s watchdog triggered: forced m_bSigningIn=NO guest fallback");
        if (origHandler != nil) {
            NSError* guestErr = [NSError errorWithDomain:@"GKErrorDomain"
                                                    code:6
                                                userInfo:@{NSLocalizedDescriptionKey: @"GameCenter unavailable in AdHoc sandbox"}];
            origHandler(nil, guestErr);
        }
    });
}

// ==================== 6. NSBundleResourceRequest (ODR) Fast Fallback ====================

static void hooked_ODR_conditionallyBegin(NSBundleResourceRequest* selfObj,
                                          __unused SEL _cmd,
                                          void (^completionHandler)(BOOL resourcesAvailable)) {
    std::string tagDesc = DescribeTags(selfObj.tags);
    sandbox::server::BootTraceLogger::Instance().Log(
        "ODR", "conditionallyBeginAccessingResources tags=[" + tagDesc + "] -> NO");
    void (^cbCopy)(BOOL) = [completionHandler copy];
    dispatch_async(dispatch_get_main_queue(), ^{
        if (cbCopy != nil) {
            cbCopy(NO);
        }
    });
}

static void hooked_ODR_beginAccessing(NSBundleResourceRequest* selfObj,
                                      __unused SEL _cmd,
                                      void (^completionHandler)(NSError* _Nullable error)) {
    std::string tagDesc = DescribeTags(selfObj.tags);
    sandbox::server::BootTraceLogger::Instance().Log(
        "ODR", "beginAccessingResources tags=[" + tagDesc + "] -> code 4994 fallback to AllowAWS");
    void (^cbCopy)(NSError*) = [completionHandler copy];
    dispatch_async(dispatch_get_main_queue(), ^{
        if (cbCopy != nil) {
            NSError* err = [NSError errorWithDomain:NSCocoaErrorDomain
                                               code:4994
                                           userInfo:@{NSLocalizedDescriptionKey: @"ODR unavailable in AdHoc sandbox, fallback to AWS CDN"}];
            cbCopy(err);
        }
    });
}

// ==================== Runtime Swizzle Helper ====================

inline void SwizzleInstanceMethod(Class cls, const char* selName, IMP newImp, IMP* outOrig) {
    if (cls == Nil || selName == nullptr || newImp == nullptr) return;
    SEL sel = sel_registerName(selName);
    Method m = class_getInstanceMethod(cls, sel);
    if (m == nullptr) return;
    IMP prev = method_setImplementation(m, newImp);
    if (outOrig != nullptr) *outOrig = prev;
}

inline void SwizzleClassMethod(Class cls, const char* selName, IMP newImp, IMP* outOrig) {
    if (cls == Nil || selName == nullptr || newImp == nullptr) return;
    SEL sel = sel_registerName(selName);
    Method m = class_getClassMethod(cls, sel);
    if (m == nullptr) return;
    IMP prev = method_setImplementation(m, newImp);
    if (outOrig != nullptr) *outOrig = prev;
}

} // namespace

void InstallSandboxEntitlementsCompatHooks(void) {
    auto& trace = sandbox::server::BootTraceLogger::Instance();

    // 1. Keychain C-level Mach-O GOT rebinding + ObjC Keychain class
    sandbox::hook::InstallRebindings({
        {"SecItemCopyMatching", reinterpret_cast<void*>(&hook_SecItemCopyMatching), reinterpret_cast<void**>(&orig_SecItemCopyMatching)},
        {"SecItemAdd", reinterpret_cast<void*>(&hook_SecItemAdd), reinterpret_cast<void**>(&orig_SecItemAdd)},
        {"SecItemUpdate", reinterpret_cast<void*>(&hook_SecItemUpdate), reinterpret_cast<void**>(&orig_SecItemUpdate)},
        {"SecItemDelete", reinterpret_cast<void*>(&hook_SecItemDelete), reinterpret_cast<void**>(&orig_SecItemDelete)}
    });

    g_keychainCls = objc_getClass("Keychain");
    if (g_keychainCls != Nil) {
        SwizzleInstanceMethod(g_keychainCls, "initWithService:withGroup:",
                              reinterpret_cast<IMP>(&hooked_Keychain_initWithService_withGroup),
                              &g_orig_Keychain_initWithService_withGroup);
        trace.Log("Compat", "Hooked Keychain + SecItem* AccessGroup sanitizer");
    } else {
        trace.Log("Compat", "Hooked SecItem* AccessGroup sanitizer (ObjC Keychain class absent)");
    }

    // 2. ICloudProtocol
    g_icloudCls = objc_getClass("ICloudProtocol");
    if (g_icloudCls != Nil) {
        SwizzleInstanceMethod(g_icloudCls, "init:subscriptionRecord:",
                              reinterpret_cast<IMP>(&hooked_ICloud_init_subscriptionRecord), nullptr);
        SwizzleInstanceMethod(g_icloudCls, "CloudAvailabilityCheck:",
                              reinterpret_cast<IMP>(&hooked_ICloud_void_arg1), nullptr);
        SwizzleInstanceMethod(g_icloudCls, "CloudAvailabilityNotificationCheck:",
                              reinterpret_cast<IMP>(&hooked_ICloud_void_arg1), nullptr);
        SwizzleInstanceMethod(g_icloudCls, "TurnOn:",
                              reinterpret_cast<IMP>(&hooked_ICloud_void_arg1), nullptr);
        SwizzleInstanceMethod(g_icloudCls, "IsInitialising",
                              reinterpret_cast<IMP>(&hooked_ICloud_returnNO), nullptr);
        SwizzleInstanceMethod(g_icloudCls, "IsAvailable",
                              reinterpret_cast<IMP>(&hooked_ICloud_returnNO), nullptr);
        SwizzleInstanceMethod(g_icloudCls, "IsOn",
                              reinterpret_cast<IMP>(&hooked_ICloud_returnNO), nullptr);
        trace.Log("Compat", "Hooked ICloudProtocol offline bypass");
    }

    // 3. User Age Range Gate (Swift + ObjC)
    const char* ageSel = "GetUserAgeWithViewController:successCB:failCB:blockCB:completionHandler:";
    Class ageSwiftCls = objc_getClass("_TtC7FTTCore23CFTTIPhoneUserAge_Swift");
    if (ageSwiftCls != Nil) {
        SwizzleInstanceMethod(ageSwiftCls, ageSel, reinterpret_cast<IMP>(&hooked_GetUserAge), nullptr);
        SwizzleClassMethod(ageSwiftCls, ageSel, reinterpret_cast<IMP>(&hooked_GetUserAge), nullptr);
        trace.Log("Compat", "Hooked _TtC7FTTCore23CFTTIPhoneUserAge_Swift age gate");
    }
    Class ageObjcCls = objc_getClass("FTTUserAge");
    if (ageObjcCls != Nil) {
        SwizzleInstanceMethod(ageObjcCls, ageSel, reinterpret_cast<IMP>(&hooked_GetUserAge), nullptr);
        SwizzleClassMethod(ageObjcCls, ageSel, reinterpret_cast<IMP>(&hooked_GetUserAge), nullptr);
        trace.Log("Compat", "Hooked FTTUserAge age gate");
    }

    // 4. AppleProtocol
    g_appleCls = objc_getClass("AppleProtocol");
    if (g_appleCls != Nil) {
        SwizzleInstanceMethod(g_appleCls, "BootLogin:",
                              reinterpret_cast<IMP>(&hooked_Apple_BootLogin), nullptr);
        SwizzleInstanceMethod(g_appleCls, "LoggingIn",
                              reinterpret_cast<IMP>(&hooked_Apple_LoggingIn), nullptr);
        trace.Log("Compat", "Hooked AppleProtocol BootLogin:");
    }

    // 5. GameCenterProtocol & GKLocalPlayer
    g_gameCenterCls = objc_getClass("GameCenterProtocol");
    if (g_gameCenterCls != Nil) {
        SwizzleInstanceMethod(g_gameCenterCls, "init",
                              reinterpret_cast<IMP>(&hooked_GameCenter_init), &g_orig_GameCenter_init);
        SwizzleInstanceMethod(g_gameCenterCls, "SigningIn",
                              reinterpret_cast<IMP>(&hooked_GameCenter_SigningIn), nullptr);
        trace.Log("Compat", "Hooked GameCenterProtocol");
    }
    Class gkCls = objc_getClass("GKLocalPlayer");
    if (gkCls != Nil) {
        IMP prevGK = nullptr;
        SwizzleInstanceMethod(gkCls, "setAuthenticateHandler:",
                              reinterpret_cast<IMP>(&hooked_GKLocalPlayer_setAuthenticateHandler), &prevGK);
        g_orig_GKLocalPlayer_setAuthenticateHandler = reinterpret_cast<GKSetAuthHandlerIMP>(prevGK);
        trace.Log("Compat", "Hooked GKLocalPlayer setAuthenticateHandler:");
    }

    // 6. NSBundleResourceRequest (ODR)
    Class odrCls = [NSBundleResourceRequest class];
    SwizzleInstanceMethod(odrCls, "conditionallyBeginAccessingResourcesWithCompletionHandler:",
                          reinterpret_cast<IMP>(&hooked_ODR_conditionallyBegin), nullptr);
    SwizzleInstanceMethod(odrCls, "beginAccessingResourcesWithCompletionHandler:",
                          reinterpret_cast<IMP>(&hooked_ODR_beginAccessing), nullptr);
    trace.Log("Compat", "Hooked NSBundleResourceRequest ODR -> immediate AWS CDN fallback");
}

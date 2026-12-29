// FCMobileCompatAndUnlock.mm
// Non-Jailbroken Sideload Compatibility (LCSign / iOS 15..26),
// Native Engine 30/60/120 FPS + Ultra Spec Unlock, and Runtime Ad Blocker.

#import "FCMobileCompatAndUnlock.h"
#import "FCMobileCoreEngine.hpp"
#import "MachORebind.hpp"

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <QuartzCore/QuartzCore.h>
#import <Security/Security.h>
#import <dlfcn.h>
#import <mach-o/dyld.h>
#import <mach-o/loader.h>
#import <objc/message.h>
#import <objc/runtime.h>

#include <algorithm>
#include <atomic>
#include <cstring>
#include <memory>
#include <unordered_set>

namespace fcmobile::compat {

namespace {

std::atomic<int>  g_active_target_fps{120};
std::atomic<bool> g_active_ultra_unlock{true};
std::atomic<bool> g_stage2_installed{false};

// ============================================================================
// 0. Main Executable Slide & Instruction Fingerprint Verification
// ============================================================================
intptr_t ResolveMainExecutableSlideInternal() {
    static std::atomic<intptr_t> s_cached_slide{INTPTR_MIN};
    intptr_t cached = s_cached_slide.load();
    if (cached != INTPTR_MIN) return cached;

    const uint32_t count = _dyld_image_count();
    for (uint32_t i = 0; i < count; ++i) {
        const struct mach_header* mh = _dyld_get_image_header(i);
        if (mh != nullptr && mh->magic == MH_MAGIC_64 && mh->filetype == MH_EXECUTE) {
            const intptr_t slide = _dyld_get_image_vmaddr_slide(i);
            s_cached_slide.store(slide);
            return slide;
        }
    }
    return 0;
}

FCMobileHookControlBlock* GetControlBlockPtr() {
    const intptr_t slide = ResolveMainExecutableSlideInternal();
    const uint32_t count = _dyld_image_count();
    for (uint32_t i = 0; i < count; ++i) {
        const struct mach_header* mh = _dyld_get_image_header(i);
        if (mh != nullptr && mh->magic == MH_MAGIC_64 && mh->filetype == MH_EXECUTE) {
            const auto* mh64 = reinterpret_cast<const struct mach_header_64*>(mh);
            uintptr_t cmd_ptr = reinterpret_cast<uintptr_t>(mh64) + sizeof(struct mach_header_64);
            for (uint32_t c = 0; c < mh64->ncmds; ++c) {
                const auto* lc = reinterpret_cast<const struct load_command*>(cmd_ptr);
                if (lc->cmd == LC_SEGMENT_64) {
                    const auto* seg = reinterpret_cast<const struct segment_command_64*>(lc);
                    if (std::strcmp(seg->segname, SEG_DATA) == 0) {
                        const uintptr_t seg_start = static_cast<uintptr_t>(slide) + seg->vmaddr;
                        const uintptr_t seg_end = seg_start + seg->vmsize;
                        const uintptr_t target = static_cast<uintptr_t>(slide) + offsets::kDataHookControlBlockVa;
                        if (target >= seg_start && target + sizeof(FCMobileHookControlBlock) <= seg_end) {
                            return reinterpret_cast<FCMobileHookControlBlock*>(target);
                        }
                    }
                }
                cmd_ptr += lc->cmdsize;
            }
            break;
        }
    }
    return nullptr;
}

// ============================================================================
// 1. Keychain kSecAttrAccessGroup Stripper (Fixes LCSign -34018 Error)
// ============================================================================
using SecItemCopyMatchingFn = OSStatus (*)(CFDictionaryRef, CFTypeRef*);
using SecItemAddFn          = OSStatus (*)(CFDictionaryRef, CFTypeRef*);
using SecItemUpdateFn       = OSStatus (*)(CFDictionaryRef, CFDictionaryRef);
using SecItemDeleteFn       = OSStatus (*)(CFDictionaryRef);

SecItemCopyMatchingFn g_orig_SecItemCopyMatching = nullptr;
SecItemAddFn          g_orig_SecItemAdd          = nullptr;
SecItemUpdateFn       g_orig_SecItemUpdate       = nullptr;
SecItemDeleteFn       g_orig_SecItemDelete       = nullptr;

CFDictionaryRef CopyDictionaryWithoutAccessGroup(CFDictionaryRef dict) {
    if (dict == nullptr || !CFDictionaryContainsKey(dict, kSecAttrAccessGroup)) {
        return nullptr;
    }
    CFMutableDictionaryRef copy = CFDictionaryCreateMutableCopy(kCFAllocatorDefault, 0, dict);
    if (copy != nullptr) {
        CFDictionaryRemoveValue(copy, kSecAttrAccessGroup);
    }
    return copy;
}

OSStatus Hook_SecItemCopyMatching(CFDictionaryRef query, CFTypeRef* result) {
    auto fn = g_orig_SecItemCopyMatching
        ? g_orig_SecItemCopyMatching
        : reinterpret_cast<SecItemCopyMatchingFn>(dlsym(RTLD_NEXT, "SecItemCopyMatching"));
    if (!fn) return errSecUnimplemented;
    CFDictionaryRef clean = CopyDictionaryWithoutAccessGroup(query);
    OSStatus st = fn(clean ? clean : query, result);
    if (clean) CFRelease(clean);
    return st;
}

OSStatus Hook_SecItemAdd(CFDictionaryRef attributes, CFTypeRef* result) {
    auto fn = g_orig_SecItemAdd
        ? g_orig_SecItemAdd
        : reinterpret_cast<SecItemAddFn>(dlsym(RTLD_NEXT, "SecItemAdd"));
    if (!fn) return errSecUnimplemented;
    CFDictionaryRef clean = CopyDictionaryWithoutAccessGroup(attributes);
    OSStatus st = fn(clean ? clean : attributes, result);
    if (clean) CFRelease(clean);
    return st;
}

OSStatus Hook_SecItemUpdate(CFDictionaryRef query, CFDictionaryRef attributesToUpdate) {
    auto fn = g_orig_SecItemUpdate
        ? g_orig_SecItemUpdate
        : reinterpret_cast<SecItemUpdateFn>(dlsym(RTLD_NEXT, "SecItemUpdate"));
    if (!fn) return errSecUnimplemented;
    CFDictionaryRef clean_q = CopyDictionaryWithoutAccessGroup(query);
    CFDictionaryRef clean_a = CopyDictionaryWithoutAccessGroup(attributesToUpdate);
    OSStatus st = fn(clean_q ? clean_q : query, clean_a ? clean_a : attributesToUpdate);
    if (clean_q) CFRelease(clean_q);
    if (clean_a) CFRelease(clean_a);
    return st;
}

OSStatus Hook_SecItemDelete(CFDictionaryRef query) {
    auto fn = g_orig_SecItemDelete
        ? g_orig_SecItemDelete
        : reinterpret_cast<SecItemDeleteFn>(dlsym(RTLD_NEXT, "SecItemDelete"));
    if (!fn) return errSecUnimplemented;
    CFDictionaryRef clean = CopyDictionaryWithoutAccessGroup(query);
    OSStatus st = fn(clean ? clean : query);
    if (clean) CFRelease(clean);
    return st;
}

// ============================================================================
// 1B. Vietnam / Garena Region-Lock Bypass (NSLocale + CTCarrier + SKStorefront)
// ============================================================================
bool IsVietnamRegionString(NSString* val) {
    if (!val || ![val isKindOfClass:[NSString class]] || val.length == 0) return false;
    NSString* upper = [val uppercaseString];
    return [upper isEqualToString:@"VN"] ||
           [upper isEqualToString:@"VNM"] ||
           [upper isEqualToString:@"452"];
}

void SwizzleLocaleClusterClass(Class cls, std::unordered_set<Method>& patched_methods) {
    if (!cls) return;

    // 1. -[NSLocale objectForKey:]
    if (Method m = class_getInstanceMethod(cls, @selector(objectForKey:))) {
        if (patched_methods.insert(m).second) {
            using ObjForKeyFn = id (*)(id, SEL, id);
            ObjForKeyFn origFn = reinterpret_cast<ObjForKeyFn>(method_getImplementation(m));
            IMP newImp = imp_implementationWithBlock(^id(id _self, id key) {
                id origVal = origFn ? origFn(_self, @selector(objectForKey:), key) : nil;
                if ([key isKindOfClass:[NSString class]]) {
                    if ([(NSString*)key isEqualToString:NSLocaleCountryCode] &&
                        IsVietnamRegionString(origVal)) {
                        return @"SG";
                    }
                    if ([(NSString*)key isEqualToString:NSLocaleIdentifier] &&
                        [origVal isKindOfClass:[NSString class]] &&
                        ([(NSString*)origVal hasSuffix:@"_VN"] || [(NSString*)origVal hasSuffix:@"-VN"])) {
                        return @"en_SG";
                    }
                }
                return origVal;
            });
            method_setImplementation(m, newImp);
        }
    }

    // 2. -[NSLocale countryCode] & -[NSLocale regionCode]
    for (NSString* selName in @[ @"countryCode", @"regionCode" ]) {
        SEL sel = NSSelectorFromString(selName);
        if (Method m = class_getInstanceMethod(cls, sel)) {
            if (patched_methods.insert(m).second) {
                using StrGetterFn = NSString* (*)(id, SEL);
                StrGetterFn origFn = reinterpret_cast<StrGetterFn>(method_getImplementation(m));
                IMP newImp = imp_implementationWithBlock(^NSString*(id _self) {
                    NSString* origVal = origFn ? origFn(_self, sel) : nil;
                    if (IsVietnamRegionString(origVal)) {
                        return @"SG";
                    }
                    return origVal;
                });
                method_setImplementation(m, newImp);
            }
        }
    }

    // 3. -[NSLocale localeIdentifier]
    if (Method m = class_getInstanceMethod(cls, @selector(localeIdentifier))) {
        if (patched_methods.insert(m).second) {
            using StrGetterFn = NSString* (*)(id, SEL);
            StrGetterFn origFn = reinterpret_cast<StrGetterFn>(method_getImplementation(m));
            IMP newImp = imp_implementationWithBlock(^NSString*(id _self) {
                NSString* origVal = origFn ? origFn(_self, @selector(localeIdentifier)) : nil;
                if ([origVal isKindOfClass:[NSString class]] &&
                    ([origVal hasSuffix:@"_VN"] || [origVal hasSuffix:@"-VN"] ||
                     [origVal isEqualToString:@"vi"])) {
                    return @"en_SG";
                }
                return origVal;
            });
            method_setImplementation(m, newImp);
        }
    }
}

void InstallRegionLockBypassHooks() {
    if (!CaptureStorageEngine::Instance().GetConfig().bypass_region_lock) return;

    static std::atomic<bool> s_region_hooked{false};
    if (s_region_hooked.exchange(true)) return;

    std::unordered_set<Method> patched_methods;
    SwizzleLocaleClusterClass([NSLocale class], patched_methods);
    if (NSLocale* cur = [NSLocale currentLocale]) {
        SwizzleLocaleClusterClass(object_getClass(cur), patched_methods);
    }
    if (NSLocale* sys = [NSLocale systemLocale]) {
        SwizzleLocaleClusterClass(object_getClass(sys), patched_methods);
    }
    if (NSLocale* autoLoc = [NSLocale autoupdatingCurrentLocale]) {
        SwizzleLocaleClusterClass(object_getClass(autoLoc), patched_methods);
    }

    // +[NSLocale preferredLanguages]: replace vi-VN / en-VN country suffix with en-SG
    if (Method m = class_getClassMethod([NSLocale class], @selector(preferredLanguages))) {
        using PrefLangsFn = NSArray<NSString*>* (*)(id, SEL);
        PrefLangsFn origFn = reinterpret_cast<PrefLangsFn>(method_getImplementation(m));
        IMP newImp = imp_implementationWithBlock(^NSArray<NSString*>*(id _self) {
            NSArray<NSString*>* orig = origFn ? origFn(_self, @selector(preferredLanguages)) : @[ @"en-SG" ];
            NSMutableArray<NSString*>* out = [NSMutableArray arrayWithCapacity:orig.count + 1];
            for (NSString* lang in orig) {
                NSString* upper = [lang uppercaseString];
                if ([upper hasSuffix:@"-VN"] || [upper hasSuffix:@"_VN"] || [upper isEqualToString:@"VI"]) {
                    [out addObject:@"en-SG"];
                } else {
                    [out addObject:lang];
                }
            }
            return out.count > 0 ? out : @[ @"en-SG" ];
        });
        method_setImplementation(m, newImp);
    }

    // CoreTelephony CTCarrier (Vietnam SIM MCC 452 / ISO "vn" -> "525" / "sg")
    if (Class carrierCls = NSClassFromString(@"CTCarrier")) {
        if (Method m = class_getInstanceMethod(carrierCls, NSSelectorFromString(@"isoCountryCode"))) {
            using StrGetterFn = NSString* (*)(id, SEL);
            StrGetterFn origFn = reinterpret_cast<StrGetterFn>(method_getImplementation(m));
            method_setImplementation(m, imp_implementationWithBlock(^NSString*(id _self) {
                NSString* v = origFn ? origFn(_self, NSSelectorFromString(@"isoCountryCode")) : nil;
                return IsVietnamRegionString(v) ? @"sg" : v;
            }));
        }
        if (Method m = class_getInstanceMethod(carrierCls, NSSelectorFromString(@"mobileCountryCode"))) {
            using StrGetterFn = NSString* (*)(id, SEL);
            StrGetterFn origFn = reinterpret_cast<StrGetterFn>(method_getImplementation(m));
            method_setImplementation(m, imp_implementationWithBlock(^NSString*(id _self) {
                NSString* v = origFn ? origFn(_self, NSSelectorFromString(@"mobileCountryCode")) : nil;
                return IsVietnamRegionString(v) ? @"525" : v;
            }));
        }
    }

    // StoreKit SKStorefront (Vietnam App Store "VNM" -> "SGP")
    if (Class sfCls = NSClassFromString(@"SKStorefront")) {
        if (Method m = class_getInstanceMethod(sfCls, NSSelectorFromString(@"countryCode"))) {
            using StrGetterFn = NSString* (*)(id, SEL);
            StrGetterFn origFn = reinterpret_cast<StrGetterFn>(method_getImplementation(m));
            method_setImplementation(m, imp_implementationWithBlock(^NSString*(id _self) {
                NSString* v = origFn ? origFn(_self, NSSelectorFromString(@"countryCode")) : nil;
                return IsVietnamRegionString(v) ? @"SGP" : v;
            }));
        }
    }

    BootTraceLogger::Instance().Log(
        "RegionBypass", "Spoofed NSLocale/CTCarrier/SKStorefront VN/VNM/452 -> SG/SGP/525");
}

// ============================================================================
// 2. iOS 26 DeclaredAgeRange Entitlement Bypass (_TtC18glucentralservices11SwiftHelper)
// ============================================================================
typedef void (^FCMAgeRangeCompletionBlock)(BOOL hasAge,
                                           NSInteger lowerBound,
                                           NSInteger upperBound,
                                           NSInteger status,
                                           id statusStr,
                                           NSError* error);

void InstallDeclaredAgeRangeBypass() {
    Class swiftHelperCls = objc_getClass("_TtC18glucentralservices11SwiftHelper");
    if (!swiftHelperCls) {
        BootTraceLogger::Instance().Log("Compat", "SwiftHelper class not present (skipped AgeRange hook)");
        return;
    }

    SEL ageSel = NSSelectorFromString(
        @"requestAgeRangeWithUnderAgeLimit:teenLimit:appHasSignificantChanges:"
        @"signifiantAppUpdateMessage:presentingViewController:completion:");

    Method m = class_getInstanceMethod(swiftHelperCls, ageSel);
    bool is_class_method = false;
    if (!m) {
        m = class_getClassMethod(swiftHelperCls, ageSel);
        is_class_method = (m != nullptr);
    }

    if (m != nullptr) {
        IMP newImp = imp_implementationWithBlock(
            ^(id _self,
              NSInteger underAgeLimit,
              NSInteger teenLimit,
              BOOL appHasSignificantChanges,
              id updateMsg,
              id presentingVC,
              FCMAgeRangeCompletionBlock completion) {
                BootTraceLogger::Instance().Log(
                    "Compat", "Bypassed DeclaredAgeRange check -> returning verified 21..99 adult");
                if (completion != nil) {
                    FCMAgeRangeCompletionBlock cbCopy = [completion copy];
                    dispatch_async(dispatch_get_main_queue(), ^{
                        cbCopy(YES, 21, 99, 1, @"", nil);
                    });
                }
            });
        method_setImplementation(m, newImp);
        BootTraceLogger::Instance().Log(
            "Compat",
            std::string("Hooked SwiftHelper DeclaredAgeRange (") +
                (is_class_method ? "class" : "instance") + " method)");
    }
}

// ============================================================================
// 3. Non-Blocking GameCenter Sideload Watchdog (Preserves Guest / FB / LINE)
// ============================================================================
typedef void (*GKSetAuthHandlerFn)(id, SEL, void (^)(UIViewController*, NSError*));
GKSetAuthHandlerFn g_orig_setAuthenticateHandler = nullptr;

void Hook_GKLocalPlayer_setAuthenticateHandler(id self,
                                               SEL _cmd,
                                               void (^handler)(UIViewController*, NSError*)) {
    if (!handler) {
        if (g_orig_setAuthenticateHandler) g_orig_setAuthenticateHandler(self, _cmd, nil);
        return;
    }

    auto invoked = std::make_shared<std::atomic<bool>>(false);
    void (^wrappedHandler)(UIViewController*, NSError*) = ^(UIViewController* vc, NSError* err) {
        if (!invoked->exchange(true)) {
            BootTraceLogger::Instance().Log(
                "GameCenter",
                err ? ("Auth completed with fallback code=" + std::to_string(err.code))
                    : "Auth handler responded normally");
            handler(vc, err);
        }
    };

    if (g_orig_setAuthenticateHandler) {
        g_orig_setAuthenticateHandler(self, _cmd, wrappedHandler);
    }

    // 2.5s watchdog: only fires if missing sideload GameCenter entitlement leaves handler uncalled
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, static_cast<int64_t>(2.5 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{
                       if (!invoked->exchange(true)) {
                           BootTraceLogger::Instance().Log(
                               "GameCenter",
                               "Watchdog 2.5s fired (sideload no-entitlement) -> releasing boot queue");
                           NSError* cancelErr = [NSError errorWithDomain:@"GKErrorDomain"
                                                                    code:2
                                                                userInfo:nil];
                           handler(nil, cancelErr);
                       }
                   });
}

void InstallGameCenterWatchdog() {
    Class gkCls = NSClassFromString(@"GKLocalPlayer");
    if (!gkCls) return;
    SEL sel = NSSelectorFromString(@"setAuthenticateHandler:");
    Method m = class_getInstanceMethod(gkCls, sel);
    if (m && !g_orig_setAuthenticateHandler) {
        g_orig_setAuthenticateHandler =
            reinterpret_cast<GKSetAuthHandlerFn>(method_getImplementation(m));
        method_setImplementation(m, reinterpret_cast<IMP>(&Hook_GKLocalPlayer_setAuthenticateHandler));
        BootTraceLogger::Instance().Log("Compat", "Installed GKLocalPlayer 2.5s non-blocking watchdog");
    }
}

// ============================================================================
// 4. Display Refresh Rate & Frame Pacing Hooks (UIScreen / CADisplayLink / MTKView)
// ============================================================================
typedef NSInteger (*MaxFpsGetterFn)(id, SEL);
typedef void (*SetPrefFpsFn)(id, SEL, NSInteger);
typedef void (*SetFrameRateRangeFn)(id, SEL, CAFrameRateRange);

MaxFpsGetterFn      g_orig_screenMaxFps             = nullptr;
SetPrefFpsFn        g_orig_displayLinkSetPrefFps    = nullptr;
SetFrameRateRangeFn g_orig_displayLinkSetFrameRange = nullptr;
SetPrefFpsFn        g_orig_mtkViewSetPrefFps        = nullptr;

NSInteger Hook_UIScreen_maximumFramesPerSecond(id self, SEL _cmd) {
    const int target = g_active_target_fps.load();
    if (target >= 90) return 120;
    if (target >= 45) {
        const NSInteger native_max = g_orig_screenMaxFps ? g_orig_screenMaxFps(self, _cmd) : 60;
        return std::max<NSInteger>(native_max, 60);
    }
    return g_orig_screenMaxFps ? g_orig_screenMaxFps(self, _cmd) : 60;
}

void Hook_CADisplayLink_setPreferredFramesPerSecond(id self, SEL _cmd, NSInteger fps) {
    const int target = g_active_target_fps.load();
    // Respect explicit pause/0 default unless game tries to cap to 30/60
    NSInteger desired = (target > 0) ? static_cast<NSInteger>(target) : fps;
    if (g_orig_displayLinkSetPrefFps) {
        g_orig_displayLinkSetPrefFps(self, _cmd, desired);
    }
    if (@available(iOS 15.0, *)) {
        if (g_orig_displayLinkSetFrameRange && target > 0) {
            const float f = static_cast<float>(target);
            const float min_f = (target >= 90) ? 60.0f : f;
            g_orig_displayLinkSetFrameRange(
                self, @selector(setPreferredFrameRateRange:), CAFrameRateRangeMake(min_f, f, f));
        }
    }
}

void Hook_CADisplayLink_setPreferredFrameRateRange(id self, SEL _cmd, CAFrameRateRange range) {
    const int target = g_active_target_fps.load();
    if (target > 0 && g_orig_displayLinkSetFrameRange) {
        const float f = static_cast<float>(target);
        const float min_f = (target >= 90) ? 60.0f : f;
        g_orig_displayLinkSetFrameRange(self, _cmd, CAFrameRateRangeMake(min_f, f, f));
        return;
    }
    if (g_orig_displayLinkSetFrameRange) {
        g_orig_displayLinkSetFrameRange(self, _cmd, range);
    }
}

void Hook_MTKView_setPreferredFramesPerSecond(id self, SEL _cmd, NSInteger fps) {
    const int target = g_active_target_fps.load();
    const NSInteger desired = (target > 0) ? static_cast<NSInteger>(target) : fps;
    if (g_orig_mtkViewSetPrefFps) {
        g_orig_mtkViewSetPrefFps(self, _cmd, desired);
    }
}

void InstallDisplayRefreshHooks() {
    if (Method m = class_getInstanceMethod([UIScreen class], @selector(maximumFramesPerSecond))) {
        if (!g_orig_screenMaxFps) {
            g_orig_screenMaxFps = reinterpret_cast<MaxFpsGetterFn>(method_getImplementation(m));
            method_setImplementation(m, reinterpret_cast<IMP>(&Hook_UIScreen_maximumFramesPerSecond));
        }
    }
    if (Method m = class_getInstanceMethod([CADisplayLink class], @selector(setPreferredFramesPerSecond:))) {
        if (!g_orig_displayLinkSetPrefFps) {
            g_orig_displayLinkSetPrefFps = reinterpret_cast<SetPrefFpsFn>(method_getImplementation(m));
            method_setImplementation(m, reinterpret_cast<IMP>(&Hook_CADisplayLink_setPreferredFramesPerSecond));
        }
    }
    if (@available(iOS 15.0, *)) {
        if (Method m = class_getInstanceMethod([CADisplayLink class], @selector(setPreferredFrameRateRange:))) {
            if (!g_orig_displayLinkSetFrameRange) {
                g_orig_displayLinkSetFrameRange =
                    reinterpret_cast<SetFrameRateRangeFn>(method_getImplementation(m));
                method_setImplementation(m, reinterpret_cast<IMP>(&Hook_CADisplayLink_setPreferredFrameRateRange));
            }
        }
    }
    if (Class mtkCls = NSClassFromString(@"MTKView")) {
        SEL sel = @selector(setPreferredFramesPerSecond:);
        if (Method m = class_getInstanceMethod(mtkCls, sel)) {
            if (!g_orig_mtkViewSetPrefFps) {
                g_orig_mtkViewSetPrefFps = reinterpret_cast<SetPrefFpsFn>(method_getImplementation(m));
                method_setImplementation(m, reinterpret_cast<IMP>(&Hook_MTKView_setPreferredFramesPerSecond));
            }
        }
    }
    BootTraceLogger::Instance().Log("FPS", "Installed UIScreen/CADisplayLink/MTKView 120Hz hooks");
}

// ============================================================================
// 5. Runtime Interstitial & Forced Ad Blocker (AppLovin / IronSource / GAD)
// ============================================================================
void SilenceVoidMethod(Class cls, const char* sel_name, bool class_method = false) {
    if (!cls) return;
    SEL sel = sel_registerName(sel_name);
    Method m = class_method ? class_getClassMethod(cls, sel) : class_getInstanceMethod(cls, sel);
    if (!m) return;
    const char* enc = method_getTypeEncoding(m);
    if (!enc || enc[0] != 'v') return; // Only silence void-returning show methods safely
    IMP noop = imp_implementationWithBlock(^(id _self) {
        BootTraceLogger::Instance().Log("AdBlock", std::string("Blocked ad trigger: ") + sel_name);
    });
    method_setImplementation(m, noop);
}

void InstallRuntimeAdBlockers() {
    if (!CaptureStorageEngine::Instance().GetConfig().block_ads) return;

    // AppLovin MAX Interstitial
    if (Class cls = NSClassFromString(@"MAInterstitialAd")) {
        SilenceVoidMethod(cls, "showAd");
        SilenceVoidMethod(cls, "showAdForPlacement:");
        SilenceVoidMethod(cls, "showAdForPlacement:customData:");
        SilenceVoidMethod(cls, "showAdForPlacement:customData:viewController:");
    }
    if (Class cls = NSClassFromString(@"ALInterstitialAd")) {
        SilenceVoidMethod(cls, "show");
        SilenceVoidMethod(cls, "showAd:");
        SilenceVoidMethod(cls, "showOver:placement:andRender:");
    }
    // IronSource Interstitial
    if (Class cls = NSClassFromString(@"IronSource")) {
        SilenceVoidMethod(cls, "showInterstitialWithViewController:", true);
        SilenceVoidMethod(cls, "showInterstitialWithViewController:placement:", true);
    }
    // Google Mobile Ads Interstitial
    if (Class cls = NSClassFromString(@"GADInterstitialAd")) {
        SilenceVoidMethod(cls, "presentFromRootViewController:");
    }
    BootTraceLogger::Instance().Log("AdBlock", "Installed runtime interstitial ad silencers");
}

// ============================================================================
// 6. Native Engine BECoreFPSLevel & DeviceSettings Flagship Score Application
// ============================================================================
void ApplyNativeEngineFpsAndDeviceScores(int target_fps, bool enable_ultra) {
    const intptr_t slide = ResolveMainExecutableSlideInternal();
    const uint64_t engine_mode = TargetFpsToEngineMode(target_fps);

    if (FCMobileHookControlBlock* cb = GetControlBlockPtr()) {
        cb->forced_fps_mode = engine_mode;
        cb->ultra_unlock_flag = enable_ultra ? 1ULL : 0ULL;
    }

    // Verify exact 4-byte ARM64 instruction fingerprint before calling native functions!
    // 0x1036b8f18 (SetTargetFPSMode): first instruction is `cmp w0, #0xff` -> 0x7103FC1F
    const uintptr_t set_fps_addr = static_cast<uintptr_t>(slide) + offsets::kSetTargetFPSModeVa;
    if (*reinterpret_cast<const uint32_t*>(set_fps_addr) == 0x7103FC1FU) {
        using SetTargetFPSModeFn = void (*)(int);
        auto fn = reinterpret_cast<SetTargetFPSModeFn>(set_fps_addr);
        fn(static_cast<int>(engine_mode));
    }

    // 0x1051bf9b0 (DeviceSettings::Get): third instruction @ +0x8 is `ret` -> 0xD65F03C0
    if (enable_ultra) {
        const uintptr_t get_ds_addr = static_cast<uintptr_t>(slide) + offsets::kDeviceSettingsGetVa;
        if (*reinterpret_cast<const uint32_t*>(get_ds_addr + 8) == 0xD65F03C0U) {
            using GetDeviceSettingsFn = uint8_t* (*)();
            uint8_t* ds = reinterpret_cast<GetDeviceSettingsFn>(get_ds_addr)();
            if (ds != nullptr && (reinterpret_cast<uintptr_t>(ds) & 0x7ULL) == 0) {
                // Verified offsets from CFFI disassembly (0x1052f1924..0x1052f1eb8):
                //   +0xc0: int32_t cpu_feature_level
                //   +0xc4: int32_t gpu_feature_level
                //   +0xc8: int32_t cpu_score
                //   +0xcc: int32_t gpu_score (threshold in getLowGpuScore_FPS is 300 / 0x12c)
                auto* cpu_feat  = reinterpret_cast<int32_t*>(ds + 0xc0);
                auto* gpu_feat  = reinterpret_cast<int32_t*>(ds + 0xc4);
                auto* cpu_score = reinterpret_cast<int32_t*>(ds + 0xc8);
                auto* gpu_score = reinterpret_cast<int32_t*>(ds + 0xcc);
                if (*cpu_feat < 4)     *cpu_feat = 4;
                if (*gpu_feat < 4)     *gpu_feat = 4;
                if (*cpu_score < 9999) *cpu_score = 9999;
                if (*gpu_score < 9999) *gpu_score = 9999;
            }
        }
    }

    // Update any already-mounted MTKViews in active windows
    dispatch_async(dispatch_get_main_queue(), ^{
        Class mtkCls = NSClassFromString(@"MTKView");
        if (!mtkCls) return;
        for (UIScene* scene in [UIApplication sharedApplication].connectedScenes) {
            if (![scene isKindOfClass:[UIWindowScene class]]) continue;
            UIWindowScene* ws = (UIWindowScene*)scene;
            for (UIWindow* win in ws.windows) {
                UIView* root = win.rootViewController.view;
                if ([root isKindOfClass:mtkCls] && [root respondsToSelector:@selector(setPreferredFramesPerSecond:)]) {
                    [(id)root setPreferredFramesPerSecond:target_fps];
                }
                for (UIView* sub in root.subviews) {
                    if ([sub isKindOfClass:mtkCls] && [sub respondsToSelector:@selector(setPreferredFramesPerSecond:)]) {
                        [(id)sub setPreferredFramesPerSecond:target_fps];
                    }
                }
            }
        }
    });
}

} // namespace

intptr_t GetMainExecutableSlide() {
    return ResolveMainExecutableSlideInternal();
}

void InstallEarlyKeychainCompatHooks() {
    std::vector<sandbox::hook::RebindEntry> entries = {
        {"SecItemCopyMatching", reinterpret_cast<void*>(&Hook_SecItemCopyMatching),
         reinterpret_cast<void**>(&g_orig_SecItemCopyMatching)},
        {"SecItemAdd", reinterpret_cast<void*>(&Hook_SecItemAdd),
         reinterpret_cast<void**>(&g_orig_SecItemAdd)},
        {"SecItemUpdate", reinterpret_cast<void*>(&Hook_SecItemUpdate),
         reinterpret_cast<void**>(&g_orig_SecItemUpdate)},
        {"SecItemDelete", reinterpret_cast<void*>(&Hook_SecItemDelete),
         reinterpret_cast<void**>(&g_orig_SecItemDelete)},
    };
    sandbox::hook::InstallRebindings(entries);
    BootTraceLogger::Instance().Log("Compat", "Keychain SecItem* kSecAttrAccessGroup stripper active");
    InstallRegionLockBypassHooks();
}

void InstallRuntimeObjCAndSwiftHooks() {
    if (g_stage2_installed.exchange(true)) return;

    const auto cfg = CaptureStorageEngine::Instance().GetConfig();
    g_active_target_fps.store(cfg.target_fps);
    g_active_ultra_unlock.store(cfg.ultra_graphics_unlock);

    InstallDeclaredAgeRangeBypass();
    InstallGameCenterWatchdog();
    InstallDisplayRefreshHooks();
    InstallRuntimeAdBlockers();

    ApplyNativeEngineFpsAndDeviceScores(cfg.target_fps, cfg.ultra_graphics_unlock);

    // Re-apply once DeviceSettings finishes early engine initialization (1.0s and 3.5s post-launch; no late Main Hub timer!)
    for (double delay_sec : {1.0, 3.5}) {
        dispatch_after(
            dispatch_time(DISPATCH_TIME_NOW, static_cast<int64_t>(delay_sec * NSEC_PER_SEC)),
            dispatch_get_main_queue(), ^{
                ApplyNativeEngineFpsAndDeviceScores(
                    g_active_target_fps.load(), g_active_ultra_unlock.load());
            });
    }
}

void ApplyTargetFpsAndUltraSettings(int target_fps, bool enable_ultra) {
    g_active_target_fps.store(target_fps);
    g_active_ultra_unlock.store(enable_ultra);
    ApplyNativeEngineFpsAndDeviceScores(target_fps, enable_ultra);

    auto cfg = CaptureStorageEngine::Instance().GetConfig();
    cfg.target_fps = target_fps;
    cfg.ultra_graphics_unlock = enable_ultra;
    CaptureStorageEngine::Instance().UpdateConfig(cfg);

    BootTraceLogger::Instance().Log(
        "FPS",
        "Applied target_fps=" + std::to_string(target_fps) +
            " ultra=" + (enable_ultra ? "ON" : "OFF"));
}

} // namespace fcmobile::compat

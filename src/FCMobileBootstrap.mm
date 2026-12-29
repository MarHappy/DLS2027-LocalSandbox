// FCMobileBootstrap.mm
// Companion Dylib Entry Point (__attribute__((constructor))):
//   1. Initializes Documents/LocalSandbox/{logs,captures,GameDataExport,Restore} & fcmobile_config.json
//   2. Populates W^X-safe __DATA Hook Control Block (0x10c043f40) for DirtySDK ProtoSSL & HTTP/1.1 & FPS trampolines
//   3. Installs <Security/SecureTransport.h> & NSURLSession transparent passthrough capture
//   4. Arms Stage-1 Keychain compat & Stage-2 DeclaredAgeRange + 120FPS/Ultra + Vietnamese 3-finger console

#import "FCMobileCompatAndUnlock.h"
#import "FCMobileCoreEngine.hpp"
#import "FCMobileOverlay.h"
#import "MachORebind.hpp"

#import <Foundation/Foundation.h>
#import <Security/SecureTransport.h>
#import <UIKit/UIKit.h>
#import <dlfcn.h>
#import <mach-o/dyld.h>
#import <mach-o/loader.h>
#import <objc/runtime.h>

#include <csignal>
#include <cstring>
#include <filesystem>
#include <mutex>

// ============================================================================
// Transparent Passthrough NSURLProtocol (Captures Nimble / EADP / Config JSON & Protobuf)
// ============================================================================
static NSString* const kFCMobileHandledKey = @"FCMobileSandboxURLProtocolHandled";

@interface FCMobileCaptureURLProtocol : NSURLProtocol <NSURLSessionDataDelegate>
@property (nonatomic, strong) NSURLSessionDataTask* forwardTask;
@property (nonatomic, strong) NSHTTPURLResponse* capturedResponse;
@property (nonatomic, strong) NSMutableData* capturedBody;
@end

@implementation FCMobileCaptureURLProtocol

+ (NSURLSession*)passthroughSession {
    static NSURLSession* s_session = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        NSURLSessionConfiguration* cfg = [NSURLSessionConfiguration defaultSessionConfiguration];
        cfg.protocolClasses = @[];
        s_session = [NSURLSession sessionWithConfiguration:cfg];
    });
    return s_session;
}

+ (BOOL)canInitWithRequest:(NSURLRequest*)request {
    if ([NSURLProtocol propertyForKey:kFCMobileHandledKey inRequest:request] != nil) {
        return NO;
    }
    NSURL* url = request.URL;
    if (!url) return NO;
    NSString* scheme = url.scheme.lowercaseString;
    if (![scheme isEqualToString:@"http"] && ![scheme isEqualToString:@"https"]) {
        return NO;
    }

    // Never buffer range requests or large binary asset bundles (.viv/.zip/.pak/.bundle) in NSURLProtocol
    if ([request valueForHTTPHeaderField:@"Range"] != nil) {
        return NO;
    }
    NSString* lowerPath = (url.path ?: @"").lowercaseString;
    for (NSString* bulkExt in @[ @".viv", @".zip", @".pak", @".bundle", @".astc", @".ktx",
                                 @".png", @".jpg", @".jpeg", @".webp", @".mp3", @".mp4", @".wav", @".ogg" ]) {
        if ([lowerPath hasSuffix:bulkExt]) {
            return NO;
        }
    }

    NSString* host = (url.host ?: @"").lowercaseString;
    const auto cfg = fcmobile::CaptureStorageEngine::Instance().GetConfig();
    for (const auto& dom : cfg.capture_domains) {
        NSString* nsDom = [NSString stringWithUTF8String:dom.c_str()].lowercaseString;
        if (nsDom.length > 0 && [host hasSuffix:nsDom]) {
            return YES;
        }
    }
    return NO;
}

+ (NSURLRequest*)canonicalRequestForRequest:(NSURLRequest*)request {
    return request;
}

- (void)startLoading {
    NSMutableURLRequest* mutableReq = [self.request mutableCopy];
    [NSURLProtocol setProperty:@YES forKey:kFCMobileHandledKey inRequest:mutableReq];
    self.capturedBody = [NSMutableData data];

    // Rewrite outbound VN region query/header tokens when bypass_region_lock is enabled
    const auto cfg = fcmobile::CaptureStorageEngine::Instance().GetConfig();
    if (cfg.bypass_region_lock && mutableReq.URL != nil) {
        const std::string origUrl = (mutableReq.URL.absoluteString ?: @"").UTF8String;
        const std::string rewrittenUrl =
            fcmobile::RuntimeConfig::RewriteBlockedRegionQuery(origUrl, cfg.spoof_country_iso2);
        if (rewrittenUrl != origUrl) {
            NSURL* newNsUrl = [NSURL URLWithString:[NSString stringWithUTF8String:rewrittenUrl.c_str()]];
            if (newNsUrl != nil) mutableReq.URL = newNsUrl;
        }
        NSDictionary<NSString*, NSString*>* hdrs = [mutableReq.allHTTPHeaderFields copy];
        for (NSString* hk in hdrs) {
            NSString* lowK = hk.lowercaseString;
            if ([lowK containsString:@"country"] &&
                fcmobile::RuntimeConfig::IsBlockedRegionToken((hdrs[hk] ?: @"").UTF8String)) {
                [mutableReq setValue:[NSString stringWithUTF8String:cfg.spoof_country_iso2.c_str()]
                  forHTTPHeaderField:hk];
            }
        }
    }

    __weak FCMobileCaptureURLProtocol* weakSelf = self;
    self.forwardTask = [[FCMobileCaptureURLProtocol passthroughSession]
        dataTaskWithRequest:mutableReq
          completionHandler:^(NSData* data, NSURLResponse* response, NSError* error) {
              FCMobileCaptureURLProtocol* strongSelf = weakSelf;
              if (!strongSelf) return;
              if (error != nil) {
                  [strongSelf.client URLProtocol:strongSelf didFailWithError:error];
                  return;
              }
              if (response != nil) {
                  [strongSelf.client URLProtocol:strongSelf
                              didReceiveResponse:response
                              cacheStoragePolicy:NSURLCacheStorageAllowed];
              }
              if (data.length > 0) {
                  [strongSelf.client URLProtocol:strongSelf didLoadData:data];
              }
              [strongSelf.client URLProtocolDidFinishLoading:strongSelf];

              // Record captured NSURLSession pair
              if ([response isKindOfClass:[NSHTTPURLResponse class]]) {
                  NSHTTPURLResponse* httpResp = (NSHTTPURLResponse*)response;
                  fcmobile::CapturedHttpExchange ex;
                  ex.channel = "NSURLSession";
                  ex.host = (strongSelf.request.URL.host ?: @"").UTF8String;
                  ex.port = strongSelf.request.URL.port ? strongSelf.request.URL.port.intValue : 443;

                  ex.request.is_request = true;
                  ex.request.method = (strongSelf.request.HTTPMethod ?: @"GET").UTF8String;
                  NSString* pathAndQuery = strongSelf.request.URL.path.length > 0 ? strongSelf.request.URL.path : @"/";
                  if (strongSelf.request.URL.query.length > 0) {
                      pathAndQuery = [NSString stringWithFormat:@"%@?%@", pathAndQuery, strongSelf.request.URL.query];
                  }
                  ex.request.target = pathAndQuery.UTF8String;
                  ex.request.http_version = "HTTP/1.1";
                  NSDictionary<NSString*, NSString*>* reqHdrs = strongSelf.request.allHTTPHeaderFields;
                  for (NSString* k in reqHdrs) {
                      NSString* v = reqHdrs[k];
                      if (k && v) {
                          ex.request.headers[fcmobile::util::ToLowerAscii(k.UTF8String)] = v.UTF8String;
                      }
                  }
                  if (strongSelf.request.HTTPBody.length > 0) {
                      ex.request.raw_body.assign(
                          static_cast<const char*>(strongSelf.request.HTTPBody.bytes),
                          strongSelf.request.HTTPBody.length);
                  }

                  ex.response.is_request = false;
                  ex.response.status_code = static_cast<int>(httpResp.statusCode);
                  ex.response.http_version = "HTTP/1.1";
                  NSDictionary* respHdrs = httpResp.allHeaderFields;
                  for (id k in respHdrs) {
                      id v = respHdrs[k];
                      if (k && v) {
                          NSString* ks = [k description];
                          NSString* vs = [v description];
                          ex.response.headers[fcmobile::util::ToLowerAscii(ks.UTF8String)] = vs.UTF8String;
                      }
                  }
                  if (data.length > 0) {
                      ex.response.raw_body.assign(static_cast<const char*>(data.bytes), data.length);
                  }

                  fcmobile::CaptureStorageEngine::Instance().RecordExchange(ex);
              }
          }];
    [self.forwardTask resume];
}

- (void)stopLoading {
    [self.forwardTask cancel];
    self.forwardTask = nil;
}

@end

namespace {

fcmobile::Http1StreamCaptureAssembler g_protossl_assembler("ProtoSSL");
fcmobile::Http1StreamCaptureAssembler g_securetransport_assembler("SecureTransport");

// ============================================================================
// 1. DirtySDK ProtoSSL Trampoline Callbacks (Invoked from __TEXT Cave @ 0x1067bc100)
// ============================================================================
using ProtoSSLConnectFn = int32_t (*)(void* pState, int32_t iSecure, const char* pAddr, uint32_t uAddr, int32_t iPort);
using ProtoSSLSendFn    = int32_t (*)(void* pState, const char* pBuffer, int32_t iLength);
using ProtoSSLRecvFn    = int32_t (*)(void* pState, char* pBuffer, int32_t iLength);

ProtoSSLConnectFn g_orig_ProtoSSLConnect = nullptr;
ProtoSSLSendFn    g_orig_ProtoSSLSend    = nullptr;
ProtoSSLRecvFn    g_orig_ProtoSSLRecv    = nullptr;

int32_t Hook_ProtoSSLConnect(void* pState,
                             int32_t iSecure,
                             const char* pAddr,
                             uint32_t uAddr,
                             int32_t iPort) {
    const std::string host = (pAddr != nullptr) ? std::string(pAddr) : "";
    g_protossl_assembler.OnConnect(pState, host, iPort);
    fcmobile::BootTraceLogger::Instance().Log(
        "ProtoSSL",
        "Connect host=" + (host.empty() ? "<ip>" : host) +
            " port=" + std::to_string(iPort) + " secure=" + std::to_string(iSecure));
    return g_orig_ProtoSSLConnect(pState, iSecure, pAddr, uAddr, iPort);
}

int32_t Hook_ProtoSSLSend(void* pState, const char* pBuffer, int32_t iLength) {
    const int32_t sent = g_orig_ProtoSSLSend(pState, pBuffer, iLength);
    if (sent > 0 && pBuffer != nullptr) {
        g_protossl_assembler.FeedClientBytes(pState, pBuffer, static_cast<size_t>(sent));
    }
    return sent;
}

int32_t Hook_ProtoSSLRecv(void* pState, char* pBuffer, int32_t iLength) {
    const int32_t recvd = g_orig_ProtoSSLRecv(pState, pBuffer, iLength);
    if (recvd > 0 && pBuffer != nullptr) {
        g_protossl_assembler.FeedServerBytes(pState, pBuffer, static_cast<size_t>(recvd));
    } else if (recvd < 0) {
        // Negative return in DirtySDK ProtoSSLRecv indicates remote EOF / SOCKERR_CLOSED
        g_protossl_assembler.OnClose(pState);
    }
    return recvd;
}

void BindDirtySdkControlBlock(const fcmobile::RuntimeConfig& cfg) {
    const intptr_t slide = fcmobile::compat::GetMainExecutableSlide();
    const uintptr_t connect_va = static_cast<uintptr_t>(slide) + fcmobile::offsets::kProtoSSLConnectVa;
    const uintptr_t send_va    = static_cast<uintptr_t>(slide) + fcmobile::offsets::kProtoSSLSendVa;
    const uintptr_t recv_va    = static_cast<uintptr_t>(slide) + fcmobile::offsets::kProtoSSLRecvVa;

    // Fingerprint verify prologue of ProtoSSLSend (`stp x22, x21, [sp, #-0x30]!` == 0xA9BD57F6)
    if (*reinterpret_cast<const uint32_t*>(send_va) != 0xA9BD57F6U) {
        fcmobile::BootTraceLogger::Instance().Log(
            "ProtoSSL", "Skipped control block bind (binary fingerprint mismatch)");
        return;
    }

    g_orig_ProtoSSLConnect = reinterpret_cast<ProtoSSLConnectFn>(connect_va);
    g_orig_ProtoSSLSend    = reinterpret_cast<ProtoSSLSendFn>(send_va);
    g_orig_ProtoSSLRecv    = reinterpret_cast<ProtoSSLRecvFn>(recv_va);

    // Verify __DATA segment covers kDataHookControlBlockVa before writing
    bool data_range_ok = false;
    const uint32_t img_count = _dyld_image_count();
    for (uint32_t i = 0; i < img_count; ++i) {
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
                        const uintptr_t target = static_cast<uintptr_t>(slide) + fcmobile::offsets::kDataHookControlBlockVa;
                        data_range_ok = (target >= seg_start && target + sizeof(fcmobile::FCMobileHookControlBlock) <= seg_end);
                    }
                }
                cmd_ptr += lc->cmdsize;
            }
            break;
        }
    }
    if (!data_range_ok) {
        fcmobile::BootTraceLogger::Instance().Log(
            "ProtoSSL", "Skipped control block bind (__DATA range check failed)");
        return;
    }

    auto* cb = reinterpret_cast<fcmobile::FCMobileHookControlBlock*>(
        static_cast<uintptr_t>(slide) + fcmobile::offsets::kDataHookControlBlockVa);
    cb->on_protossl_connect = reinterpret_cast<void*>(&Hook_ProtoSSLConnect);
    cb->on_protossl_send    = reinterpret_cast<void*>(&Hook_ProtoSSLSend);
    cb->on_protossl_recv    = reinterpret_cast<void*>(&Hook_ProtoSSLRecv);
    cb->force_http1_flag    = cfg.force_http1_for_capture ? 1ULL : 0ULL;
    cb->forced_fps_mode     = fcmobile::TargetFpsToEngineMode(cfg.target_fps);
    cb->ultra_unlock_flag   = cfg.ultra_graphics_unlock ? 1ULL : 0ULL;
    cb->reserved_slot       = 0ULL;
    std::atomic_thread_fence(std::memory_order_release);
    cb->magic = fcmobile::offsets::kControlBlockMagic;

    fcmobile::BootTraceLogger::Instance().Log(
        "ProtoSSL",
        std::string("ControlBlock bound @ __DATA+0x10c043f40 (HTTP/1.1=") +
            (cfg.force_http1_for_capture ? "ON" : "OFF") +
            ", FPS=" + std::to_string(cfg.target_fps) + ")");
}

// ============================================================================
// 2. Apple <Security/SecureTransport.h> Transparent Stream Capture
// ============================================================================
using SSLSetPeerDomainNameFn = OSStatus (*)(SSLContextRef, const char*, size_t);
using SSLWriteFn             = OSStatus (*)(SSLContextRef, const void*, size_t, size_t*);
using SSLReadFn              = OSStatus (*)(SSLContextRef, void*, size_t, size_t*);
using SSLCloseFn             = OSStatus (*)(SSLContextRef);

SSLSetPeerDomainNameFn g_orig_SSLSetPeerDomainName = nullptr;
SSLWriteFn             g_orig_SSLWrite             = nullptr;
SSLReadFn              g_orig_SSLRead              = nullptr;
SSLCloseFn             g_orig_SSLClose             = nullptr;

OSStatus Hook_SSLSetPeerDomainName(SSLContextRef ctx, const char* peerName, size_t peerNameLen) {
    if (ctx != nullptr && peerName != nullptr && peerNameLen > 0) {
        g_securetransport_assembler.OnConnect(ctx, std::string(peerName, peerNameLen), 443);
    }
    auto fn = g_orig_SSLSetPeerDomainName
        ? g_orig_SSLSetPeerDomainName
        : reinterpret_cast<SSLSetPeerDomainNameFn>(dlsym(RTLD_NEXT, "SSLSetPeerDomainName"));
    return fn ? fn(ctx, peerName, peerNameLen) : errSecUnimplemented;
}

OSStatus Hook_SSLWrite(SSLContextRef ctx, const void* data, size_t dataLength, size_t* processed) {
    auto fn = g_orig_SSLWrite
        ? g_orig_SSLWrite
        : reinterpret_cast<SSLWriteFn>(dlsym(RTLD_NEXT, "SSLWrite"));
    if (!fn) return errSecUnimplemented;
    size_t local_proc = 0;
    size_t* out_proc = processed ? processed : &local_proc;
    const OSStatus st = fn(ctx, data, dataLength, out_proc);
    if ((st == errSecSuccess || st == errSSLWouldBlock) && *out_proc > 0 && data != nullptr) {
        g_securetransport_assembler.FeedClientBytes(
            ctx, static_cast<const char*>(data), *out_proc);
    }
    return st;
}

OSStatus Hook_SSLRead(SSLContextRef ctx, void* data, size_t dataLength, size_t* processed) {
    auto fn = g_orig_SSLRead
        ? g_orig_SSLRead
        : reinterpret_cast<SSLReadFn>(dlsym(RTLD_NEXT, "SSLRead"));
    if (!fn) return errSecUnimplemented;
    size_t local_proc = 0;
    size_t* out_proc = processed ? processed : &local_proc;
    const OSStatus st = fn(ctx, data, dataLength, out_proc);
    if ((st == errSecSuccess || st == errSSLWouldBlock || st == errSSLClosedGraceful) &&
        *out_proc > 0 && data != nullptr) {
        g_securetransport_assembler.FeedServerBytes(
            ctx, static_cast<const char*>(data), *out_proc);
    }
    if (st == errSSLClosedGraceful || st == errSSLClosedAbort) {
        g_securetransport_assembler.OnClose(ctx);
    }
    return st;
}

OSStatus Hook_SSLClose(SSLContextRef ctx) {
    g_securetransport_assembler.OnClose(ctx);
    auto fn = g_orig_SSLClose
        ? g_orig_SSLClose
        : reinterpret_cast<SSLCloseFn>(dlsym(RTLD_NEXT, "SSLClose"));
    return fn ? fn(ctx) : errSecSuccess;
}

void InstallSecureTransportAndNSURLHooks() {
    std::vector<sandbox::hook::RebindEntry> entries = {
        {"SSLSetPeerDomainName", reinterpret_cast<void*>(&Hook_SSLSetPeerDomainName),
         reinterpret_cast<void**>(&g_orig_SSLSetPeerDomainName)},
        {"SSLWrite", reinterpret_cast<void*>(&Hook_SSLWrite),
         reinterpret_cast<void**>(&g_orig_SSLWrite)},
        {"SSLRead", reinterpret_cast<void*>(&Hook_SSLRead),
         reinterpret_cast<void**>(&g_orig_SSLRead)},
        {"SSLClose", reinterpret_cast<void*>(&Hook_SSLClose),
         reinterpret_cast<void**>(&g_orig_SSLClose)},
    };
    sandbox::hook::InstallRebindings(entries);

    [NSURLProtocol registerClass:[FCMobileCaptureURLProtocol class]];

    Class cfgCls = [NSURLSessionConfiguration class];
    Method m = class_getInstanceMethod(cfgCls, @selector(protocolClasses));
    if (m != nullptr) {
        using ProtoClassesFn = NSArray<Class>* (*)(id, SEL);
        ProtoClassesFn orig_protoClasses = reinterpret_cast<ProtoClassesFn>(method_getImplementation(m));
        IMP newImp = imp_implementationWithBlock(^NSArray<Class>*(id _self) {
            NSArray<Class>* orig = orig_protoClasses ? orig_protoClasses(_self, @selector(protocolClasses)) : @[];
            if (orig != nil && orig.count == 0) {
                // Respect explicit empty protocolClasses (@[]) used by our own passthroughSession!
                return orig;
            }
            NSMutableArray<Class>* arr = [NSMutableArray arrayWithObject:[FCMobileCaptureURLProtocol class]];
            if (orig.count > 0) {
                for (Class c in orig) {
                    if (c != [FCMobileCaptureURLProtocol class]) [arr addObject:c];
                }
            }
            return arr;
        });
        method_setImplementation(m, newImp);
    }

    fcmobile::BootTraceLogger::Instance().Log(
        "Network", "SecureTransport + NSURLSession passthrough capture active");
}

// ============================================================================
// 3. Uncaught Exception & Fatal Signal Diagnostic Logger
// ============================================================================
NSUncaughtExceptionHandler* g_prev_exception_handler = nullptr;

void FCMobileUncaughtExceptionHandler(NSException* exception) {
    if (exception != nil) {
        const std::string msg =
            std::string("Uncaught NSException: ") +
            (exception.name.UTF8String ?: "Unknown") + " | reason=" +
            (exception.reason.UTF8String ?: "nil");
        fcmobile::BootTraceLogger::Instance().Log("CRASH", msg);
    }
    if (g_prev_exception_handler != nullptr) {
        g_prev_exception_handler(exception);
    }
}

} // namespace

__attribute__((constructor))
static void FCMobileSandboxConstructor() {
    @autoreleasepool {
        NSArray<NSString*>* docs =
            NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES);
        NSString* docRoot = docs.firstObject ?: [NSHomeDirectory() stringByAppendingPathComponent:@"Documents"];
        NSString* sandboxDir = [docRoot stringByAppendingPathComponent:@"LocalSandbox"];
        const std::string sandbox_root_cpp = sandboxDir.UTF8String;

        const std::string boot_log_path =
            (std::filesystem::path(sandbox_root_cpp) / "logs" / "boot_trace.log").string();
        fcmobile::BootTraceLogger::Instance().Initialize(boot_log_path);
        fcmobile::BootTraceLogger::Instance().Log(
            "BOOT", "FCMobileLocalSandbox v1.0 constructor initialized (com.ea.ios.fifamobile v28.0.01)");

        g_prev_exception_handler = NSGetUncaughtExceptionHandler();
        NSSetUncaughtExceptionHandler(&FCMobileUncaughtExceptionHandler);

        // Load or seed fcmobile_config.json (Documents/LocalSandbox/fcmobile_config.json, fallback to bundle preset)
        const std::string user_cfg_path =
            (std::filesystem::path(sandbox_root_cpp) / "fcmobile_config.json").string();
        fcmobile::RuntimeConfig cfg;
        if (std::filesystem::exists(user_cfg_path)) {
            cfg = fcmobile::RuntimeConfig::LoadFromFile(user_cfg_path);
        } else {
            NSString* bundledCfg = [[NSBundle mainBundle] pathForResource:@"fcmobile_config" ofType:@"json"];
            if (bundledCfg.length > 0 && [[NSFileManager defaultManager] fileExistsAtPath:bundledCfg]) {
                cfg = fcmobile::RuntimeConfig::LoadFromFile(bundledCfg.UTF8String);
            }
            cfg.SaveToFile(user_cfg_path);
        }

        fcmobile::CaptureStorageEngine::Instance().Initialize(sandbox_root_cpp, cfg);

        // Stage 1: Early C/Mach-O hooks safe during dyld constructor time
        fcmobile::compat::InstallEarlyKeychainCompatHooks();
        BindDirtySdkControlBlock(cfg);
        InstallSecureTransportAndNSURLHooks();

        // Stage 2: Post-main UIKit, Swift AgeRange, 120FPS/Ultra, AdBlock, and 3-finger Vietnamese overlay
        [[NSNotificationCenter defaultCenter]
            addObserverForName:UIApplicationDidFinishLaunchingNotification
                        object:nil
                         queue:[NSOperationQueue mainQueue]
                    usingBlock:^(NSNotification* _Nonnull note) {
                        fcmobile::BootTraceLogger::Instance().Log(
                            "UIKit", "UIApplicationDidFinishLaunchingNotification -> arming Stage-2 hooks");
                        fcmobile::compat::InstallRuntimeObjCAndSwiftHooks();
                        fcmobile::ui::InstallOverlayGestureSystem();
                    }];

        // Fallback dispatch on main queue in case dylib loads after DidFinishLaunching
        dispatch_async(dispatch_get_main_queue(), ^{
            fcmobile::compat::InstallRuntimeObjCAndSwiftHooks();
            fcmobile::ui::InstallOverlayGestureSystem();
        });
    }
}

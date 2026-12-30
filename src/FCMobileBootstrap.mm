// FCMobileBootstrap.mm
// Companion Dylib Entry Point (__attribute__((constructor))) for FC Mobile v28.0.01 LocalSandbox v2.0:
//   1. Initializes Documents/LocalSandbox/{logs,captures,GameDataExport,Restore}, fcmobile_config.json & sandbox_state.json
//   2. Loads bundled fcmobile_baseline.bin and boots local 127.0.0.1 HTTP/1.1 Rich Sandbox Server (Zero-VPN VN unlock!)
//   3. Populates W^X-safe __DATA Hook Control Block (0x10c043f40) redirecting fcm23.prod.eacn.ea.com ProtoSSL to 127.0.0.1
//      while allowing Akamai live CDNs (eafcmassets.akamaized.net / eaassets-a.akamaihd.net) straight through
//   4. Arms LCSign Keychain compat, iOS 26 DeclaredAgeRange bypass, 120FPS/Ultra, AdBlock & Vietnamese 3-finger console

#import "FCMobileCompatAndUnlock.h"
#import "FCMobileCoreEngine.hpp"
#import "FCMobileOverlay.h"
#import "FCMobileSandboxServer.hpp"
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
#include <sqlite3.h>

// ============================================================================
// Transparent Passthrough & Local Sandbox NSURLProtocol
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
    // Never proxy Akamai / CloudFront CDN asset bundles through NSURLProtocol (prevents RAM buffering & download stalls)
    if ([host hasSuffix:@"akamaized.net"] || [host hasSuffix:@"akamaihd.net"] || [host hasSuffix:@"cloudfront.net"]) {
        return NO;
    }

    const auto cfg = fcmobile::CaptureStorageEngine::Instance().GetConfig();
    if (cfg.ShouldInterceptForLocalSandbox(host.UTF8String)) {
        return YES;
    }
    // In normal local_sandbox play (log_all_requests == false), pass 100% of non-intercepted traffic natively!
    if (cfg.IsLocalSandboxMode() && !cfg.log_all_requests) {
        return NO;
    }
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
    const auto cfg = fcmobile::CaptureStorageEngine::Instance().GetConfig();
    NSString* hostNs = (self.request.URL.host ?: @"");
    const std::string hostCpp = hostNs.UTF8String;

    // In local_sandbox mode, serve intercepted business domain requests directly in-memory!
    if (cfg.IsLocalSandboxMode() && cfg.ShouldInterceptForLocalSandbox(hostCpp)) {
        const std::string methodCpp = (self.request.HTTPMethod ?: @"GET").UTF8String;
        NSString* pathAndQuery = self.request.URL.path.length > 0 ? self.request.URL.path : @"/";
        if (self.request.URL.query.length > 0) {
            pathAndQuery = [NSString stringWithFormat:@"%@?%@", pathAndQuery, self.request.URL.query];
        }
        std::string reqBody;
        if (self.request.HTTPBody.length > 0) {
            reqBody.assign(static_cast<const char*>(self.request.HTTPBody.bytes),
                           self.request.HTTPBody.length);
        } else if (self.request.HTTPBodyStream != nil) {
            NSInputStream* stream = self.request.HTTPBodyStream;
            [stream open];
            uint8_t buf[16384];
            while ([stream hasBytesAvailable]) {
                NSInteger n = [stream read:buf maxLength:sizeof(buf)];
                if (n <= 0) break;
                reqBody.append(reinterpret_cast<const char*>(buf), static_cast<size_t>(n));
            }
            [stream close];
        }

        int statusCode = 200;
        std::string contentType = "application/x.binary";
        std::string respBody;
        fcmobile::sandbox::FCMobileRichSandboxEngine::Instance().DispatchHttpRequest(
            methodCpp, pathAndQuery.UTF8String, reqBody, statusCode, contentType, respBody);

        NSDictionary<NSString*, NSString*>* respHeaders = @{
            @"Content-Type": [NSString stringWithUTF8String:contentType.c_str()] ?: @"application/octet-stream",
            @"Content-Length": [NSString stringWithFormat:@"%zu", respBody.size()],
        };
        NSHTTPURLResponse* httpResp = [[NSHTTPURLResponse alloc] initWithURL:self.request.URL
                                                                  statusCode:statusCode
                                                                 HTTPVersion:@"HTTP/1.1"
                                                                headerFields:respHeaders];
        [self.client URLProtocol:self
              didReceiveResponse:httpResp
              cacheStoragePolicy:NSURLCacheStorageNotAllowed];
        if (!respBody.empty()) {
            NSData* nsData = [NSData dataWithBytes:respBody.data() length:respBody.size()];
            [self.client URLProtocol:self didLoadData:nsData];
        }
        [self.client URLProtocolDidFinishLoading:self];
        return;
    }

    NSMutableURLRequest* mutableReq = [self.request mutableCopy];
    [NSURLProtocol setProperty:@YES forKey:kFCMobileHandledKey inRequest:mutableReq];
    self.capturedBody = [NSMutableData data];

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

              if (cfg.log_all_requests && [response isKindOfClass:[NSHTTPURLResponse class]]) {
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
    const auto cfg = fcmobile::CaptureStorageEngine::Instance().GetConfig();

    if (cfg.IsLocalSandboxMode() && cfg.ShouldInterceptForLocalSandbox(host)) {
        const int local_port = fcmobile::sandbox::FCMobileLoopbackHttpServer::Instance().Start();
        if (local_port > 0) {
            if (cfg.log_all_requests) {
                g_protossl_assembler.OnConnect(pState, host, local_port);
            }
            fcmobile::BootTraceLogger::Instance().Log(
                "Sandbox",
                "Redirected ProtoSSL " + host + " -> 127.0.0.1:" + std::to_string(local_port) + " (iSecure=0)");
            // DirtySDK ProtoSSLConnect natively supports iSecure == 0 plaintext TCP (verified @ 0x101b71d5c)!
            return g_orig_ProtoSSLConnect(pState, 0, "127.0.0.1", 0x7F000001U, local_port);
        }
    }

    if (cfg.log_all_requests) {
        g_protossl_assembler.OnConnect(pState, host, iPort);
    }
    fcmobile::BootTraceLogger::Instance().Log(
        "ProtoSSL",
        "Passthrough host=" + (host.empty() ? "<ip>" : host) +
            " port=" + std::to_string(iPort) + " secure=" + std::to_string(iSecure));
    return g_orig_ProtoSSLConnect(pState, iSecure, pAddr, uAddr, iPort);
}

int32_t Hook_ProtoSSLSend(void* pState, const char* pBuffer, int32_t iLength) {
    const int32_t sent = g_orig_ProtoSSLSend(pState, pBuffer, iLength);
    if (sent > 0 && pBuffer != nullptr &&
        fcmobile::CaptureStorageEngine::Instance().GetConfig().log_all_requests) {
        g_protossl_assembler.FeedClientBytes(pState, pBuffer, static_cast<size_t>(sent));
    }
    return sent;
}

int32_t Hook_ProtoSSLRecv(void* pState, char* pBuffer, int32_t iLength) {
    const int32_t recvd = g_orig_ProtoSSLRecv(pState, pBuffer, iLength);
    if (fcmobile::CaptureStorageEngine::Instance().GetConfig().log_all_requests) {
        if (recvd > 0 && pBuffer != nullptr) {
            g_protossl_assembler.FeedServerBytes(pState, pBuffer, static_cast<size_t>(recvd));
        } else if (recvd < 0) {
            g_protossl_assembler.OnClose(pState);
        }
    }
    return recvd;
}

void BindDirtySdkControlBlock(const fcmobile::RuntimeConfig& cfg) {
    const intptr_t slide = fcmobile::compat::GetMainExecutableSlide();
    const uintptr_t connect_va = static_cast<uintptr_t>(slide) + fcmobile::offsets::kProtoSSLConnectVa;
    const uintptr_t send_va    = static_cast<uintptr_t>(slide) + fcmobile::offsets::kProtoSSLSendVa;
    const uintptr_t recv_va    = static_cast<uintptr_t>(slide) + fcmobile::offsets::kProtoSSLRecvVa;

    if (*reinterpret_cast<const uint32_t*>(send_va) != 0xA9BD57F6U) {
        fcmobile::BootTraceLogger::Instance().Log(
            "ProtoSSL", "Skipped control block bind (binary fingerprint mismatch)");
        return;
    }

    g_orig_ProtoSSLConnect = reinterpret_cast<ProtoSSLConnectFn>(connect_va);
    g_orig_ProtoSSLSend    = reinterpret_cast<ProtoSSLSendFn>(send_va);
    g_orig_ProtoSSLRecv    = reinterpret_cast<ProtoSSLRecvFn>(recv_va);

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

    // Always force HTTP/1.1 framing when local_sandbox is active so cpp-httplib serves keep-alive cleanly!
    const bool need_http1 = cfg.IsLocalSandboxMode() || cfg.force_http1_for_capture;

    auto* cb = reinterpret_cast<fcmobile::FCMobileHookControlBlock*>(
        static_cast<uintptr_t>(slide) + fcmobile::offsets::kDataHookControlBlockVa);
    cb->on_protossl_connect = reinterpret_cast<void*>(&Hook_ProtoSSLConnect);
    cb->on_protossl_send    = reinterpret_cast<void*>(&Hook_ProtoSSLSend);
    cb->on_protossl_recv    = reinterpret_cast<void*>(&Hook_ProtoSSLRecv);
    cb->force_http1_flag    = need_http1 ? 1ULL : 0ULL;
    cb->forced_fps_mode     = fcmobile::TargetFpsToEngineMode(cfg.target_fps);
    cb->ultra_unlock_flag   = cfg.ultra_graphics_unlock ? 1ULL : 0ULL;
    cb->reserved_slot       = 0ULL;
    std::atomic_thread_fence(std::memory_order_release);
    cb->magic = fcmobile::offsets::kControlBlockMagic;

    fcmobile::BootTraceLogger::Instance().Log(
        "ProtoSSL",
        std::string("ControlBlock v2.0 bound (mode=") + cfg.network_mode +
            ", HTTP/1.1=" + (need_http1 ? "ON" : "OFF") +
            ", FPS=" + std::to_string(cfg.target_fps) + ")");
}

// ============================================================================
// 2. Apple <Security/SecureTransport.h> & NSURLSession Hooks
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
    if (ctx != nullptr && peerName != nullptr && peerNameLen > 0 &&
        fcmobile::CaptureStorageEngine::Instance().GetConfig().log_all_requests) {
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
    if ((st == errSecSuccess || st == errSSLWouldBlock) && *out_proc > 0 && data != nullptr &&
        fcmobile::CaptureStorageEngine::Instance().GetConfig().log_all_requests) {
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
    if (fcmobile::CaptureStorageEngine::Instance().GetConfig().log_all_requests) {
        if ((st == errSecSuccess || st == errSSLWouldBlock || st == errSSLClosedGraceful) &&
            *out_proc > 0 && data != nullptr) {
            g_securetransport_assembler.FeedServerBytes(
                ctx, static_cast<const char*>(data), *out_proc);
        }
        if (st == errSSLClosedGraceful || st == errSSLClosedAbort) {
            g_securetransport_assembler.OnClose(ctx);
        }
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

void InstallSecureTransportAndNSURLHooks(const fcmobile::RuntimeConfig& cfg) {
    if (!cfg.IsLocalSandboxMode() || cfg.log_all_requests) {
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
    }

    [NSURLProtocol registerClass:[FCMobileCaptureURLProtocol class]];

    Class cfgCls = [NSURLSessionConfiguration class];
    Method m = class_getInstanceMethod(cfgCls, @selector(protocolClasses));
    if (m != nullptr) {
        using ProtoClassesFn = NSArray<Class>* (*)(id, SEL);
        ProtoClassesFn orig_protoClasses = reinterpret_cast<ProtoClassesFn>(method_getImplementation(m));
        IMP newImp = imp_implementationWithBlock(^NSArray<Class>*(id _self) {
            NSArray<Class>* orig = orig_protoClasses ? orig_protoClasses(_self, @selector(protocolClasses)) : @[];
            if (orig != nil && orig.count == 0) {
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
        "Network", "NSURLSession v2.0.7 sandbox router active (CDN direct passthrough + WebEvents)");
}

// ============================================================================
// 2B. Live Client SQLite Catalog & RewardsPreview Zero-Copy Reader Hook
//     Automatically absorbs all 50,000+ official v28.0.01 playerCards (exact OVR,
//     position, playerId, program tags) and 36,000+ live CDN rewardsPreview specs
//     directly from the host's decrypted SQLite connections!
// ============================================================================
using Sqlite3OpenFn      = int (*)(const char*, sqlite3**);
using Sqlite3OpenV2Fn    = int (*)(const char*, sqlite3**, int, const char*);
using Sqlite3PrepareV2Fn = int (*)(sqlite3*, const char*, int, sqlite3_stmt**, const char**);
using Sqlite3PrepareV3Fn = int (*)(sqlite3*, const char*, int, unsigned int, sqlite3_stmt**, const char**);

Sqlite3OpenFn      g_orig_sqlite3_open       = nullptr;
Sqlite3OpenV2Fn    g_orig_sqlite3_open_v2    = nullptr;
Sqlite3PrepareV2Fn g_orig_sqlite3_prepare_v2 = nullptr;
Sqlite3PrepareV3Fn g_orig_sqlite3_prepare_v3 = nullptr;

std::atomic<bool> g_live_playercards_ingested{false};
std::atomic<bool> g_live_rewardspreview_ingested{false};
std::atomic<bool> g_live_cardpackstext_ingested{false};
thread_local bool g_in_sandbox_sqlite_probe = false;

struct ScopedSqliteProbeGuard {
    bool prev;
    ScopedSqliteProbeGuard() : prev(g_in_sandbox_sqlite_probe) { g_in_sandbox_sqlite_probe = true; }
    ~ScopedSqliteProbeGuard() { g_in_sandbox_sqlite_probe = prev; }
};

Sqlite3PrepareV2Fn ResolveOrigSqlite3PrepareV2() {
    if (g_orig_sqlite3_prepare_v2 != nullptr) return g_orig_sqlite3_prepare_v2;
    return &sqlite3_prepare_v2;
}

void TryIngestPlayerCardsFromDb(sqlite3* db) {
    if (db == nullptr || g_live_playercards_ingested.load(std::memory_order_relaxed)) return;
    ScopedSqliteProbeGuard guard;
    auto prep = ResolveOrigSqlite3PrepareV2();
    sqlite3_stmt* stmt = nullptr;
    const char* sql =
        "SELECT id, ovr, position, playerId, tags, zeroweight "
        "FROM playerCards WHERE id >= 10000000 AND id < 89000000 AND ovr >= 65";
    if (prep(db, sql, -1, &stmt, nullptr) != SQLITE_OK || stmt == nullptr) {
        if (stmt != nullptr) sqlite3_finalize(stmt);
        return;
    }
    std::vector<fcmobile::sandbox::LiveSqlitePlayerCardRow> rows;
    rows.reserve(32768);
    while (sqlite3_step(stmt) == SQLITE_ROW) {
        const int zeroweight = sqlite3_column_int(stmt, 5);
        if (zeroweight != 0) continue; // Skip FTUE zero-weighted dummy cards
        fcmobile::sandbox::LiveSqlitePlayerCardRow r;
        r.card_def_id = sqlite3_column_int(stmt, 0);
        r.ovr = static_cast<uint8_t>(std::clamp(sqlite3_column_int(stmt, 1), 60, 130));
        r.position = static_cast<uint8_t>(std::clamp(sqlite3_column_int(stmt, 2), 0, 30));
        r.player_bio_id = sqlite3_column_int(stmt, 3);
        const unsigned char* txt = sqlite3_column_text(stmt, 4);
        if (txt != nullptr) {
            r.tags = reinterpret_cast<const char*>(txt);
        }
        rows.push_back(std::move(r));
    }
    sqlite3_finalize(stmt);

    if (rows.size() >= 100U && !g_live_playercards_ingested.exchange(true)) {
        const size_t c121 = fcmobile::sandbox::FCMobileRichSandboxEngine::Instance().IngestLivePlayerCards(rows);
        fcmobile::BootTraceLogger::Instance().Log(
            "SQLite",
            "Live-mounted " + std::to_string(rows.size()) +
                " official playerCards (121+ OVR pool=" + std::to_string(c121) + ")");
    }
}

void TryIngestRewardsPreviewFromDb(sqlite3* db) {
    if (db == nullptr || g_live_rewardspreview_ingested.load(std::memory_order_relaxed)) return;
    ScopedSqliteProbeGuard guard;
    auto prep = ResolveOrigSqlite3PrepareV2();
    sqlite3_stmt* stmt = nullptr;
    const char* sql = "SELECT id, data FROM rewardsPreview";
    if (prep(db, sql, -1, &stmt, nullptr) != SQLITE_OK || stmt == nullptr) {
        if (stmt != nullptr) sqlite3_finalize(stmt);
        return;
    }
    std::vector<std::pair<int64_t, std::string>> rows;
    rows.reserve(36000);
    while (sqlite3_step(stmt) == SQLITE_ROW) {
        const int64_t rid = static_cast<int64_t>(static_cast<int32_t>(sqlite3_column_int64(stmt, 0)));
        const void* blob = sqlite3_column_blob(stmt, 1);
        const int blen = sqlite3_column_bytes(stmt, 1);
        if (blob != nullptr && blen > 0) {
            rows.emplace_back(rid, std::string(static_cast<const char*>(blob), static_cast<size_t>(blen)));
        }
    }
    sqlite3_finalize(stmt);

    if (rows.size() >= 1000U && !g_live_rewardspreview_ingested.exchange(true)) {
        const size_t added = fcmobile::sandbox::FCMobileRichSandboxEngine::Instance().IngestLiveRewardsPreview(rows);
        fcmobile::BootTraceLogger::Instance().Log(
            "SQLite",
            "Live-mounted " + std::to_string(rows.size()) +
                " official rewardsPreview rows (updated=" + std::to_string(added) + ")");
    }
}

void TryIngestCardPacksTextFromDb(sqlite3* db) {
    if (db == nullptr || g_live_cardpackstext_ingested.load(std::memory_order_relaxed)) return;
    ScopedSqliteProbeGuard guard;
    auto prep = ResolveOrigSqlite3PrepareV2();
    sqlite3_stmt* stmt = nullptr;
    const char* sql = "SELECT id, data FROM cardpacks_text";
    if (prep(db, sql, -1, &stmt, nullptr) != SQLITE_OK || stmt == nullptr) {
        if (stmt != nullptr) sqlite3_finalize(stmt);
        return;
    }
    std::vector<std::pair<int64_t, std::string>> rows;
    rows.reserve(58000);
    while (sqlite3_step(stmt) == SQLITE_ROW) {
        const int64_t rid = static_cast<int64_t>(static_cast<int32_t>(sqlite3_column_int64(stmt, 0)));
        const void* blob = sqlite3_column_blob(stmt, 1);
        const int blen = sqlite3_column_bytes(stmt, 1);
        if (blob != nullptr && blen > 0) {
            rows.emplace_back(rid, std::string(static_cast<const char*>(blob), static_cast<size_t>(blen)));
        }
    }
    sqlite3_finalize(stmt);

    if (rows.size() >= 1000U && !g_live_cardpackstext_ingested.exchange(true)) {
        const size_t anim = fcmobile::sandbox::FCMobileRichSandboxEngine::Instance().IngestLiveCardPacksText(rows);
        fcmobile::BootTraceLogger::Instance().Log(
            "SQLite",
            "Live-mounted " + std::to_string(rows.size()) +
                " cardpacks_text rows (animated covers=" + std::to_string(anim) + ")");
    }
}

void ProbeNewlyOpenedSqliteDb(sqlite3* db) {
    if (db == nullptr || g_in_sandbox_sqlite_probe) return;
    if (g_live_playercards_ingested.load(std::memory_order_relaxed) &&
        g_live_rewardspreview_ingested.load(std::memory_order_relaxed) &&
        g_live_cardpackstext_ingested.load(std::memory_order_relaxed)) {
        return;
    }
    ScopedSqliteProbeGuard guard;
    auto prep = ResolveOrigSqlite3PrepareV2();
    sqlite3_stmt* stmt = nullptr;
    if (prep(db, "SELECT name FROM sqlite_master WHERE type='table'", -1, &stmt, nullptr) != SQLITE_OK ||
        stmt == nullptr) {
        if (stmt != nullptr) sqlite3_finalize(stmt);
        return;
    }
    bool has_pc = false;
    bool has_rp = false;
    bool has_cp = false;
    while (sqlite3_step(stmt) == SQLITE_ROW) {
        const unsigned char* tname = sqlite3_column_text(stmt, 0);
        if (tname == nullptr) continue;
        const char* s = reinterpret_cast<const char*>(tname);
        if (std::strcmp(s, "playerCards") == 0) has_pc = true;
        else if (std::strcmp(s, "rewardsPreview") == 0) has_rp = true;
        else if (std::strcmp(s, "cardpacks_text") == 0) has_cp = true;
    }
    sqlite3_finalize(stmt);

    if (has_cp) TryIngestCardPacksTextFromDb(db);
    if (has_pc) TryIngestPlayerCardsFromDb(db);
    if (has_rp) TryIngestRewardsPreviewFromDb(db);
}

int Hook_sqlite3_open(const char* filename, sqlite3** ppDb) {
    auto fn = g_orig_sqlite3_open ? g_orig_sqlite3_open : &sqlite3_open;
    const int rc = fn(filename, ppDb);
    if (rc == SQLITE_OK && ppDb != nullptr && *ppDb != nullptr && !g_in_sandbox_sqlite_probe) {
        ProbeNewlyOpenedSqliteDb(*ppDb);
    }
    return rc;
}

int Hook_sqlite3_open_v2(const char* filename, sqlite3** ppDb, int flags, const char* zVfs) {
    auto fn = g_orig_sqlite3_open_v2 ? g_orig_sqlite3_open_v2 : &sqlite3_open_v2;
    const int rc = fn(filename, ppDb, flags, zVfs);
    if (rc == SQLITE_OK && ppDb != nullptr && *ppDb != nullptr && !g_in_sandbox_sqlite_probe) {
        ProbeNewlyOpenedSqliteDb(*ppDb);
    }
    return rc;
}

void InspectPreparedSqlIfNeeded(sqlite3* db, const char* zSql) {
    if (g_in_sandbox_sqlite_probe || db == nullptr || zSql == nullptr) return;
    if (!g_live_playercards_ingested.load(std::memory_order_relaxed) &&
        std::strstr(zSql, "playerCards") != nullptr) {
        TryIngestPlayerCardsFromDb(db);
    }
    if (!g_live_rewardspreview_ingested.load(std::memory_order_relaxed) &&
        std::strstr(zSql, "rewardsPreview") != nullptr) {
        TryIngestRewardsPreviewFromDb(db);
    }
    if (!g_live_cardpackstext_ingested.load(std::memory_order_relaxed) &&
        std::strstr(zSql, "cardpacks_text") != nullptr) {
        TryIngestCardPacksTextFromDb(db);
    }
}

int Hook_sqlite3_prepare_v2(sqlite3* db, const char* zSql, int nByte, sqlite3_stmt** ppStmt, const char** pzTail) {
    auto fn = ResolveOrigSqlite3PrepareV2();
    const int rc = fn(db, zSql, nByte, ppStmt, pzTail);
    if (rc == SQLITE_OK) {
        InspectPreparedSqlIfNeeded(db, zSql);
    }
    return rc;
}

int Hook_sqlite3_prepare_v3(sqlite3* db,
                            const char* zSql,
                            int nByte,
                            unsigned int prepFlags,
                            sqlite3_stmt** ppStmt,
                            const char** pzTail) {
    auto fn = g_orig_sqlite3_prepare_v3 ? g_orig_sqlite3_prepare_v3 : &sqlite3_prepare_v3;
    const int rc = fn(db, zSql, nByte, prepFlags, ppStmt, pzTail);
    if (rc == SQLITE_OK) {
        InspectPreparedSqlIfNeeded(db, zSql);
    }
    return rc;
}

void InstallLiveClientSqliteCatalogHooks() {
    std::vector<sandbox::hook::RebindEntry> entries = {
        {"sqlite3_open", reinterpret_cast<void*>(&Hook_sqlite3_open),
         reinterpret_cast<void**>(&g_orig_sqlite3_open)},
        {"sqlite3_open_v2", reinterpret_cast<void*>(&Hook_sqlite3_open_v2),
         reinterpret_cast<void**>(&g_orig_sqlite3_open_v2)},
        {"sqlite3_prepare_v2", reinterpret_cast<void*>(&Hook_sqlite3_prepare_v2),
         reinterpret_cast<void**>(&g_orig_sqlite3_prepare_v2)},
        {"sqlite3_prepare_v3", reinterpret_cast<void*>(&Hook_sqlite3_prepare_v3),
         reinterpret_cast<void**>(&g_orig_sqlite3_prepare_v3)},
    };
    sandbox::hook::InstallRebindings(entries);
    fcmobile::BootTraceLogger::Instance().Log(
        "SQLite", "Armed live playerCards + rewardsPreview + cardpacks_text catalog hooks");
}

// ============================================================================
// 3. Uncaught Exception Diagnostic Logger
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
#ifdef SIGPIPE
    // Prevent fatal iOS SIGPIPE termination when DirtySDK closes idle loopback keep-alive sockets!
    std::signal(SIGPIPE, SIG_IGN);
#endif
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
            "BOOT", "FCMobileLocalSandbox v2.0.7 constructor initialized (SIGPIPE=IGN, poll=ON, pool=32)");

        g_prev_exception_handler = NSGetUncaughtExceptionHandler();
        NSSetUncaughtExceptionHandler(&FCMobileUncaughtExceptionHandler);

        // 1. Load or migrate fcmobile_config.json (auto-upgrades older configs to v2.0.7 local_sandbox + SG APAC region!)
        const std::string user_cfg_path =
            (std::filesystem::path(sandbox_root_cpp) / "fcmobile_config.json").string();
        const std::string user_baseline_override =
            (std::filesystem::path(sandbox_root_cpp) / "fcmobile_baseline.bin").string();
        fcmobile::RuntimeConfig cfg;
        if (std::filesystem::exists(user_cfg_path)) {
            cfg = fcmobile::RuntimeConfig::LoadFromFile(user_cfg_path);
            if (cfg.schema_version != "2.0.7") {
                cfg.schema_version = "2.0.7";
                cfg.network_mode = "local_sandbox";
                cfg.force_http1_for_capture = true;
                cfg.bypass_region_lock = true;
                cfg.spoof_country_iso2 = "SG";
                cfg.spoof_country_iso3 = "SGP";
                cfg.spoof_mcc = "525";
                cfg.log_all_requests = false;
                cfg.sandbox_intercept_domains = {
                    "fcm23.prod.eacn.ea.com",
                    "fcm23-prod-webevent.prod.eacn.ea.com"
                };
                cfg.capture_domains = {"ea.com", "eafc.com", "fifamobile.com", "glu.com", "glumobile.com"};
                cfg.SaveToFile(user_cfg_path);
                std::error_code rm_ec;
                std::filesystem::remove(user_baseline_override, rm_ec);
            }
        } else {
            NSString* bundledCfg = [[NSBundle mainBundle] pathForResource:@"fcmobile_config" ofType:@"json"];
            if (bundledCfg.length > 0 && [[NSFileManager defaultManager] fileExistsAtPath:bundledCfg]) {
                cfg = fcmobile::RuntimeConfig::LoadFromFile(bundledCfg.UTF8String);
            }
            cfg.schema_version = "2.0.7";
            cfg.spoof_country_iso2 = "SG";
            cfg.spoof_country_iso3 = "SGP";
            cfg.spoof_mcc = "525";
            cfg.sandbox_intercept_domains = {
                "fcm23.prod.eacn.ea.com",
                "fcm23-prod-webevent.prod.eacn.ea.com"
            };
            cfg.SaveToFile(user_cfg_path);
        }

        // Purge any stale rpc_durable_outbox* files left by force-closed sessions so warm boot never stalls
        try {
            std::error_code ec;
            NSString* libDir = [NSHomeDirectory() stringByAppendingPathComponent:@"Library"];
            NSString* appSupDir = [libDir stringByAppendingPathComponent:@"Application Support"];
            NSString* cacheDir = [libDir stringByAppendingPathComponent:@"Caches"];
            NSString* cacheFcmDir = [cacheDir stringByAppendingPathComponent:@"cache_fcm"];
            for (NSString* searchRoot in @[ docRoot, libDir, appSupDir, cacheDir, cacheFcmDir ]) {
                if (!searchRoot.length) continue;
                const std::filesystem::path rootP(searchRoot.UTF8String);
                if (!std::filesystem::exists(rootP, ec)) continue;
                for (const auto& entry : std::filesystem::directory_iterator(rootP, ec)) {
                    const std::string fname = entry.path().filename().string();
                    if (fname.rfind("rpc_durable_outbox", 0) == 0) {
                        std::filesystem::remove_all(entry.path(), ec);
                    }
                }
            }
        } catch (...) {
        }

        fcmobile::CaptureStorageEngine::Instance().Initialize(sandbox_root_cpp, cfg);

        // 2. Load bundled golden baseline (fcmobile_baseline.bin) & persistent rich sandbox state
        auto& sbx_engine = fcmobile::sandbox::FCMobileRichSandboxEngine::Instance();
        NSString* bundledBaseline = [[NSBundle mainBundle] pathForResource:@"fcmobile_baseline" ofType:@"bin"];
        bool loaded_bl = false;
        if (std::filesystem::exists(user_baseline_override)) {
            loaded_bl = sbx_engine.LoadBaselineFromFile(user_baseline_override);
        }
        if (!loaded_bl && bundledBaseline.length > 0 &&
            [[NSFileManager defaultManager] fileExistsAtPath:bundledBaseline]) {
            loaded_bl = sbx_engine.LoadBaselineFromFile(bundledBaseline.UTF8String);
        }

        const std::string state_json_path =
            (std::filesystem::path(sandbox_root_cpp) / "sandbox_state.json").string();
        sbx_engine.InitializePersistence(state_json_path);

        fcmobile::BootTraceLogger::Instance().Log(
            "Sandbox",
            std::string("RichSandboxEngine v2.0.7 ready (baseline=") +
                (loaded_bl ? "OK" : "FALLBACK") +
                ", mode=" + cfg.network_mode + ")");

        // 3. Stage 1: Early C/Mach-O hooks safe during dyld constructor time (NO thread pool spawn under dyld lock!)
        fcmobile::compat::InstallEarlyKeychainCompatHooks();
        InstallLiveClientSqliteCatalogHooks();
        BindDirtySdkControlBlock(cfg);
        InstallSecureTransportAndNSURLHooks(cfg);

        // 4. Stage 2: Post-main loopback server startup, UIKit, Swift AgeRange, 120FPS/Ultra, AdBlock & Vietnamese console
        [[NSNotificationCenter defaultCenter]
            addObserverForName:UIApplicationDidFinishLaunchingNotification
                        object:nil
                         queue:[NSOperationQueue mainQueue]
                    usingBlock:^(NSNotification* _Nonnull note) {
                        (void)note;
                        const int port = fcmobile::sandbox::FCMobileLoopbackHttpServer::Instance().Start();
                        fcmobile::BootTraceLogger::Instance().Log(
                            "UIKit",
                            "UIApplicationDidFinishLaunchingNotification -> loopback=127.0.0.1:" +
                                std::to_string(port) + ", arming Stage-2 hooks");
                        fcmobile::compat::InstallRuntimeObjCAndSwiftHooks();
                        fcmobile::ui::InstallOverlayGestureSystem();
                    }];

        dispatch_async(dispatch_get_main_queue(), ^{
            fcmobile::sandbox::FCMobileLoopbackHttpServer::Instance().Start();
            fcmobile::compat::InstallRuntimeObjCAndSwiftHooks();
            fcmobile::ui::InstallOverlayGestureSystem();
        });
    }
}

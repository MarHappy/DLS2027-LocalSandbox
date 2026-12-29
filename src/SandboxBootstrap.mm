// SandboxBootstrap.mm
// __attribute__((constructor)) Lifecycle Entry, Sideload Entitlement Compat,
// Full <Security/SecureTransport.h> Hook Chain, NSURLSession sharedSession +
// Passthrough Capture Forwarding, and Background Loopback Microservice.

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <Security/Security.h>
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
#import <Security/SecureTransport.h>
#pragma clang diagnostic pop
#import <objc/runtime.h>
#include <arpa/inet.h>
#include <csignal>
#include <dlfcn.h>
#include <execinfo.h>
#include <netdb.h>
#include <pthread.h>
#include <sys/socket.h>
#include <unistd.h>
#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <map>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>

#include "DLS27MultiplayerEngine.h"
#include "MachORebind.hpp"
#include "SandboxAssetDelivery.h"
#include "SandboxDatabase.hpp"
#include "SandboxEntitlementsCompat.h"
#include "SandboxOverlay.h"
#include "SandboxServer.hpp"

#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"

namespace {

std::atomic<uint16_t> g_loopback_port{0};
std::atomic<bool> g_active_local_tls{false};

// ==================== BSD Socket & Security Trust Hooks ====================

int (*orig_getaddrinfo)(const char*, const char*, const struct addrinfo*, struct addrinfo**) = nullptr;
int (*orig_connect)(int, const struct sockaddr*, socklen_t) = nullptr;
bool (*orig_SecTrustEvaluateWithError)(SecTrustRef, CFErrorRef*) = nullptr;
OSStatus (*orig_SecTrustEvaluate)(SecTrustRef, SecTrustResultType*) = nullptr;

// ==================== SecureTransport C Symbol Pointers ====================

OSStatus (*orig_SSLSetIOFuncs)(SSLContextRef, SSLReadFunc, SSLWriteFunc) = nullptr;
OSStatus (*orig_SSLSetConnection)(SSLContextRef, SSLConnectionRef) = nullptr;
OSStatus (*orig_SSLSetPeerDomainName)(SSLContextRef, const char*, size_t) = nullptr;
OSStatus (*orig_SSLHandshake)(SSLContextRef) = nullptr;
OSStatus (*orig_SSLWrite)(SSLContextRef, const void*, size_t, size_t*) = nullptr;
OSStatus (*orig_SSLRead)(SSLContextRef, void*, size_t, size_t*) = nullptr;
OSStatus (*orig_SSLGetBufferedReadSize)(SSLContextRef, size_t*) = nullptr;
OSStatus (*orig_SSLClose)(SSLContextRef) = nullptr;

struct SSLContextState {
    SSLReadFunc orig_read_func{nullptr};
    SSLWriteFunc orig_write_func{nullptr};
    SSLConnectionRef connection{nullptr};
    std::string peer_domain;
    bool is_local_plaintext_bypass{false};
    bool capture_enabled{false};
};

std::mutex g_ssl_mtx;
std::unordered_map<SSLContextRef, SSLContextState> g_ssl_states;

int hook_getaddrinfo(const char* nodename,
                     const char* servname,
                     const struct addrinfo* hints,
                     struct addrinfo** res) {
    if (nodename != nullptr) {
        auto& trace = sandbox::server::BootTraceLogger::Instance();
        trace.IncrementDnsCount();

        if (sandbox::server::SandboxConfigManager::Instance().ShouldInterceptDnsHost(nodename)) {
            trace.Log("DNS", std::string("getaddrinfo(") + nodename + ") -> local_sandbox beacon");
            std::string beacon_ip = sandbox::server::SandboxConfigManager::Instance().GetBeaconIP();
            struct addrinfo local_hints{};
            if (hints != nullptr) {
                local_hints = *hints;
            }
            local_hints.ai_family = AF_INET;
            local_hints.ai_flags = 0;
            return orig_getaddrinfo(beacon_ip.c_str(), servname, &local_hints, res);
        }

        if (sandbox::server::SandboxConfigManager::Instance().ShouldCapturePeerDomain(nodename)) {
            trace.Log("DNS", std::string("getaddrinfo(") + nodename + ") -> passthrough");
        }
    }
    return orig_getaddrinfo(nodename, servname, hints, res);
}

int hook_connect(int sockfd, const struct sockaddr* addr, socklen_t addrlen) {
    if (addr != nullptr && addr->sa_family == AF_INET &&
        sandbox::server::SandboxConfigManager::Instance().GetSandboxMode() ==
            sandbox::server::SandboxMode::kLocalSandbox) {
        const auto* sin = reinterpret_cast<const struct sockaddr_in*>(addr);
        std::string beacon_ip = sandbox::server::SandboxConfigManager::Instance().GetBeaconIP();
        in_addr_t beacon_addr = inet_addr(beacon_ip.c_str());

        if (beacon_addr != INADDR_NONE && sin->sin_addr.s_addr == beacon_addr) {
            struct sockaddr_in redirected = *sin;
            redirected.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            uint16_t orig_port = ntohs(sin->sin_port);
            if (orig_port == 443 || orig_port == 8443) {
                g_active_local_tls.store(true, std::memory_order_relaxed);
            }
            uint16_t target_port = g_loopback_port.load(std::memory_order_acquire);
            redirected.sin_port = htons(target_port);
            return orig_connect(sockfd,
                                reinterpret_cast<const struct sockaddr*>(&redirected),
                                sizeof(redirected));
        }
    }
    return orig_connect(sockfd, addr, addrlen);
}

bool hook_SecTrustEvaluateWithError(SecTrustRef trust, CFErrorRef* error) {
    if (sandbox::server::SandboxConfigManager::Instance().GetSandboxMode() ==
            sandbox::server::SandboxMode::kLocalSandbox &&
        g_active_local_tls.load(std::memory_order_relaxed)) {
        if (error != nullptr) *error = nullptr;
        return true;
    }
    return orig_SecTrustEvaluateWithError ? orig_SecTrustEvaluateWithError(trust, error) : true;
}

OSStatus hook_SecTrustEvaluate(SecTrustRef trust, SecTrustResultType* result) {
    if (sandbox::server::SandboxConfigManager::Instance().GetSandboxMode() ==
            sandbox::server::SandboxMode::kLocalSandbox &&
        g_active_local_tls.load(std::memory_order_relaxed)) {
        if (result != nullptr) *result = kSecTrustResultProceed;
        return errSecSuccess;
    }
    return orig_SecTrustEvaluate ? orig_SecTrustEvaluate(trust, result) : errSecSuccess;
}

OSStatus hook_SSLSetIOFuncs(SSLContextRef context, SSLReadFunc readFunc, SSLWriteFunc writeFunc) {
    if (context != nullptr) {
        std::lock_guard<std::mutex> lk(g_ssl_mtx);
        auto& st = g_ssl_states[context];
        st.orig_read_func  = readFunc;
        st.orig_write_func = writeFunc;
    }
    return orig_SSLSetIOFuncs ? orig_SSLSetIOFuncs(context, readFunc, writeFunc) : errSecParam;
}

OSStatus hook_SSLSetConnection(SSLContextRef context, SSLConnectionRef connection) {
    if (context != nullptr) {
        std::lock_guard<std::mutex> lk(g_ssl_mtx);
        g_ssl_states[context].connection = connection;
    }
    return orig_SSLSetConnection ? orig_SSLSetConnection(context, connection) : errSecParam;
}

OSStatus hook_SSLSetPeerDomainName(SSLContextRef context, const char* peerName, size_t peerNameLen) {
    if (context != nullptr && peerName != nullptr && peerNameLen > 0) {
        std::string domain(peerName, peerNameLen);
        while (!domain.empty() && domain.back() == '\0') {
            domain.pop_back();
        }
        auto& cfg = sandbox::server::SandboxConfigManager::Instance();
        bool local_bypass = cfg.ShouldInterceptLocalSandboxDomain(domain);
        bool cap_enabled  = (!local_bypass &&
                             cfg.GetSandboxMode() == sandbox::server::SandboxMode::kPassthroughCapture &&
                             cfg.ShouldCapturePeerDomain(domain));

        sandbox::server::BootTraceLogger::Instance().Log(
            "SSL", "SSLSetPeerDomainName(" + domain + ") bypass=" +
            (local_bypass ? "1" : "0") + " capture=" + (cap_enabled ? "1" : "0"));

        std::lock_guard<std::mutex> lk(g_ssl_mtx);
        auto& st = g_ssl_states[context];
        st.peer_domain               = std::move(domain);
        st.is_local_plaintext_bypass = local_bypass;
        st.capture_enabled           = cap_enabled;
    }
    return orig_SSLSetPeerDomainName
               ? orig_SSLSetPeerDomainName(context, peerName, peerNameLen)
               : errSecParam;
}

OSStatus hook_SSLHandshake(SSLContextRef context) {
    bool local_bypass = false;
    if (context != nullptr) {
        std::lock_guard<std::mutex> lk(g_ssl_mtx);
        auto it = g_ssl_states.find(context);
        if (it != g_ssl_states.end()) {
            local_bypass = it->second.is_local_plaintext_bypass;
        }
    }
    if (local_bypass) {
        return errSecSuccess;
    }
    return orig_SSLHandshake ? orig_SSLHandshake(context) : errSecParam;
}

OSStatus hook_SSLWrite(SSLContextRef context, const void* data, size_t dataLength, size_t* processed) {
    SSLContextState snap{};
    bool found = false;
    if (context != nullptr) {
        std::lock_guard<std::mutex> lk(g_ssl_mtx);
        auto it = g_ssl_states.find(context);
        if (it != g_ssl_states.end()) {
            snap = it->second;
            found = true;
        }
    }

    if (found && snap.is_local_plaintext_bypass && snap.orig_write_func != nullptr && snap.connection != nullptr) {
        if (dataLength == 0) {
            if (processed != nullptr) *processed = 0;
            return errSecSuccess;
        }
        size_t io_len = dataLength;
        OSStatus st = snap.orig_write_func(snap.connection, data, &io_len);
        if (processed != nullptr) *processed = io_len;
        return st;
    }

    OSStatus st = orig_SSLWrite ? orig_SSLWrite(context, data, dataLength, processed) : errSecParam;
    if (found && snap.capture_enabled && processed != nullptr && *processed > 0 && data != nullptr) {
        sandbox::server::SecureTransportCaptureManager::Instance().OnWritePlaintext(
            reinterpret_cast<uintptr_t>(context),
            snap.peer_domain,
            reinterpret_cast<const char*>(data),
            *processed);
    }
    return st;
}

OSStatus hook_SSLRead(SSLContextRef context, void* data, size_t dataLength, size_t* processed) {
    SSLContextState snap{};
    bool found = false;
    if (context != nullptr) {
        std::lock_guard<std::mutex> lk(g_ssl_mtx);
        auto it = g_ssl_states.find(context);
        if (it != g_ssl_states.end()) {
            snap = it->second;
            found = true;
        }
    }

    if (found && snap.is_local_plaintext_bypass && snap.orig_read_func != nullptr && snap.connection != nullptr) {
        if (dataLength == 0) {
            if (processed != nullptr) *processed = 0;
            return errSecSuccess;
        }
        size_t io_len = dataLength;
        OSStatus st = snap.orig_read_func(snap.connection, data, &io_len);
        if (processed != nullptr) *processed = io_len;
        return st;
    }

    OSStatus st = orig_SSLRead ? orig_SSLRead(context, data, dataLength, processed) : errSecParam;
    if (found && snap.capture_enabled) {
        if (processed != nullptr && *processed > 0 && data != nullptr) {
            sandbox::server::SecureTransportCaptureManager::Instance().OnReadPlaintext(
                reinterpret_cast<uintptr_t>(context),
                snap.peer_domain,
                reinterpret_cast<const char*>(data),
                *processed);
        }
        if (st == errSSLClosedGraceful || st == errSSLClosedAbort) {
            sandbox::server::SecureTransportCaptureManager::Instance().OnContextClosed(
                reinterpret_cast<uintptr_t>(context));
        }
    }
    return st;
}

OSStatus hook_SSLGetBufferedReadSize(SSLContextRef context, size_t* bufferSize) {
    bool local_bypass = false;
    if (context != nullptr) {
        std::lock_guard<std::mutex> lk(g_ssl_mtx);
        auto it = g_ssl_states.find(context);
        if (it != g_ssl_states.end()) {
            local_bypass = it->second.is_local_plaintext_bypass;
        }
    }
    if (local_bypass) {
        if (bufferSize != nullptr) *bufferSize = 0;
        return errSecSuccess;
    }
    return orig_SSLGetBufferedReadSize ? orig_SSLGetBufferedReadSize(context, bufferSize) : errSecParam;
}

OSStatus hook_SSLClose(SSLContextRef context) {
    bool local_bypass = false;
    if (context != nullptr) {
        {
            std::lock_guard<std::mutex> lk(g_ssl_mtx);
            auto it = g_ssl_states.find(context);
            if (it != g_ssl_states.end()) {
                local_bypass = it->second.is_local_plaintext_bypass;
                g_ssl_states.erase(it);
            }
        }
        sandbox::server::SecureTransportCaptureManager::Instance().OnContextClosed(
            reinterpret_cast<uintptr_t>(context));
    }
    if (local_bypass) {
        return errSecSuccess;
    }
    return orig_SSLClose ? orig_SSLClose(context) : errSecSuccess;
}

} // namespace

#pragma clang diagnostic pop

// ==================== Objective-C NSURLSession & NSURLProtocol Interceptor ====================

static NSArray<Class>* (*orig_session_protocolClasses)(id, SEL) = nullptr;
static NSURLSession* (*orig_sessionWithConfigDelegateQueue)(id, SEL, NSURLSessionConfiguration*, id<NSURLSessionDelegate>, NSOperationQueue*) = nullptr;
static NSURLSession* (*orig_sharedSession)(id, SEL) = nullptr;

@interface DLS2027SandboxURLProtocol : NSURLProtocol
@property (nonatomic, strong) NSURLSessionDataTask *forwardTask;
@end

static const char kCleanPassthroughConfigAssocKey = 0;

extern "C" void SandboxMarkCleanURLSessionConfiguration(NSURLSessionConfiguration *cfg) {
    if (cfg != nil) {
        objc_setAssociatedObject(cfg, &kCleanPassthroughConfigAssocKey, @YES, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    }
}

static NSURLSession* GetCleanPassthroughNSURLSession(void) {
    static NSURLSession *s_cleanSession = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        NSURLSessionConfiguration *cleanCfg = [NSURLSessionConfiguration ephemeralSessionConfiguration];
        objc_setAssociatedObject(cleanCfg, &kCleanPassthroughConfigAssocKey, @YES, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
        NSMutableArray<Class> *filtered = [NSMutableArray array];
        for (Class cls in cleanCfg.protocolClasses) {
            if (cls != [DLS2027SandboxURLProtocol class]) {
                [filtered addObject:cls];
            }
        }
        cleanCfg.protocolClasses = filtered;
        s_cleanSession = [NSURLSession sessionWithConfiguration:cleanCfg];
    });
    return s_cleanSession;
}

@implementation DLS2027SandboxURLProtocol

+ (BOOL)canInitWithRequest:(NSURLRequest *)request {
    if ([NSURLProtocol propertyForKey:@"DLS2027SandboxHandled" inRequest:request]) {
        return NO;
    }
    NSString *scheme = request.URL.scheme.lowercaseString;
    if (![scheme isEqualToString:@"http"] && ![scheme isEqualToString:@"https"]) {
        return NO;
    }
    NSString *host = request.URL.host;
    if (host.length == 0) {
        return NO;
    }
    NSString *path = request.URL.path.length > 0 ? request.URL.path : @"/";
    std::string stdHost = host.UTF8String;
    std::string stdPath = path.UTF8String;

    auto& cfg = sandbox::server::SandboxConfigManager::Instance();
    return cfg.ShouldInterceptUrlProtocol(stdHost, stdPath) ? YES : NO;
}

+ (NSURLRequest *)canonicalRequestForRequest:(NSURLRequest *)request {
    return request;
}

- (void)completeWithLocalDispatchForMethod:(const std::string &)method
                                      host:(const std::string &)host
                                      path:(const std::string &)path
                                     query:(const std::string &)query
                                   headers:(const std::map<std::string, std::string> &)reqHeaders
                                      body:(const std::string &)reqBodyStr {
    sandbox::server::HttpRequestContext ctx;
    ctx.transport = "NSURLProtocol";
    ctx.method    = method;
    ctx.host      = host;
    ctx.raw_path  = path;
    ctx.query     = query;
    ctx.headers   = reqHeaders;
    ctx.body      = reqBodyStr;

    auto pkt = sandbox::server::SandboxRouter::Instance().Dispatch(ctx);

    NSString *contentType = [NSString stringWithUTF8String:pkt.content_type.c_str()];
    if (contentType.length == 0) {
        contentType = @"application/json";
    }
    std::string rfcDate = sandbox::server::codec::BuildHttpRfc1123DateUtc();
    NSString *dateStr   = [NSString stringWithUTF8String:rfcDate.c_str()] ?: @"Sun, 27 Dec 2026 22:00:00 GMT";
    NSString *lenStr    = [NSString stringWithFormat:@"%lu", static_cast<unsigned long>(pkt.body.size())];

    NSDictionary<NSString *, NSString *> *respHeaders = @{
        @"Content-Type": contentType,
        @"Content-Length": lenStr,
        @"Date": dateStr,
        @"X-Sandbox-Backend": @"DLS2027-v5.1-ARM64",
        @"X-Sandbox-Route-Matched": pkt.matched_route ? @"1" : @"0"
    };

    NSHTTPURLResponse *httpResp = [[NSHTTPURLResponse alloc]
        initWithURL:self.request.URL
         statusCode:pkt.status_code
        HTTPVersion:@"HTTP/1.1"
       headerFields:respHeaders];

    NSData *respData = [NSData dataWithBytes:pkt.body.data() length:pkt.body.size()];
    [self.client URLProtocol:self didReceiveResponse:httpResp cacheStoragePolicy:NSURLCacheStorageNotAllowed];
    [self.client URLProtocol:self didLoadData:respData];
    [self.client URLProtocolDidFinishLoading:self];
}

- (void)startLoading {
    NSData *bodyData = self.request.HTTPBody;
    if (bodyData == nil && self.request.HTTPBodyStream != nil) {
        NSInputStream *stream = self.request.HTTPBodyStream;
        [stream open];
        NSMutableData *accum = [NSMutableData data];
        uint8_t buffer[4096];
        while (true) {
            NSInteger readBytes = [stream read:buffer maxLength:sizeof(buffer)];
            if (readBytes > 0) {
                [accum appendBytes:buffer length:static_cast<NSUInteger>(readBytes)];
            } else {
                break;
            }
        }
        [stream close];
        bodyData = accum;
    }

    std::string method = self.request.HTTPMethod ? self.request.HTTPMethod.UTF8String : "GET";
    std::string host   = self.request.URL.host ? self.request.URL.host.UTF8String : "";
    std::string path   = self.request.URL.path.length > 0 ? self.request.URL.path.UTF8String : "/";
    std::string query  = self.request.URL.query ? self.request.URL.query.UTF8String : "";
    std::string fullUri = query.empty() ? path : (path + "?" + query);

    std::map<std::string, std::string> reqHeaders;
    NSDictionary<NSString *, NSString *> *hdrs = self.request.allHTTPHeaderFields;
    for (NSString *k in hdrs) {
        NSString *v = hdrs[k];
        if (k && v) {
            reqHeaders[k.UTF8String] = v.UTF8String;
        }
    }

    std::string reqBodyStr;
    if (bodyData != nil && bodyData.length > 0) {
        reqBodyStr.assign(reinterpret_cast<const char *>(bodyData.bytes), bodyData.length);
    }

    auto& cfg = sandbox::server::SandboxConfigManager::Instance();
    const auto mode = cfg.GetSandboxMode();
    const std::string canonical = cfg.ResolveCanonicalRoute(path);

    bool forwardOnline      = false;
    bool isSmartBootstrap   = false;
    bool fallbackLocalOnErr = false;

    if (mode == sandbox::server::SandboxMode::kPassthroughCapture) {
        forwardOnline = true;
    } else if (mode == sandbox::server::SandboxMode::kSmartAuto) {
        if (canonical == "/internal/dls_frontline") {
            std::string txType;
            if (sandbox::dls27::DLS27PrDEngine::Instance().ShouldBootstrapViaServer(reqBodyStr, txType)) {
                forwardOnline      = true;
                isSmartBootstrap   = true;
                fallbackLocalOnErr = true;
                sandbox::server::BootTraceLogger::Instance().Log(
                    "SMART_BOOT", "Bootstrap TX=" + txType + " via server -> inject full resources");
            } else {
                forwardOnline = false;
            }
        } else if (canonical == "/internal/iap_validation" || canonical == "/dls7/DeviceOnlineCheck.txt") {
            forwardOnline = false;
        } else {
            // /AssetDelivery and auxiliary endpoints forward to CDN, with offline local fallback
            forwardOnline      = true;
            fallbackLocalOnErr = true;
        }
    }

    if (forwardOnline) {
        sandbox::server::BootTraceLogger::Instance().Log(
            isSmartBootstrap ? "NSURL_BOOT" : "NSURL_PASS",
            method + " https://" + host + fullUri);

        NSMutableURLRequest *forwardReq = [self.request mutableCopy];
        [NSURLProtocol setProperty:@YES forKey:@"DLS2027SandboxHandled" inRequest:forwardReq];
        if (bodyData != nil) {
            forwardReq.HTTPBodyStream = nil;
            forwardReq.HTTPBody = bodyData;
        }

        DLS2027SandboxURLProtocol * __weak weakSelf = self;
        NSURLSession *cleanSession = GetCleanPassthroughNSURLSession();
        self.forwardTask = [cleanSession dataTaskWithRequest:forwardReq
                                           completionHandler:^(NSData *data, NSURLResponse *response, NSError *error) {
            DLS2027SandboxURLProtocol *strongSelf = weakSelf;
            if (!strongSelf) return;

            if (error != nil) {
                std::string errMsg = error.localizedDescription ? error.localizedDescription.UTF8String : "error";
                sandbox::server::BootTraceLogger::Instance().Log(
                    "NSURL_ERR", host + fullUri + " -> " + errMsg +
                    (fallbackLocalOnErr ? " (offline fallback -> local engine)" : ""));
                if (fallbackLocalOnErr) {
                    [strongSelf completeWithLocalDispatchForMethod:method
                                                              host:host
                                                              path:path
                                                             query:query
                                                           headers:reqHeaders
                                                              body:reqBodyStr];
                    return;
                }
                [strongSelf.client URLProtocol:strongSelf didFailWithError:error];
                return;
            }

            int statusCode = 200;
            std::map<std::string, std::string> respHeaders;
            if ([response isKindOfClass:[NSHTTPURLResponse class]]) {
                NSHTTPURLResponse *httpResp = (NSHTTPURLResponse *)response;
                statusCode = static_cast<int>(httpResp.statusCode);
                NSDictionary *rh = httpResp.allHeaderFields;
                for (id key in rh) {
                    id val = rh[key];
                    NSString *ks = [key description];
                    NSString *vs = [val description];
                    if (ks && vs) {
                        respHeaders[ks.UTF8String] = vs.UTF8String;
                    }
                }
            }

            std::string respBodyStr;
            if (data != nil && data.length > 0) {
                respBodyStr.assign(reinterpret_cast<const char *>(data.bytes), data.length);
            }

            sandbox::server::SecureTransportCaptureManager::Instance().RecordExternalCapturedPair(
                "NSURLProtocol", host, method, fullUri,
                reqHeaders, reqBodyStr,
                statusCode, respHeaders, respBodyStr);

            if (isSmartBootstrap) {
                if (statusCode == 200 && !respBodyStr.empty()) {
                    std::string mutatedBody;
                    std::string serverTr;
                    const auto action = sandbox::dls27::DLS27PrDEngine::Instance().OnBootstrapServerResponse(
                        reqBodyStr, respBodyStr, mutatedBody, serverTr);

                    if (action == sandbox::dls27::DLS27PrDEngine::BootstrapInterceptAction::kDeliverMutatedSuccess &&
                        !mutatedBody.empty()) {
                        NSData *mutatedData = [NSData dataWithBytes:mutatedBody.data() length:mutatedBody.size()];
                        std::string srvDate = sandbox::server::codec::FindHeaderCaseInsensitive(respHeaders, "date");
                        if (srvDate.empty()) {
                            srvDate = sandbox::server::codec::BuildHttpRfc1123DateUtc();
                        }
                        NSString *dateHdr = [NSString stringWithUTF8String:srvDate.c_str()] ?: @"Sun, 27 Dec 2026 22:00:00 GMT";
                        NSString *lenHdr  = [NSString stringWithFormat:@"%lu", static_cast<unsigned long>(mutatedData.length)];
                        NSDictionary<NSString *, NSString *> *cleanHdrs = @{
                            @"Content-Type": @"application/json",
                            @"Content-Length": lenHdr,
                            @"Date": dateHdr,
                            @"X-Sandbox-Backend": @"DLS2027-v5.1-SmartBootstrap"
                        };
                        NSHTTPURLResponse *cleanResp = [[NSHTTPURLResponse alloc]
                            initWithURL:strongSelf.request.URL
                             statusCode:200
                            HTTPVersion:@"HTTP/1.1"
                           headerFields:cleanHdrs];
                        sandbox::server::BootTraceLogger::Instance().Log(
                            "SMART_BOOT", "Injected 88M Coins + 888K Gems + 999 Staff + Full Feature Unlocks (" +
                            std::to_string(mutatedBody.size()) + "B)");
                        [strongSelf.client URLProtocol:strongSelf
                                    didReceiveResponse:cleanResp
                                    cacheStoragePolicy:NSURLCacheStorageNotAllowed];
                        [strongSelf.client URLProtocol:strongSelf didLoadData:mutatedData];
                        [strongSelf.client URLProtocolDidFinishLoading:strongSelf];
                        return;
                    }

                    if (action == sandbox::dls27::DLS27PrDEngine::BootstrapInterceptAction::kFallbackToLocalAuthority) {
                        sandbox::server::BootTraceLogger::Instance().Log(
                            "SMART_TAKEOVER", "Server returned TR=" + serverTr +
                            " -> seamless local authority takeover (TR=SUCCESS)");
                        [strongSelf completeWithLocalDispatchForMethod:method
                                                                  host:host
                                                                  path:path
                                                                 query:query
                                                               headers:reqHeaders
                                                                  body:reqBodyStr];
                        return;
                    }
                    // `kForwardOriginalSuccess`: fall through to deliver untouched official `NEWUSER` response
                } else {
                    sandbox::server::BootTraceLogger::Instance().Log(
                        "SMART_TAKEOVER", "Server returned HTTP " + std::to_string(statusCode) +
                        " -> seamless local authority takeover (TR=SUCCESS)");
                    [strongSelf completeWithLocalDispatchForMethod:method
                                                              host:host
                                                              path:path
                                                             query:query
                                                           headers:reqHeaders
                                                              body:reqBodyStr];
                    return;
                }
            }

            if (response != nil) {
                [strongSelf.client URLProtocol:strongSelf
                            didReceiveResponse:response
                            cacheStoragePolicy:NSURLCacheStorageNotAllowed];
            }
            if (data != nil && data.length > 0) {
                [strongSelf.client URLProtocol:strongSelf didLoadData:data];
            }
            [strongSelf.client URLProtocolDidFinishLoading:strongSelf];
        }];
        [self.forwardTask resume];
        return;
    }

    // Authoritative Local Sandbox / Smart-Auto Local Dispatch
    sandbox::server::BootTraceLogger::Instance().Log(
        "NSURL_SANDBOX", method + " https://" + host + fullUri);

    [self completeWithLocalDispatchForMethod:method
                                        host:host
                                        path:path
                                       query:query
                                     headers:reqHeaders
                                        body:reqBodyStr];
}

- (void)stopLoading {
    if (self.forwardTask != nil) {
        [self.forwardTask cancel];
        self.forwardTask = nil;
    }
}

@end

static NSArray<Class>* swizzled_session_protocolClasses(id self, SEL _cmd) {
    NSArray<Class> *existing = orig_session_protocolClasses ? orig_session_protocolClasses(self, _cmd) : @[];
    if (self != nil && objc_getAssociatedObject(self, &kCleanPassthroughConfigAssocKey) != nil) {
        return existing;
    }
    // CRITICAL: Never inject custom NSURLProtocol into background NSURLSessionConfiguration!
    // Ad SDKs (Vungle/AppLovin/AdMob) create background sessions ~0.3s after launch; CFNetwork traps
    // when serializing non-system protocol classes over XPC to nsurlsessiond.
    if ([self isKindOfClass:[NSURLSessionConfiguration class]]) {
        NSString *bgId = [(NSURLSessionConfiguration *)self identifier];
        if (bgId != nil && bgId.length > 0) {
            return existing;
        }
    }
    NSMutableArray<Class> *merged = [NSMutableArray arrayWithObject:[DLS2027SandboxURLProtocol class]];
    for (Class cls in existing) {
        if (cls != [DLS2027SandboxURLProtocol class]) {
            [merged addObject:cls];
        }
    }
    return merged;
}

static void InstallCrashDiagnosticsHandlers(void) {
    NSSetUncaughtExceptionHandler([](NSException *exception) {
        std::string name = exception.name ? exception.name.UTF8String : "UnknownException";
        std::string reason = exception.reason ? exception.reason.UTF8String : "no reason";
        NSString *stackStr = [[exception callStackSymbols] componentsJoinedByString:@" | "];
        std::string stack = stackStr ? stackStr.UTF8String : "";
        sandbox::server::BootTraceLogger::Instance().Log(
            "CRASH_EXC", name + ": " + reason + " || Stack: " + stack);
    });

    static auto sigHandler = +[](int sig, siginfo_t *info, __unused void *uap) {
        void *frames[24]{};
        int count = backtrace(frames, 24);
        std::string traceStr = "sig=" + std::to_string(sig) +
                               " addr=" + std::to_string(reinterpret_cast<uintptr_t>(info ? info->si_addr : nullptr));
        for (int i = 0; i < count && i < 12; ++i) {
            Dl_info dli{};
            if (dladdr(frames[i], &dli) != 0 && dli.dli_fname != nullptr) {
                const char *slash = std::strrchr(dli.dli_fname, '/');
                const char *base = slash ? (slash + 1) : dli.dli_fname;
                uintptr_t off = reinterpret_cast<uintptr_t>(frames[i]) - reinterpret_cast<uintptr_t>(dli.dli_fbase);
                char buf[96];
                std::snprintf(buf, sizeof(buf), " #%d:%s+0x%lx", i, base, static_cast<unsigned long>(off));
                traceStr += buf;
            }
        }
        sandbox::server::BootTraceLogger::Instance().Log("CRASH_SIG", traceStr);
        std::signal(sig, SIG_DFL);
        std::raise(sig);
    };

    const int kSigs[] = {SIGABRT, SIGSEGV, SIGBUS, SIGILL, SIGTRAP};
    for (int s : kSigs) {
        struct sigaction sa{};
        sa.sa_sigaction = sigHandler;
        sa.sa_flags = SA_SIGINFO | SA_RESETHAND;
        sigaction(s, &sa, nullptr);
    }
}

static void InstallNSURLSessionInterception() {
    [NSURLProtocol registerClass:[DLS2027SandboxURLProtocol class]];

    Class cfgClass = [NSURLSessionConfiguration class];
    Method protoMethod = class_getInstanceMethod(cfgClass, @selector(protocolClasses));
    if (protoMethod != nullptr) {
        orig_session_protocolClasses = reinterpret_cast<NSArray<Class>* (*)(id, SEL)>(
            method_setImplementation(protoMethod, reinterpret_cast<IMP>(swizzled_session_protocolClasses)));
    }

    sandbox::server::BootTraceLogger::Instance().Log(
        "NSURLSession", "Swizzled protocolClasses (background sessions exempted)");
}

// ==================== Dynamic Library Constructor Entry ====================

__attribute__((constructor))
static void DLS2027LocalSandboxConstructor(void) {
    @autoreleasepool {
        std::signal(SIGPIPE, SIG_IGN);

        NSArray<NSString *> *docPaths =
            NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES);
        NSString *docRoot = docPaths.firstObject;
        if (docRoot.length == 0) {
            docRoot = NSTemporaryDirectory();
        }

        NSString *sandboxRoot = [docRoot stringByAppendingPathComponent:@"LocalSandbox"];
        NSFileManager *fm = [NSFileManager defaultManager];
        NSArray<NSString *> *subDirs = @[
            @"presets",
            @"logs",
            @"captures",
            @"Exports",
            @"Imports",
            @"GameSaves/Restore"
        ];
        for (NSString *sub in subDirs) {
            [fm createDirectoryAtPath:[sandboxRoot stringByAppendingPathComponent:sub]
          withIntermediateDirectories:YES
                           attributes:nil
                                error:nil];
        }

        std::string bootTracePath = std::string(sandboxRoot.UTF8String) + "/logs/boot_trace.log";
        sandbox::server::BootTraceLogger::Instance().Initialize(bootTracePath);
        InstallCrashDiagnosticsHandlers();

        NSString *bundlePresetsPath = [[[NSBundle mainBundle] bundlePath] stringByAppendingPathComponent:@"presets"];
        BOOL isDir = NO;
        std::string bundlePresetsStd;
        if ([fm fileExistsAtPath:bundlePresetsPath isDirectory:&isDir] && isDir) {
            bundlePresetsStd = bundlePresetsPath.UTF8String;
        }

        NSArray<NSString *> *appSupPaths =
            NSSearchPathForDirectoriesInDomains(NSApplicationSupportDirectory, NSUserDomainMask, YES);
        NSString *appSupRoot = appSupPaths.firstObject ?: @"";
        if (appSupRoot.length > 0) {
            [fm createDirectoryAtPath:appSupRoot withIntermediateDirectories:YES attributes:nil error:nil];
        }

        // 0. Pre-main Native ODR 4-CDN AssetDelivery Initialization:
        //    Purges any legacy `SUPPORT:AssetPack_Config.dat` override so `FTTAssetDelivery::Init`
        //    uses iOS-native `CFTTAssetPack_iPhone`, and arms 4-CDN streaming ODR + NSBundle `.pak` hooks.
        SandboxSeedNativeAwsAssetPackConfig(appSupRoot.length > 0 ? appSupRoot.UTF8String : "");
        SandboxInstallAssetDeliveryBridgeHooks();

        // 1. Seed configs/DB & synchronously bind ephemeral loopback socket port (< 2ms)
        uint16_t boundPort = 0;
        sandbox::server::SandboxHttpServer::Instance().PreparePort(
            sandboxRoot.UTF8String, bundlePresetsStd, boundPort);
        g_loopback_port.store(boundPort, std::memory_order_release);

        // 1b. Initialize DLS27 v27.040 PrDEngine (auto-imports existing DOCS:RemoteProfile.dat via XXTEA if present)
        sandbox::dls27::DLS27PrDEngine::Instance().Initialize(
            sandboxRoot.UTF8String,
            docRoot.UTF8String,
            appSupRoot.length > 0 ? appSupRoot.UTF8String : "");
        auto prdSnap = sandbox::dls27::DLS27PrDEngine::Instance().GetOverlaySnapshot();
        sandbox::server::BootTraceLogger::Instance().Log(
            "Server", "Mode=" + sandbox::server::SandboxConfigManager::Instance().GetSandboxModeString() +
            " LoopbackPort=" + std::to_string(boundPort) +
            " CareerReady=" + (prdSnap.initialized ? "1" : "0") +
            " Club=" + prdSnap.club_name);

        // 2. Install Non-Jailbroken W^X compliant BSD Socket + SecureTransport + ObjC URLProtocol hooks
        sandbox::hook::InstallRebindings({
            {"getaddrinfo", reinterpret_cast<void*>(&hook_getaddrinfo), reinterpret_cast<void**>(&orig_getaddrinfo)},
            {"connect", reinterpret_cast<void*>(&hook_connect), reinterpret_cast<void**>(&orig_connect)},
            {"SecTrustEvaluateWithError", reinterpret_cast<void*>(&hook_SecTrustEvaluateWithError), reinterpret_cast<void**>(&orig_SecTrustEvaluateWithError)},
            {"SecTrustEvaluate", reinterpret_cast<void*>(&hook_SecTrustEvaluate), reinterpret_cast<void**>(&orig_SecTrustEvaluate)},
            {"SSLSetIOFuncs", reinterpret_cast<void*>(&hook_SSLSetIOFuncs), reinterpret_cast<void**>(&orig_SSLSetIOFuncs)},
            {"SSLSetConnection", reinterpret_cast<void*>(&hook_SSLSetConnection), reinterpret_cast<void**>(&orig_SSLSetConnection)},
            {"SSLSetPeerDomainName", reinterpret_cast<void*>(&hook_SSLSetPeerDomainName), reinterpret_cast<void**>(&orig_SSLSetPeerDomainName)},
            {"SSLHandshake", reinterpret_cast<void*>(&hook_SSLHandshake), reinterpret_cast<void**>(&orig_SSLHandshake)},
            {"SSLWrite", reinterpret_cast<void*>(&hook_SSLWrite), reinterpret_cast<void**>(&orig_SSLWrite)},
            {"SSLRead", reinterpret_cast<void*>(&hook_SSLRead), reinterpret_cast<void**>(&orig_SSLRead)},
            {"SSLGetBufferedReadSize", reinterpret_cast<void*>(&hook_SSLGetBufferedReadSize), reinterpret_cast<void**>(&orig_SSLGetBufferedReadSize)},
            {"SSLClose", reinterpret_cast<void*>(&hook_SSLClose), reinterpret_cast<void**>(&orig_SSLClose)}
        });
        InstallNSURLSessionInterception();

        // 3. Install Sideload Re-Signed Entitlement, ODR & Solo Multiplayer Compatibility Hooks
        InstallSandboxEntitlementsCompatHooks();
        sandbox::mp::DLS27MultiplayerEngine::Instance().InitializeHooks();

        // 4. Spawn background microservice event loop without blocking main UI / Metal render thread
        std::thread([]() {
            pthread_setname_np("com.dls2027.qa.localsandbox");
            sandbox::server::SandboxHttpServer::Instance().RunLoop();
        }).detach();

        // 5. Defer UIKit floating QA console attachment until UIApplication finishes launching
        [[NSNotificationCenter defaultCenter]
            addObserverForName:UIApplicationDidFinishLaunchingNotification
                        object:nil
                         queue:[NSOperationQueue mainQueue]
                    usingBlock:^(__unused NSNotification *note) {
                        sandbox::server::BootTraceLogger::Instance().Log(
                            "UIKit", "UIApplicationDidFinishLaunchingNotification received");
                        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.8 * NSEC_PER_SEC)),
                                       dispatch_get_main_queue(), ^{
                            [SandboxOverlayManager installOverlayGesture];
                        });
                    }];
    }
}

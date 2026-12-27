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
#include <netdb.h>
#include <pthread.h>
#include <sys/socket.h>
#include <atomic>
#include <cstdint>
#include <map>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>

#include "MachORebind.hpp"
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
            local_hints.ai_flags &= ~AI_NUMERICHOST;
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

static NSURLSession* GetCleanPassthroughNSURLSession(void) {
    static NSURLSession *s_cleanSession = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        NSURLSessionConfiguration *cleanCfg = [NSURLSessionConfiguration ephemeralSessionConfiguration];
        NSMutableArray<Class> *filtered = [NSMutableArray array];
        for (Class cls in cleanCfg.protocolClasses) {
            if (cls != [DLS2027SandboxURLProtocol class]) {
                [filtered addObject:cls];
            }
        }
        cleanCfg.protocolClasses = filtered;
        if (orig_sessionWithConfigDelegateQueue != nullptr) {
            s_cleanSession = orig_sessionWithConfigDelegateQueue(
                [NSURLSession class],
                @selector(sessionWithConfiguration:delegate:delegateQueue:),
                cleanCfg, nil, nil);
        } else {
            s_cleanSession = [NSURLSession sessionWithConfiguration:cleanCfg];
        }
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
    if (cfg.GetSandboxMode() == sandbox::server::SandboxMode::kPassthroughCapture) {
        if (sandbox::server::SandboxConfigManager::IsStaticMediaPath(
                sandbox::server::codec::ToLowerCopy(stdPath))) {
            return NO;
        }
        return cfg.ShouldCapturePeerDomain(stdHost);
    }
    return cfg.ShouldInterceptRequest(stdHost, stdPath);
}

+ (NSURLRequest *)canonicalRequestForRequest:(NSURLRequest *)request {
    return request;
}

- (void)startLoading {
    NSData *bodyData = self.request.HTTPBody;
    if (bodyData == nil && self.request.HTTPBodyStream != nil) {
        NSInputStream *stream = self.request.HTTPBodyStream;
        [stream open];
        NSMutableData *accum = [NSMutableData data];
        uint8_t buffer[4096];
        while ([stream hasBytesAvailable]) {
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
    if (cfg.GetSandboxMode() == sandbox::server::SandboxMode::kPassthroughCapture) {
        sandbox::server::BootTraceLogger::Instance().Log(
            "NSURL_PASS", method + " https://" + host + fullUri);

        NSMutableURLRequest *forwardReq = [self.request mutableCopy];
        [NSURLProtocol setProperty:@YES forKey:@"DLS2027SandboxHandled" inRequest:forwardReq];
        if (forwardReq.HTTPBody == nil && bodyData != nil) {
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
                    "NSURL_ERR", host + fullUri + " -> " + errMsg);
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

    // Local Sandbox Mode
    sandbox::server::BootTraceLogger::Instance().Log(
        "NSURL_SANDBOX", method + " https://" + host + fullUri);

    sandbox::server::HttpRequestContext ctx;
    ctx.transport = "NSURLProtocol";
    ctx.method    = std::move(method);
    ctx.host      = std::move(host);
    ctx.raw_path  = std::move(path);
    ctx.query     = std::move(query);
    ctx.headers   = std::move(reqHeaders);
    ctx.body      = std::move(reqBodyStr);

    auto pkt = sandbox::server::SandboxRouter::Instance().Dispatch(ctx);

    NSString *contentType = [NSString stringWithUTF8String:pkt.content_type.c_str()];
    if (contentType.length == 0) {
        contentType = @"application/json; charset=utf-8";
    }

    NSDictionary<NSString *, NSString *> *respHeaders = @{
        @"Content-Type": contentType,
        @"X-Sandbox-Backend": @"DLS2027-InProcess-ARM64",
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

- (void)stopLoading {
    if (self.forwardTask != nil) {
        [self.forwardTask cancel];
        self.forwardTask = nil;
    }
}

@end

static NSArray<Class>* swizzled_session_protocolClasses(id self, SEL _cmd) {
    NSArray<Class> *existing = orig_session_protocolClasses ? orig_session_protocolClasses(self, _cmd) : @[];
    NSMutableArray<Class> *merged = [NSMutableArray arrayWithObject:[DLS2027SandboxURLProtocol class]];
    for (Class cls in existing) {
        if (cls != [DLS2027SandboxURLProtocol class]) {
            [merged addObject:cls];
        }
    }
    return merged;
}

static NSURLSession* swizzled_sessionWithConfiguration_delegate_queue(id self,
                                                                      SEL _cmd,
                                                                      NSURLSessionConfiguration *configuration,
                                                                      id<NSURLSessionDelegate> delegate,
                                                                      NSOperationQueue *queue) {
    NSURLSessionConfiguration *effectiveCfg = configuration;
    if (configuration != nil) {
        @try {
            NSURLSessionConfiguration *mutableCopy = [configuration copy];
            if (mutableCopy != nil) {
                NSMutableArray<Class> *protos = [NSMutableArray arrayWithObject:[DLS2027SandboxURLProtocol class]];
                for (Class cls in mutableCopy.protocolClasses) {
                    if (cls != [DLS2027SandboxURLProtocol class]) {
                        [protos addObject:cls];
                    }
                }
                mutableCopy.protocolClasses = protos;
                effectiveCfg = mutableCopy;
            }
        } @catch (__unused NSException *ex) {
            effectiveCfg = configuration;
        }
    }
    return orig_sessionWithConfigDelegateQueue
               ? orig_sessionWithConfigDelegateQueue(self, _cmd, effectiveCfg, delegate, queue)
               : nil;
}

static NSURLSession* swizzled_sharedSession(__unused id self, __unused SEL _cmd) {
    static NSURLSession *s_wrappedShared = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        NSURLSessionConfiguration *cfg = [NSURLSessionConfiguration defaultSessionConfiguration];
        cfg.protocolClasses = swizzled_session_protocolClasses(cfg, @selector(protocolClasses));
        if (orig_sessionWithConfigDelegateQueue != nullptr) {
            s_wrappedShared = orig_sessionWithConfigDelegateQueue(
                [NSURLSession class],
                @selector(sessionWithConfiguration:delegate:delegateQueue:),
                cfg, nil, nil);
        } else {
            s_wrappedShared = orig_sharedSession ? orig_sharedSession(self, _cmd) : nil;
        }
    });
    return s_wrappedShared ?: (orig_sharedSession ? orig_sharedSession(self, _cmd) : nil);
}

static void InstallNSURLSessionInterception() {
    [NSURLProtocol registerClass:[DLS2027SandboxURLProtocol class]];

    Class cfgClass = [NSURLSessionConfiguration class];
    Method protoMethod = class_getInstanceMethod(cfgClass, @selector(protocolClasses));
    if (protoMethod != nullptr) {
        orig_session_protocolClasses = reinterpret_cast<NSArray<Class>* (*)(id, SEL)>(
            method_setImplementation(protoMethod, reinterpret_cast<IMP>(swizzled_session_protocolClasses)));
    }

    Class sessionCls = [NSURLSession class];
    Method swcMethod = class_getClassMethod(sessionCls, @selector(sessionWithConfiguration:delegate:delegateQueue:));
    if (swcMethod != nullptr) {
        orig_sessionWithConfigDelegateQueue = reinterpret_cast<NSURLSession* (*)(id, SEL, NSURLSessionConfiguration*, id<NSURLSessionDelegate>, NSOperationQueue*)>(
            method_setImplementation(swcMethod, reinterpret_cast<IMP>(swizzled_sessionWithConfiguration_delegate_queue)));
    }

    Method sharedMethod = class_getClassMethod(sessionCls, @selector(sharedSession));
    if (sharedMethod != nullptr) {
        orig_sharedSession = reinterpret_cast<NSURLSession* (*)(id, SEL)>(
            method_setImplementation(sharedMethod, reinterpret_cast<IMP>(swizzled_sharedSession)));
    }

    sandbox::server::BootTraceLogger::Instance().Log(
        "NSURLSession", "Swizzled protocolClasses + sharedSession + sessionWithConfiguration");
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

        NSString *bundlePresetsPath = [[[NSBundle mainBundle] bundlePath] stringByAppendingPathComponent:@"presets"];
        BOOL isDir = NO;
        std::string bundlePresetsStd;
        if ([fm fileExistsAtPath:bundlePresetsPath isDirectory:&isDir] && isDir) {
            bundlePresetsStd = bundlePresetsPath.UTF8String;
        }

        // 1. Seed configs/DB & synchronously bind ephemeral loopback socket port (< 2ms)
        uint16_t boundPort = 0;
        sandbox::server::SandboxHttpServer::Instance().PreparePort(
            sandboxRoot.UTF8String, bundlePresetsStd, boundPort);
        g_loopback_port.store(boundPort, std::memory_order_release);
        sandbox::server::BootTraceLogger::Instance().Log(
            "Server", "Mode=" + sandbox::server::SandboxConfigManager::Instance().GetSandboxModeString() +
            " LoopbackPort=" + std::to_string(boundPort));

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

        // 3. Install Sideload Re-Signed Entitlement & ODR Compatibility Hooks
        InstallSandboxEntitlementsCompatHooks();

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

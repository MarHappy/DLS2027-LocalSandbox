// SandboxBootstrap.mm
// __attribute__((constructor)) Lifecycle Entry, Non-Jailbroken Network Rerouting
// (Mach-O GOT Rebinding + NSURLProtocol Swizzling), and Background Loopback Daemon.

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <Security/Security.h>
#import <objc/runtime.h>
#include <arpa/inet.h>
#include <csignal>
#include <netdb.h>
#include <pthread.h>
#include <sys/socket.h>
#include <atomic>
#include <map>
#include <string>
#include <thread>

#include "MachORebind.hpp"
#include "SandboxDatabase.hpp"
#include "SandboxOverlay.h"
#include "SandboxServer.hpp"

namespace {

std::atomic<uint16_t> g_loopback_port{0};
std::atomic<bool> g_active_local_tls{false};

int (*orig_getaddrinfo)(const char*, const char*, const struct addrinfo*, struct addrinfo**) = nullptr;
int (*orig_connect)(int, const struct sockaddr*, socklen_t) = nullptr;
bool (*orig_SecTrustEvaluateWithError)(SecTrustRef, CFErrorRef*) = nullptr;
OSStatus (*orig_SecTrustEvaluate)(SecTrustRef, SecTrustResultType*) = nullptr;

int hook_getaddrinfo(const char* nodename,
                     const char* servname,
                     const struct addrinfo* hints,
                     struct addrinfo** res) {
    if (nodename != nullptr &&
        sandbox::server::SandboxConfigManager::Instance().ShouldInterceptDnsHost(nodename)) {
        std::string beacon_ip = sandbox::server::SandboxConfigManager::Instance().GetBeaconIP();
        struct addrinfo local_hints{};
        if (hints != nullptr) {
            local_hints = *hints;
        }
        local_hints.ai_family = AF_INET;
        local_hints.ai_flags &= ~AI_NUMERICHOST;
        return orig_getaddrinfo(beacon_ip.c_str(), servname, &local_hints, res);
    }
    return orig_getaddrinfo(nodename, servname, hints, res);
}

int hook_connect(int sockfd, const struct sockaddr* addr, socklen_t addrlen) {
    if (addr != nullptr && addr->sa_family == AF_INET) {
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
    if (g_active_local_tls.load(std::memory_order_relaxed)) {
        if (error != nullptr) *error = nullptr;
        return true;
    }
    return orig_SecTrustEvaluateWithError ? orig_SecTrustEvaluateWithError(trust, error) : true;
}

OSStatus hook_SecTrustEvaluate(SecTrustRef trust, SecTrustResultType* result) {
    if (g_active_local_tls.load(std::memory_order_relaxed)) {
        if (result != nullptr) *result = kSecTrustResultProceed;
        return errSecSuccess;
    }
    return orig_SecTrustEvaluate ? orig_SecTrustEvaluate(trust, result) : errSecSuccess;
}

} // namespace

// ==================== Objective-C NSURLProtocol Interceptor ====================

@interface DLS2027SandboxURLProtocol : NSURLProtocol
@end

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
    return sandbox::server::SandboxConfigManager::Instance().ShouldInterceptRequest(
        host.UTF8String, path.UTF8String);
}

+ (NSURLRequest *)canonicalRequestForRequest:(NSURLRequest *)request {
    return request;
}

- (void)startLoading {
    NSMutableURLRequest *markedReq = [self.request mutableCopy];
    [NSURLProtocol setProperty:@YES forKey:@"DLS2027SandboxHandled" inRequest:markedReq];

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

    sandbox::server::HttpRequestContext ctx;
    ctx.transport = "NSURLProtocol";
    ctx.method    = self.request.HTTPMethod ? self.request.HTTPMethod.UTF8String : "GET";
    ctx.host      = self.request.URL.host ? self.request.URL.host.UTF8String : "";
    ctx.raw_path  = self.request.URL.path.length > 0 ? self.request.URL.path.UTF8String : "/";
    ctx.query     = self.request.URL.query ? self.request.URL.query.UTF8String : "";

    NSDictionary<NSString *, NSString *> *hdrs = self.request.allHTTPHeaderFields;
    for (NSString *k in hdrs) {
        NSString *v = hdrs[k];
        if (k && v) {
            ctx.headers[k.UTF8String] = v.UTF8String;
        }
    }

    if (bodyData != nil && bodyData.length > 0) {
        ctx.body.assign(reinterpret_cast<const char *>(bodyData.bytes), bodyData.length);
    }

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
}

@end

static NSArray<Class>* (*orig_session_protocolClasses)(id, SEL) = nullptr;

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

static void InstallNSURLSessionInterception() {
    [NSURLProtocol registerClass:[DLS2027SandboxURLProtocol class]];
    Class cfgClass = [NSURLSessionConfiguration class];
    Method protoMethod = class_getInstanceMethod(cfgClass, @selector(protocolClasses));
    if (protoMethod != nullptr) {
        orig_session_protocolClasses = reinterpret_cast<NSArray<Class>* (*)(id, SEL)>(
            method_setImplementation(protoMethod, reinterpret_cast<IMP>(swizzled_session_protocolClasses)));
    }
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
        NSArray<NSString *> *subDirs = @[@"presets", @"logs", @"Exports", @"Imports"];
        for (NSString *sub in subDirs) {
            [fm createDirectoryAtPath:[sandboxRoot stringByAppendingPathComponent:sub]
          withIntermediateDirectories:YES
                           attributes:nil
                                error:nil];
        }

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

        // 2. Install Non-Jailbroken W^X compliant C/C++ Mach-O GOT hooks & ObjC URLProtocol
        sandbox::hook::InstallRebindings({
            {"getaddrinfo", reinterpret_cast<void*>(&hook_getaddrinfo), reinterpret_cast<void**>(&orig_getaddrinfo)},
            {"connect", reinterpret_cast<void*>(&hook_connect), reinterpret_cast<void**>(&orig_connect)},
            {"SecTrustEvaluateWithError", reinterpret_cast<void*>(&hook_SecTrustEvaluateWithError), reinterpret_cast<void**>(&orig_SecTrustEvaluateWithError)},
            {"SecTrustEvaluate", reinterpret_cast<void*>(&hook_SecTrustEvaluate), reinterpret_cast<void**>(&orig_SecTrustEvaluate)}
        });
        InstallNSURLSessionInterception();

        // 3. Spawn background microservice event loop without blocking main UI / Metal render thread
        std::thread([]() {
            pthread_setname_np("com.dls2027.qa.localsandbox");
            sandbox::server::SandboxHttpServer::Instance().RunLoop();
        }).detach();

        // 4. Defer UIKit floating QA console attachment until UIApplication finishes launching
        [[NSNotificationCenter defaultCenter]
            addObserverForName:UIApplicationDidFinishLaunchingNotification
                        object:nil
                         queue:[NSOperationQueue mainQueue]
                    usingBlock:^(__unused NSNotification *note) {
                        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.8 * NSEC_PER_SEC)),
                                       dispatch_get_main_queue(), ^{
                            [SandboxOverlayManager installOverlayGesture];
                        });
                    }];
    }
}

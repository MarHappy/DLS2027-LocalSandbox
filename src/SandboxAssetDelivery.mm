// SandboxAssetDelivery.mm
// Compiled with `-fobjc-arc`. Implements Native-Safe DLS 2027 v27.040 ODR Streaming Delivery (v4.5):
//   - Removes legacy `SUPPORT:AssetPack_Config.dat` pre-main so all 370 packs stay on iOS-native
//     `CFTTAssetPack_iPhone` (zero RAM buffering, main-thread VFS mount safety on `NEWUSER` Captain Selection).
//   - Bounded-concurrency (max 2 active streams) `NSURLSessionDownloadTask` bridge for
//     `NSBundleResourceRequest` (ODR) with throttled `NSProgress` updates, 64 KiB chunked CRC32
//     verification against `assetmanifest.dat`, automatic 4-CDN failover, and `NSBundle` `.pak` lookup.

#import "SandboxAssetDelivery.h"
#import <objc/runtime.h>
#include <sys/stat.h>
#include <zlib.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <set>
#include <string>
#include <unordered_map>
#include <vector>

#include "SandboxServer.hpp"

namespace {

struct AssetPackMeta {
    uint64_t size{0};
    uint32_t crc{0};
};

std::mutex g_manifest_mtx;
bool g_manifest_loaded = false;
std::string g_version_dir = "dls7/27040-ios";
std::string g_app_support_dir;
std::string g_odr_cache_dir;
std::unordered_map<std::string, AssetPackMeta> g_manifest_map;

// Deduplicates concurrent downloads of the same tag across overlapping ODR requests
std::mutex g_inflight_mtx;
std::condition_variable g_inflight_cv;
std::set<std::string> g_inflight_tags;

static constexpr std::array<const char*, 4> kOfficialCdnRoots = {
    "https://ftgdls7.b-cdn.net",
    "https://d2rgopxhbo2gka.cloudfront.net",
    "https://ftgdls7.cachefly.net",
    "https://dls7.ftpcf.net/AssetDelivery"
};

std::string ResolveBundleVersionDir() {
    @autoreleasepool {
        NSString *verStr = [[NSBundle mainBundle] objectForInfoDictionaryKey:@"CFBundleShortVersionString"];
        if ([verStr isKindOfClass:[NSString class]] && verStr.length > 0) {
            std::string digits;
            const char *utf8 = verStr.UTF8String;
            if (utf8 != nullptr) {
                for (const char *p = utf8; *p != '\0'; ++p) {
                    if (*p >= '0' && *p <= '9') {
                        digits.push_back(*p);
                    }
                }
            }
            if (digits.size() >= 4 && digits.size() <= 7) {
                return "dls7/" + digits + "-ios";
            }
        }
        return "dls7/27040-ios";
    }
}

void EnsureDirectoriesInitialized() {
    @autoreleasepool {
        NSFileManager *fm = [NSFileManager defaultManager];
        if (g_app_support_dir.empty()) {
            NSString *appSup = NSSearchPathForDirectoriesInDomains(
                NSApplicationSupportDirectory, NSUserDomainMask, YES).firstObject;
            if (appSup.length > 0) {
                [fm createDirectoryAtPath:appSup withIntermediateDirectories:YES attributes:nil error:nil];
                g_app_support_dir = appSup.UTF8String;
            }
        }
        if (g_odr_cache_dir.empty()) {
            NSString *caches = NSSearchPathForDirectoriesInDomains(
                NSCachesDirectory, NSUserDomainMask, YES).firstObject;
            if (caches.length == 0) {
                caches = NSTemporaryDirectory();
            }
            NSString *odrDir = [caches stringByAppendingPathComponent:@"LocalSandboxODR"];
            [fm createDirectoryAtPath:odrDir withIntermediateDirectories:YES attributes:nil error:nil];
            g_odr_cache_dir = odrDir.UTF8String;
        }
    }
}

// Formats `<tag>_<crc_lower_hex>.pak` — CRITICAL: DLS27 uses `%x` (NO leading zero padding, e.g. `133ef61`).
std::string FormatCdnPakFilename(const std::string &tag, uint32_t crc) {
    char buf[256]{};
    std::snprintf(buf, sizeof(buf), "%s_%x.pak", tag.c_str(), crc);
    return std::string(buf);
}

std::string FormatInstalledSupportPakPath(const std::string &tag, uint32_t crc) {
    if (g_app_support_dir.empty()) return "";
    char buf[256]{};
    std::snprintf(buf, sizeof(buf), "AssetPack_%s_%x.pak", tag.c_str(), crc);
    return g_app_support_dir + "/" + buf;
}

std::string FormatOdrCachePakPath(const std::string &tag) {
    if (g_odr_cache_dir.empty()) return "";
    return g_odr_cache_dir + "/" + tag + ".pak";
}

bool ZlibInflateRawOrZlib(const uint8_t *src, size_t srcLen, std::string &outPlain) {
    if (src == nullptr || srcLen == 0) return false;
    z_stream strm{};
    if (inflateInit(&strm) != Z_OK) {
        return false;
    }
    strm.next_in  = const_cast<Bytef *>(reinterpret_cast<const Bytef *>(src));
    strm.avail_in = static_cast<uInt>(srcLen);

    outPlain.clear();
    outPlain.reserve(srcLen * 4);
    std::vector<uint8_t> chunk(65536);

    int ret = Z_OK;
    while (ret == Z_OK) {
        strm.next_out  = reinterpret_cast<Bytef *>(chunk.data());
        strm.avail_out = static_cast<uInt>(chunk.size());
        ret = inflate(&strm, Z_NO_FLUSH);
        size_t produced = chunk.size() - strm.avail_out;
        if (produced > 0) {
            outPlain.append(reinterpret_cast<const char *>(chunk.data()), produced);
        }
        if (outPlain.size() > 16 * 1024 * 1024) {
            inflateEnd(&strm);
            return false;
        }
    }
    inflateEnd(&strm);
    return (ret == Z_STREAM_END && !outPlain.empty());
}

void EnsureAssetManifestLoaded() {
    std::lock_guard<std::mutex> lk(g_manifest_mtx);
    if (g_manifest_loaded) return;
    g_manifest_loaded = true;

    g_version_dir = ResolveBundleVersionDir();
    EnsureDirectoriesInitialized();

    @autoreleasepool {
        NSString *manifestPath = [[NSBundle mainBundle] pathForResource:@"assetmanifest" ofType:@"dat"];
        if (manifestPath.length == 0) {
            sandbox::server::BootTraceLogger::Instance().Log(
                "AssetDelivery", "assetmanifest.dat not found in mainBundle");
            return;
        }
        NSData *rawData = [NSData dataWithContentsOfFile:manifestPath];
        if (rawData.length == 0) {
            sandbox::server::BootTraceLogger::Instance().Log(
                "AssetDelivery", "assetmanifest.dat empty");
            return;
        }

        std::string plainJson;
        if (!ZlibInflateRawOrZlib(reinterpret_cast<const uint8_t *>(rawData.bytes),
                                  rawData.length,
                                  plainJson)) {
            sandbox::server::BootTraceLogger::Instance().Log(
                "AssetDelivery", "Failed to zlib-inflate assetmanifest.dat");
            return;
        }

        // `assetmanifest.dat` decompressed buffer has a trailing NUL byte (`\x00`); strip it before JSON parse.
        while (!plainJson.empty() && (plainJson.back() == '\0' || plainJson.back() == ' ' ||
                                      plainJson.back() == '\n' || plainJson.back() == '\r')) {
            plainJson.pop_back();
        }

        nlohmann::json root = nlohmann::json::parse(plainJson, nullptr, false);
        if (root.is_discarded() || !root.is_object() ||
            !root.contains("AssetPacks") || !root["AssetPacks"].is_array()) {
            sandbox::server::BootTraceLogger::Instance().Log(
                "AssetDelivery", "Failed to parse JSON in assetmanifest.dat");
            return;
        }

        for (const auto &item : root["AssetPacks"]) {
            if (!item.is_object()) continue;
            std::string ident = item.value("Identifier", "");
            if (ident.empty()) continue;
            AssetPackMeta meta;
            meta.size = item.value("Size", 0ULL);
            meta.crc  = static_cast<uint32_t>(item.value("CRC", 0ULL) & 0xFFFFFFFFULL);
            g_manifest_map[ident] = meta;
        }

        sandbox::server::BootTraceLogger::Instance().Log(
            "AssetDelivery", "Loaded assetmanifest.dat (" +
            std::to_string(g_manifest_map.size()) + " packs, dir=" + g_version_dir + ")");
    }
}

bool LookupPackMeta(const std::string &tag, AssetPackMeta &outMeta) {
    EnsureAssetManifestLoaded();
    std::lock_guard<std::mutex> lk(g_manifest_mtx);
    auto it = g_manifest_map.find(tag);
    if (it == g_manifest_map.end()) return false;
    outMeta = it->second;
    return true;
}

bool VerifyPakFileOnDisk(const std::string &filePath,
                         uint64_t expectedSize,
                         uint32_t expectedCrc,
                         bool verifyCrc32) {
    if (filePath.empty()) return false;
    struct stat st{};
    if (::stat(filePath.c_str(), &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0) {
        return false;
    }
    uint64_t actualSize = static_cast<uint64_t>(st.st_size);
    if (expectedSize > 0 && actualSize != expectedSize) {
        return false;
    }
    if (!verifyCrc32 || expectedCrc == 0) {
        return true;
    }

    FILE *fp = std::fopen(filePath.c_str(), "rb");
    if (fp == nullptr) return false;

    uLong runningCrc = ::crc32(0L, Z_NULL, 0);
    std::vector<uint8_t> buf(65536);
    while (true) {
        size_t n = std::fread(buf.data(), 1, buf.size(), fp);
        if (n > 0) {
            runningCrc = ::crc32(runningCrc, reinterpret_cast<const Bytef *>(buf.data()), static_cast<uInt>(n));
        }
        if (n < buf.size()) {
            if (std::ferror(fp)) {
                std::fclose(fp);
                return false;
            }
            break;
        }
    }
    std::fclose(fp);
    uint32_t actualCrc = static_cast<uint32_t>(runningCrc & 0xFFFFFFFFUL);
    return (actualCrc == expectedCrc);
}

bool StageInstalledSupportPakIntoOdrCache(const std::string &supportPath,
                                          const std::string &cachePath,
                                          uint64_t expectedSize) {
    @autoreleasepool {
        if (VerifyPakFileOnDisk(cachePath, expectedSize, 0, false)) {
            return true;
        }
        if (!VerifyPakFileOnDisk(supportPath, expectedSize, 0, false)) {
            return false;
        }
        NSFileManager *fm = [NSFileManager defaultManager];
        NSString *nsSrc = [NSString stringWithUTF8String:supportPath.c_str()];
        NSString *nsDst = [NSString stringWithUTF8String:cachePath.c_str()];
        if (!nsSrc || !nsDst) return false;
        [fm removeItemAtPath:nsDst error:nil];
        // On iOS APFS, copyItemAtPath performs an instant copy-on-write clone without doubling physical storage.
        return [fm copyItemAtPath:nsSrc toPath:nsDst error:nil] == YES;
    }
}

} // namespace

// ==================== Streaming NSURLSessionDownloadDelegate ====================

@interface DLS27ODRStreamDownloadEntry : NSObject
@property (nonatomic, copy) NSString *destinationStagingPath;
@property (nonatomic, copy) void (^progressBlock)(int64_t written, int64_t expected);
@property (nonatomic, copy) void (^completionBlock)(int statusCode, BOOL movedOk, NSError *error);
@property (nonatomic, assign) int httpStatus;
@property (nonatomic, assign) BOOL fileMoved;
@end

@implementation DLS27ODRStreamDownloadEntry
@end

@interface DLS27ODRStreamSessionDelegate : NSObject <NSURLSessionDownloadDelegate> {
    std::mutex _mtx;
    NSMutableDictionary<NSNumber *, DLS27ODRStreamDownloadEntry *> *_entries;
}
- (void)registerEntry:(DLS27ODRStreamDownloadEntry *)entry forTaskIdentifier:(NSUInteger)taskId;
@end

@implementation DLS27ODRStreamSessionDelegate

- (instancetype)init {
    self = [super init];
    if (self) {
        _entries = [NSMutableDictionary dictionary];
    }
    return self;
}

- (void)registerEntry:(DLS27ODRStreamDownloadEntry *)entry forTaskIdentifier:(NSUInteger)taskId {
    if (!entry) return;
    std::lock_guard<std::mutex> lk(_mtx);
    _entries[@(taskId)] = entry;
}

- (DLS27ODRStreamDownloadEntry *)entryForTask:(NSURLSessionTask *)task remove:(BOOL)remove {
    if (!task) return nil;
    std::lock_guard<std::mutex> lk(_mtx);
    NSNumber *key = @(task.taskIdentifier);
    DLS27ODRStreamDownloadEntry *entry = _entries[key];
    if (remove && entry) {
        [_entries removeObjectForKey:key];
    }
    return entry;
}

- (void)URLSession:(__unused NSURLSession *)session
      downloadTask:(NSURLSessionDownloadTask *)downloadTask
      didWriteData:(__unused int64_t)bytesWritten
 totalBytesWritten:(int64_t)totalBytesWritten
totalBytesExpectedToWrite:(int64_t)totalBytesExpectedToWrite {
    DLS27ODRStreamDownloadEntry *entry = [self entryForTask:downloadTask remove:NO];
    if (entry && entry.progressBlock) {
        entry.progressBlock(totalBytesWritten, totalBytesExpectedToWrite);
    }
}

- (void)URLSession:(__unused NSURLSession *)session
      downloadTask:(NSURLSessionDownloadTask *)downloadTask
didFinishDownloadingToURL:(NSURL *)location {
    DLS27ODRStreamDownloadEntry *entry = [self entryForTask:downloadTask remove:NO];
    if (!entry) return;

    int status = 200;
    if ([downloadTask.response isKindOfClass:[NSHTTPURLResponse class]]) {
        status = static_cast<int>([(NSHTTPURLResponse *)downloadTask.response statusCode]);
    }
    entry.httpStatus = status;

    if (status == 200 && location != nil && entry.destinationStagingPath.length > 0) {
        NSFileManager *fm = [NSFileManager defaultManager];
        NSURL *dstURL = [NSURL fileURLWithPath:entry.destinationStagingPath];
        [fm removeItemAtURL:dstURL error:nil];
        NSError *moveErr = nil;
        if ([fm moveItemAtURL:location toURL:dstURL error:&moveErr]) {
            entry.fileMoved = YES;
        }
    }
}

- (void)URLSession:(__unused NSURLSession *)session
              task:(NSURLSessionTask *)task
didCompleteWithError:(NSError *)error {
    DLS27ODRStreamDownloadEntry *entry = [self entryForTask:task remove:YES];
    if (!entry) return;

    if (entry.httpStatus == 0 && [task.response isKindOfClass:[NSHTTPURLResponse class]]) {
        entry.httpStatus = static_cast<int>([(NSHTTPURLResponse *)task.response statusCode]);
    }
    if (entry.completionBlock) {
        entry.completionBlock(entry.httpStatus, entry.fileMoved, error);
    }
}

@end

namespace {

NSURLSession* GetDedicatedAssetCdnDownloadSession(DLS27ODRStreamSessionDelegate **outDelegate) {
    static NSURLSession *s_cdnSession = nil;
    static DLS27ODRStreamSessionDelegate *s_delegate = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        NSURLSessionConfiguration *cfg = [NSURLSessionConfiguration ephemeralSessionConfiguration];
        SandboxMarkCleanURLSessionConfiguration(cfg);
        cfg.timeoutIntervalForRequest  = 25.0;
        cfg.timeoutIntervalForResource = 360.0;
        cfg.HTTPMaximumConnectionsPerHost = 4;

        NSOperationQueue *delegateQueue = [[NSOperationQueue alloc] init];
        delegateQueue.name = @"com.dls2027.localsandbox.assetcdn.delegate";
        delegateQueue.maxConcurrentOperationCount = 4;

        s_delegate = [[DLS27ODRStreamSessionDelegate alloc] init];
        s_cdnSession = [NSURLSession sessionWithConfiguration:cfg
                                                     delegate:s_delegate
                                                delegateQueue:delegateQueue];
    });
    if (outDelegate != nullptr) {
        *outDelegate = s_delegate;
    }
    return s_cdnSession;
}

dispatch_queue_t GetOdrWorkerQueue() {
    static dispatch_queue_t s_queue = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        s_queue = dispatch_queue_create("com.dls2027.localsandbox.odr.worker", DISPATCH_QUEUE_CONCURRENT);
    });
    return s_queue;
}

// Limits concurrent active CDN HTTP streams to 2 so simultaneous Captain Selection / cold-boot
// ODR requests (9x Starhead_* + Comm_Eng + PlayerPhotos + TopMips*) never exhaust GCD worker threads
// or spike device memory.
dispatch_semaphore_t GetCdnDownloadConcurrencySemaphore() {
    static dispatch_semaphore_t s_sem = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        s_sem = dispatch_semaphore_create(2);
    });
    return s_sem;
}

bool DownloadSingleTagFromOfficialCdns(const std::string &tag,
                                       const AssetPackMeta &meta,
                                       void (^onTagProgress)(int64_t bytesDone)) {
    // Serialize concurrent downloads for the identical tag so we never download an 83 MB pack twice.
    {
        std::unique_lock<std::mutex> lk(g_inflight_mtx);
        while (g_inflight_tags.count(tag) > 0) {
            g_inflight_cv.wait(lk);
        }
        g_inflight_tags.insert(tag);
    }

    struct ScopedInflightRelease {
        std::string tag_name;
        ~ScopedInflightRelease() {
            std::lock_guard<std::mutex> lk(g_inflight_mtx);
            g_inflight_tags.erase(tag_name);
            g_inflight_cv.notify_all();
        }
    } guard{tag};

    const std::string cachePakPath   = FormatOdrCachePakPath(tag);
    const std::string supportPakPath = FormatInstalledSupportPakPath(tag, meta.crc);

    // Re-check after acquiring per-tag lock
    if (VerifyPakFileOnDisk(cachePakPath, meta.size, meta.crc, true)) {
        if (onTagProgress && meta.size > 0) onTagProgress(static_cast<int64_t>(meta.size));
        return true;
    }
    if (VerifyPakFileOnDisk(supportPakPath, meta.size, meta.crc, true)) {
        if (StageInstalledSupportPakIntoOdrCache(supportPakPath, cachePakPath, meta.size)) {
            if (onTagProgress && meta.size > 0) onTagProgress(static_cast<int64_t>(meta.size));
            return true;
        }
    }

    // Acquire bounded network concurrency slot only when an actual CDN transfer is required
    dispatch_semaphore_t netSem = GetCdnDownloadConcurrencySemaphore();
    dispatch_semaphore_wait(netSem, DISPATCH_TIME_FOREVER);
    struct ScopedNetSlotRelease {
        dispatch_semaphore_t sem;
        ~ScopedNetSlotRelease() {
            if (sem) dispatch_semaphore_signal(sem);
        }
    } netSlotGuard{netSem};

    std::string verDir;
    {
        std::lock_guard<std::mutex> lk(g_manifest_mtx);
        verDir = g_version_dir;
    }
    const std::string remotePakName = FormatCdnPakFilename(tag, meta.crc);

    DLS27ODRStreamSessionDelegate *delegate = nil;
    NSURLSession *session = GetDedicatedAssetCdnDownloadSession(&delegate);
    if (!session || !delegate) return false;

    for (size_t cdnIdx = 0; cdnIdx < kOfficialCdnRoots.size(); ++cdnIdx) {
        @autoreleasepool {
            std::string urlStd = std::string(kOfficialCdnRoots[cdnIdx]) + "/" + verDir + "/AssetPacks/" + remotePakName;
            NSString *urlStr = [NSString stringWithUTF8String:urlStd.c_str()];
            NSURL *url = urlStr ? [NSURL URLWithString:urlStr] : nil;
            if (!url) continue;

            std::string stagingStd = cachePakPath + ".part_" + std::to_string(cdnIdx);
            NSString *stagingPath = [NSString stringWithUTF8String:stagingStd.c_str()];
            [[NSFileManager defaultManager] removeItemAtPath:stagingPath error:nil];

            NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:url];
            req.HTTPMethod = @"GET";
            [req setValue:@"DLS/27.040 CFNetwork/1568.200.51 Darwin/24.1.0" forHTTPHeaderField:@"User-Agent"];

            dispatch_semaphore_t sem = dispatch_semaphore_create(0);
            __block int finalStatus = 0;
            __block BOOL movedOk = NO;
            __block NSError *taskErr = nil;

            DLS27ODRStreamDownloadEntry *entry = [[DLS27ODRStreamDownloadEntry alloc] init];
            entry.destinationStagingPath = stagingPath;
            entry.progressBlock = ^(int64_t written, __unused int64_t expected) {
                if (onTagProgress && written >= 0) {
                    onTagProgress(written);
                }
            };
            entry.completionBlock = ^(int statusCode, BOOL fileMoved, NSError *err) {
                finalStatus = statusCode;
                movedOk     = fileMoved;
                taskErr     = err;
                dispatch_semaphore_signal(sem);
            };

            NSURLSessionDownloadTask *task = [session downloadTaskWithRequest:req];
            [delegate registerEntry:entry forTaskIdentifier:task.taskIdentifier];
            [task resume];

            dispatch_semaphore_wait(sem, DISPATCH_TIME_FOREVER);

            if (taskErr == nil && finalStatus == 200 && movedOk &&
                VerifyPakFileOnDisk(stagingStd, meta.size, meta.crc, true)) {
                NSFileManager *fm = [NSFileManager defaultManager];
                NSString *finalCacheNs = [NSString stringWithUTF8String:cachePakPath.c_str()];
                [fm removeItemAtPath:finalCacheNs error:nil];
                NSError *renErr = nil;
                if ([fm moveItemAtPath:stagingPath toPath:finalCacheNs error:&renErr]) {
                    if (onTagProgress && meta.size > 0) {
                        onTagProgress(static_cast<int64_t>(meta.size));
                    }
                    sandbox::server::BootTraceLogger::Instance().Log(
                        "ODR_CDN", "Downloaded & CRC32-verified " + remotePakName +
                        " (" + std::to_string(meta.size) + "B) via CDN#" + std::to_string(cdnIdx));
                    return true;
                }
            }

            [[NSFileManager defaultManager] removeItemAtPath:stagingPath error:nil];
            std::string errDesc = taskErr ? (taskErr.localizedDescription.UTF8String ?: "err") : "verify_or_http_fail";
            sandbox::server::BootTraceLogger::Instance().Log(
                "ODR_RETRY", remotePakName + " CDN#" + std::to_string(cdnIdx) +
                " HTTP=" + std::to_string(finalStatus) + " (" + errDesc + ")");
        }
    }

    return false;
}

// ==================== `-[NSBundle pathForResource:ofType:]` `.pak` Fallback ====================

NSString* (*orig_NSBundle_pathForResource_ofType)(id, SEL, NSString*, NSString*) = nullptr;

NSString* swizzled_NSBundle_pathForResource_ofType(id selfObj, SEL _cmd, NSString *name, NSString *ext) {
    NSString *origPath = orig_NSBundle_pathForResource_ofType
                             ? orig_NSBundle_pathForResource_ofType(selfObj, _cmd, name, ext)
                             : nil;
    if (origPath != nil) {
        return origPath;
    }
    if (name != nil && name.length > 0 && ext != nil &&
        [ext caseInsensitiveCompare:@"pak"] == NSOrderedSame) {
        EnsureDirectoriesInitialized();
        const char *cName = name.UTF8String;
        if (cName != nullptr && cName[0] != '\0') {
            std::string candidate = FormatOdrCachePakPath(cName);
            NSString *nsCandidate = [NSString stringWithUTF8String:candidate.c_str()];
            if (nsCandidate != nil && [[NSFileManager defaultManager] fileExistsAtPath:nsCandidate]) {
                return nsCandidate;
            }
        }
    }
    return nil;
}

} // namespace

// ==================== Public C Entrypoints ====================

extern "C" void SandboxSeedNativeAwsAssetPackConfig(const char *appSupportDirUtf8) {
    @autoreleasepool {
        std::string verDir = ResolveBundleVersionDir();
        {
            std::lock_guard<std::mutex> lk(g_manifest_mtx);
            g_version_dir = verDir;
            if (appSupportDirUtf8 != nullptr && appSupportDirUtf8[0] != '\0') {
                g_app_support_dir = appSupportDirUtf8;
            }
        }
        EnsureDirectoriesInitialized();
        if (g_app_support_dir.empty()) return;

        // v4.4+ Fix for cold-boot `NEWUSER` Captain Selection crash:
        // Remove any legacy `AssetPack_Config.dat` override so `FTTAssetDelivery::Init` instantiates
        // iOS-native `CFTTAssetPack_iPhone` (ODR) instead of in-RAM `CFTTAssetPack_HTTP` for all 370 packs.
        // Every pack download then flows cleanly through our zero-RAM bounded-concurrency ODR streaming bridge.
        const std::string cfgPath = g_app_support_dir + "/AssetPack_Config.dat";
        const std::string tmpPath = cfgPath + ".tmp";
        bool removedLegacy = (std::remove(cfgPath.c_str()) == 0);
        (void)std::remove(tmpPath.c_str());
        sandbox::server::BootTraceLogger::Instance().Log(
            "AssetDelivery",
            std::string("Native ODR 4-CDN streaming mode armed (dir=") + verDir +
            (removedLegacy ? ", purged legacy AssetPack_Config.dat)" : ")"));
    }
}

extern "C" void SandboxInstallAssetDeliveryBridgeHooks(void) {
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        Class bundleCls = [NSBundle class];
        Method m = class_getInstanceMethod(bundleCls, @selector(pathForResource:ofType:));
        if (m != nullptr) {
            orig_NSBundle_pathForResource_ofType = reinterpret_cast<NSString* (*)(id, SEL, NSString*, NSString*)>(
                method_setImplementation(m, reinterpret_cast<IMP>(&swizzled_NSBundle_pathForResource_ofType)));
        }
        // Warm up manifest parser asynchronously so constructor finishes in <1ms
        dispatch_async(GetOdrWorkerQueue(), ^{
            EnsureAssetManifestLoaded();
        });
    });
}

extern "C" void SandboxHandleODRConditionallyBegin(NSBundleResourceRequest *request,
                                                   void (^completionHandler)(BOOL resourcesAvailable)) {
    if (!completionHandler) return;
    NSSet<NSString *> *tagSet = [request tags];
    std::vector<std::string> tags;
    for (NSString *t in tagSet) {
        if (t.length > 0 && t.UTF8String != nullptr) {
            tags.emplace_back(t.UTF8String);
        }
    }

    dispatch_async(GetOdrWorkerQueue(), ^{
        EnsureAssetManifestLoaded();
        bool allReady = !tags.empty();
        for (const auto &tag : tags) {
            AssetPackMeta meta{};
            if (!LookupPackMeta(tag, meta)) {
                allReady = false;
                break;
            }
            const std::string cachePath   = FormatOdrCachePakPath(tag);
            const std::string supportPath = FormatInstalledSupportPakPath(tag, meta.crc);
            if (!StageInstalledSupportPakIntoOdrCache(supportPath, cachePath, meta.size)) {
                allReady = false;
                break;
            }
        }
        dispatch_async(dispatch_get_main_queue(), ^{
            completionHandler(allReady ? YES : NO);
        });
    });
}

extern "C" void SandboxHandleODRBeginAccessing(NSBundleResourceRequest *request,
                                               void (^completionHandler)(NSError *error)) {
    if (!completionHandler) return;
    NSSet<NSString *> *tagSet = [request tags];
    NSProgress *reqProgress   = [request progress];

    std::vector<std::string> tags;
    std::string joinedTags;
    for (NSString *t in tagSet) {
        if (t.length > 0 && t.UTF8String != nullptr) {
            if (!joinedTags.empty()) joinedTags += ",";
            joinedTags += t.UTF8String;
            tags.emplace_back(t.UTF8String);
        }
    }

    sandbox::server::BootTraceLogger::Instance().Log(
        "ODR_BRIDGE", "beginAccessing tags=[" + (joinedTags.empty() ? "(none)" : joinedTags) + "] -> 4-CDN stream");

    dispatch_async(GetOdrWorkerQueue(), ^{
        EnsureAssetManifestLoaded();

        struct TagTask {
            std::string tag;
            AssetPackMeta meta;
            bool known{false};
        };

        std::vector<TagTask> tasks;
        int64_t grandTotalBytes = 0;
        for (const auto &tag : tags) {
            TagTask tt;
            tt.tag   = tag;
            tt.known = LookupPackMeta(tag, tt.meta);
            if (tt.known && tt.meta.size > 0) {
                grandTotalBytes += static_cast<int64_t>(tt.meta.size);
            } else {
                grandTotalBytes += 1024;
            }
            tasks.push_back(tt);
        }

        if (reqProgress != nil && grandTotalBytes > 0) {
            reqProgress.totalUnitCount     = grandTotalBytes;
            reqProgress.completedUnitCount = 0;
        }

        int64_t completedPriorTagsBytes = 0;
        bool allSucceeded = true;
        std::string failedTag;

        for (const auto &tt : tasks) {
            if (!tt.known) {
                allSucceeded = false;
                failedTag = tt.tag;
                break;
            }

            const int64_t baseBytes = completedPriorTagsBytes;
            const int64_t tagMax    = static_cast<int64_t>(tt.meta.size);
            __block int64_t lastReportedDone = baseBytes;
            bool ok = DownloadSingleTagFromOfficialCdns(tt.tag, tt.meta, ^(int64_t currentWritten) {
                if (reqProgress != nil && grandTotalBytes > 0) {
                    int64_t clamped = std::clamp<int64_t>(currentWritten, 0, tagMax > 0 ? tagMax : currentWritten);
                    int64_t totalDone = std::min<int64_t>(grandTotalBytes, baseBytes + clamped);
                    if (totalDone >= grandTotalBytes || (totalDone - lastReportedDone) >= 65536) {
                        lastReportedDone = totalDone;
                        reqProgress.completedUnitCount = totalDone;
                    }
                }
            });

            if (!ok) {
                allSucceeded = false;
                failedTag = tt.tag;
                break;
            }
            completedPriorTagsBytes += tagMax;
            if (reqProgress != nil && grandTotalBytes > 0) {
                reqProgress.completedUnitCount = std::min<int64_t>(grandTotalBytes, completedPriorTagsBytes);
            }
        }

        if (allSucceeded) {
            if (reqProgress != nil && grandTotalBytes > 0) {
                reqProgress.completedUnitCount = grandTotalBytes;
            }
            // Schedule cleanup of temporary ODR cache copies 15s later once CFTTAssetPack_iPhone
            // finishes copying them into `Library/Application Support/AssetPack_<id>_<crc>.pak`.
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(15 * NSEC_PER_SEC)),
                           GetOdrWorkerQueue(), ^{
                for (const auto &tt : tasks) {
                    if (!tt.known) continue;
                    std::string sup = FormatInstalledSupportPakPath(tt.tag, tt.meta.crc);
                    std::string cac = FormatOdrCachePakPath(tt.tag);
                    if (VerifyPakFileOnDisk(sup, tt.meta.size, 0, false)) {
                        std::remove(cac.c_str());
                    }
                }
            });

            dispatch_async(dispatch_get_main_queue(), ^{
                completionHandler(nil);
            });
        } else {
            sandbox::server::BootTraceLogger::Instance().Log(
                "ODR_ERR", "Failed to download AssetPack tag=" + failedTag);
            dispatch_async(dispatch_get_main_queue(), ^{
                NSDictionary *info = @{
                    NSLocalizedDescriptionKey: @"AssetPack CDN download failed — check internet connection"
                };
                NSError *err = [NSError errorWithDomain:NSCocoaErrorDomain code:4994 userInfo:info];
                completionHandler(err);
            });
        }
    });
}

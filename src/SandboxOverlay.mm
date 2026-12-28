// SandboxOverlay.mm
// Landscape/Portrait Safe UIKit QA Overlay Console with Dual-Mode Hot Switch
// (PASSTHROUGH_CAPTURE <-> LOCAL_SANDBOX), Native GameSave Extractor/Restorer,
// Custom Career Preset Loader, Resource Ledger Refill, and SQLite Snapshot Backup.

#import "SandboxOverlay.h"
#include "SandboxDatabase.hpp"
#include "SandboxServer.hpp"

@interface SandboxPassthroughWindow : UIWindow
@property (nonatomic, weak) UIView *interactivePanel;
@end

@implementation SandboxPassthroughWindow

- (UIView *)hitTest:(CGPoint)point withEvent:(UIEvent *)event {
    if (self.hidden || self.interactivePanel == nil || self.interactivePanel.hidden) {
        return nil;
    }
    CGPoint panelPoint = [self convertPoint:point toView:self.interactivePanel];
    if ([self.interactivePanel pointInside:panelPoint withEvent:event]) {
        return [super hitTest:point withEvent:event];
    }
    return nil;
}

@end

@interface SandboxOverlayManager ()
@property (nonatomic, strong) SandboxPassthroughWindow *overlayWindow;
@property (nonatomic, strong) UIVisualEffectView *panelContainer;
@property (nonatomic, strong) UILabel *metricsLabel;
@property (nonatomic, strong) UILabel *bootTraceLabel;
@property (nonatomic, strong) UILabel *toastLabel;
@property (nonatomic, strong) UIButton *modeToggleButton;
@end

@implementation SandboxOverlayManager

+ (instancetype)sharedInstance {
    static SandboxOverlayManager *s_mgr = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        s_mgr = [[SandboxOverlayManager alloc] init];
    });
    return s_mgr;
}

+ (UIWindow *)locateHostGameWindow {
    for (UIScene *scene in UIApplication.sharedApplication.connectedScenes) {
        if ((scene.activationState == UISceneActivationStateForegroundActive ||
             scene.activationState == UISceneActivationStateForegroundInactive) &&
            [scene isKindOfClass:[UIWindowScene class]]) {
            UIWindowScene *ws = (UIWindowScene *)scene;
            for (UIWindow *win in ws.windows) {
                if (![win isKindOfClass:[SandboxPassthroughWindow class]] && !win.hidden) {
                    return win;
                }
            }
        }
    }
    return nil;
}

+ (void)installOverlayGesture {
    UIWindow *hostWindow = [self locateHostGameWindow];
    if (!hostWindow) {
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.0 * NSEC_PER_SEC)),
                       dispatch_get_main_queue(), ^{
            [self installOverlayGesture];
        });
        return;
    }

    UITapGestureRecognizer *trigger = [[UITapGestureRecognizer alloc]
        initWithTarget:[self sharedInstance]
                action:@selector(onThreeFingerDoubleTap:)];
    trigger.numberOfTouchesRequired = 3;
    trigger.numberOfTapsRequired = 2;
    trigger.cancelsTouchesInView = NO;
    trigger.delaysTouchesBegan = NO;
    [hostWindow addGestureRecognizer:trigger];

    [[self sharedInstance] ensureOverlayWindowWithScene:hostWindow.windowScene];
}

+ (void)toggleOverlay {
    [[self sharedInstance] onThreeFingerDoubleTap:nil];
}

- (void)onThreeFingerDoubleTap:(__unused UITapGestureRecognizer *)recognizer {
    if (!self.overlayWindow) {
        UIWindow *hostWin = [SandboxOverlayManager locateHostGameWindow];
        [self ensureOverlayWindowWithScene:hostWin.windowScene];
    }
    BOOL showNext = (self.panelContainer.hidden || self.overlayWindow.hidden);
    self.overlayWindow.hidden = !showNext;
    self.panelContainer.hidden = !showNext;
    if (showNext) {
        [self clampPanelInsideScreen];
        [self refreshMetricsHeader];
    }
}

- (void)clampPanelInsideScreen {
    CGRect bounds = self.overlayWindow.bounds;
    CGFloat w = MIN(420.0, bounds.size.width - 28.0);
    CGFloat h = MIN(345.0, bounds.size.height - 28.0);
    CGRect frame = self.panelContainer.frame;
    frame.size = CGSizeMake(w, h);
    if (frame.origin.x < 14.0 || frame.origin.x + w > bounds.size.width - 14.0) {
        frame.origin.x = 20.0;
    }
    if (frame.origin.y < 14.0 || frame.origin.y + h > bounds.size.height - 14.0) {
        frame.origin.y = 20.0;
    }
    self.panelContainer.frame = frame;
}

- (void)refreshMetricsHeader {
    auto mode = sandbox::server::SandboxConfigManager::Instance().GetSandboxMode();
    NSString *modeBadge = @"SMART_AUTO";
    if (mode == sandbox::server::SandboxMode::kLocalSandbox) {
        modeBadge = @"LOCAL_SANDBOX";
    } else if (mode == sandbox::server::SandboxMode::kPassthroughCapture) {
        modeBadge = @"PASSTHROUGH";
    }

    auto snap = sandbox::dls27::DLS27PrDEngine::Instance().GetOverlaySnapshot();
    NSString *clubObj = [NSString stringWithUTF8String:snap.club_name.c_str()] ?: @"DLS27 FC";
    NSString *lastTxObj = [NSString stringWithUTF8String:snap.last_tx.c_str()] ?: @"NONE";

    self.metricsLabel.text = [NSString stringWithFormat:
        @"CHẾ ĐỘ: %@ | CLB: %@ | Cầu thủ: %zu | SP: PREMIUM (%d/21)",
        modeBadge, clubObj, snap.squad_size, static_cast<int>(snap.season_pass_tier)];

    self.bootTraceLabel.text = [NSString stringWithFormat:
        @"Vàng: %lld | KC: %lld | TX#%llu: %@",
        static_cast<long long>(snap.coins),
        static_cast<long long>(snap.gems),
        static_cast<unsigned long long>(snap.tx_count),
        lastTxObj];

    if (self.modeToggleButton) {
        if (mode == sandbox::server::SandboxMode::kSmartAuto) {
            self.modeToggleButton.backgroundColor = [UIColor colorWithRed:0.14 green:0.58 blue:0.44 alpha:0.92];
            [self.modeToggleButton setTitle:@"Chế Độ: [SMART_AUTO] -> Chuyển Sang LOCAL_SANDBOX"
                                   forState:UIControlStateNormal];
        } else if (mode == sandbox::server::SandboxMode::kLocalSandbox) {
            self.modeToggleButton.backgroundColor = [UIColor colorWithRed:0.84 green:0.42 blue:0.12 alpha:0.92];
            [self.modeToggleButton setTitle:@"Chế Độ: [LOCAL_SANDBOX] -> Chuyển Sang PASSTHROUGH"
                                   forState:UIControlStateNormal];
        } else {
            self.modeToggleButton.backgroundColor = [UIColor colorWithRed:0.35 green:0.42 blue:0.55 alpha:0.92];
            [self.modeToggleButton setTitle:@"Chế Độ: [PASSTHROUGH] -> Chuyển Sang SMART_AUTO"
                                   forState:UIControlStateNormal];
        }
    }
}

- (void)ensureOverlayWindowWithScene:(UIWindowScene *)scene {
    if (self.overlayWindow) return;

    if (scene) {
        self.overlayWindow = [[SandboxPassthroughWindow alloc] initWithWindowScene:scene];
    } else {
        self.overlayWindow = [[SandboxPassthroughWindow alloc] initWithFrame:UIScreen.mainScreen.bounds];
    }
    self.overlayWindow.windowLevel = UIWindowLevelAlert + 120.0;
    self.overlayWindow.backgroundColor = UIColor.clearColor;

    UIViewController *rootVC = [[UIViewController alloc] init];
    rootVC.view.backgroundColor = UIColor.clearColor;
    self.overlayWindow.rootViewController = rootVC;

    UIBlurEffect *blur = [UIBlurEffect effectWithStyle:UIBlurEffectStyleSystemChromeMaterialDark];
    self.panelContainer = [[UIVisualEffectView alloc] initWithEffect:blur];
    self.panelContainer.frame = CGRectMake(20.0, 24.0, 410.0, 340.0);
    self.panelContainer.layer.cornerRadius = 14.0;
    self.panelContainer.layer.masksToBounds = YES;
    self.panelContainer.layer.borderWidth = 1.0;
    self.panelContainer.layer.borderColor = [UIColor colorWithWhite:1.0 alpha:0.24].CGColor;
    self.panelContainer.hidden = YES;

    UIPanGestureRecognizer *pan = [[UIPanGestureRecognizer alloc] initWithTarget:self action:@selector(onDragPanel:)];
    [self.panelContainer addGestureRecognizer:pan];

    UILabel *titleLabel = [[UILabel alloc] initWithFrame:CGRectMake(14.0, 10.0, 382.0, 20.0)];
    titleLabel.text = @"DLS 2027 LocalSandbox v4.7 - Bảng Điều Khiển";
    titleLabel.font = [UIFont boldSystemFontOfSize:13.5];
    titleLabel.textColor = UIColor.whiteColor;
    [self.panelContainer.contentView addSubview:titleLabel];

    self.metricsLabel = [[UILabel alloc] initWithFrame:CGRectMake(14.0, 31.0, 382.0, 15.0)];
    self.metricsLabel.font = [UIFont monospacedDigitSystemFontOfSize:10.0 weight:UIFontWeightMedium];
    self.metricsLabel.textColor = [UIColor colorWithRed:0.42 green:0.95 blue:0.66 alpha:1.0];
    self.metricsLabel.adjustsFontSizeToFitWidth = YES;
    self.metricsLabel.minimumScaleFactor = 0.72;
    self.metricsLabel.text = @"CHẾ ĐỘ: SMART_AUTO";
    [self.panelContainer.contentView addSubview:self.metricsLabel];

    self.bootTraceLabel = [[UILabel alloc] initWithFrame:CGRectMake(14.0, 47.0, 382.0, 15.0)];
    self.bootTraceLabel.font = [UIFont monospacedDigitSystemFontOfSize:9.8 weight:UIFontWeightRegular];
    self.bootTraceLabel.textColor = [UIColor colorWithRed:0.64 green:0.84 blue:1.0 alpha:1.0];
    self.bootTraceLabel.lineBreakMode = NSLineBreakByTruncatingTail;
    self.bootTraceLabel.text = @"Vàng: 88888888 | KC: 888888";
    [self.panelContainer.contentView addSubview:self.bootTraceLabel];

    self.toastLabel = [[UILabel alloc] initWithFrame:CGRectMake(14.0, 63.0, 382.0, 15.0)];
    self.toastLabel.font = [UIFont systemFontOfSize:10.8 weight:UIFontWeightRegular];
    self.toastLabel.textColor = [UIColor colorWithRed:1.0 green:0.86 blue:0.42 alpha:1.0];
    self.toastLabel.adjustsFontSizeToFitWidth = YES;
    self.toastLabel.minimumScaleFactor = 0.75;
    self.toastLabel.text = @"Chạm đúp 3 ngón tay bất kỳ đâu để ẩn/hiện bảng";
    [self.panelContainer.contentView addSubview:self.toastLabel];

    UIScrollView *scroll = [[UIScrollView alloc] initWithFrame:CGRectMake(0.0, 82.0, 410.0, 254.0)];
    scroll.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
    scroll.showsVerticalScrollIndicator = YES;

    NSArray<NSString *> *btnTitles = @[
        @"Bơm Full Tài Nguyên & Mở Khóa 100% Tính Năng (Không Cần Đá Đủ Trận)",
        @"Kích Hoạt Season Pass Premium & Mở Khóa Full Cấp 21",
        @"Nâng Max 6 Cơ Sở CLB (Accommodation Max 64 & Mở Full Đội Hình)",
        @"Nâng Max Chỉ Số Đội Hình Hiện Tại (Full 100 / Thẻ Đen)",
        @"Làm Mới TTCN Toàn Siêu Sao 84-87+ & Hồi 100% Thể Lực",
        @"Chế Độ: [SMART_AUTO] -> Chuyển Sang LOCAL_SANDBOX",
        @"Sao Lưu Save Gốc Ra Tệp (LocalSandbox/GameSaves/)",
        @"Khôi Phục Save Gốc Từ GameSaves/Restore/",
        @"Đóng Bảng Điều Khiển"
    ];

    SEL actions[9] = {
        @selector(actionRefillResources),
        @selector(actionUnlockFullSeasonPass),
        @selector(actionMaxClubFacilities),
        @selector(actionMaxOutSquadStats),
        @selector(actionHealAndRefreshMarket),
        @selector(actionToggleSandboxMode),
        @selector(actionExtractNativeGameSaves),
        @selector(actionRestoreNativeGameSaves),
        @selector(actionCloseOverlay)
    };

    CGFloat curY = 4.0;
    for (NSUInteger i = 0; i < btnTitles.count; ++i) {
        UIButton *btn = [UIButton buttonWithType:UIButtonTypeSystem];
        btn.frame = CGRectMake(14.0, curY, 382.0, 34.0);
        btn.autoresizingMask = UIViewAutoresizingFlexibleWidth;
        if (i == 1) {
            btn.backgroundColor = [UIColor colorWithRed:0.78 green:0.54 blue:0.10 alpha:0.94];
        } else if (i == 2) {
            btn.backgroundColor = [UIColor colorWithRed:0.16 green:0.62 blue:0.32 alpha:0.93];
        } else if (i == 5) {
            self.modeToggleButton = btn;
            btn.backgroundColor = [UIColor colorWithRed:0.14 green:0.58 blue:0.44 alpha:0.92];
        } else if (i == 6 || i == 7) {
            btn.backgroundColor = [UIColor colorWithRed:0.42 green:0.32 blue:0.78 alpha:0.90];
        } else if (i == 8) {
            btn.backgroundColor = [UIColor colorWithWhite:1.0 alpha:0.14];
        } else {
            btn.backgroundColor = [UIColor colorWithRed:0.15 green:0.46 blue:0.90 alpha:0.90];
        }
        btn.layer.cornerRadius = 8.0;
        [btn setTitle:btnTitles[i] forState:UIControlStateNormal];
        [btn setTitleColor:UIColor.whiteColor forState:UIControlStateNormal];
        btn.titleLabel.font = [UIFont systemFontOfSize:12.0 weight:UIFontWeightSemibold];
        btn.titleLabel.adjustsFontSizeToFitWidth = YES;
        btn.titleLabel.minimumScaleFactor = 0.8;
        [btn addTarget:self action:actions[i] forControlEvents:UIControlEventTouchUpInside];
        [scroll addSubview:btn];
        curY += 40.0;
    }
    scroll.contentSize = CGSizeMake(382.0, curY + 10.0);
    [self.panelContainer.contentView addSubview:scroll];

    [rootVC.view addSubview:self.panelContainer];
    self.overlayWindow.interactivePanel = self.panelContainer;
    self.overlayWindow.hidden = YES;
    [self refreshMetricsHeader];
}

- (void)onDragPanel:(UIPanGestureRecognizer *)pan {
    CGPoint delta = [pan translationInView:self.overlayWindow];
    self.panelContainer.center = CGPointMake(self.panelContainer.center.x + delta.x,
                                             self.panelContainer.center.y + delta.y);
    [pan setTranslation:CGPointZero inView:self.overlayWindow];
}

- (void)actionToggleSandboxMode {
    std::string newMode, msg;
    sandbox::server::SandboxConfigManager::Instance().ToggleSandboxModeAndPersist(newMode, msg);
    [self refreshMetricsHeader];
    self.toastLabel.text = [NSString stringWithFormat:@"Đã chuyển sang chế độ [%s]", newMode.c_str()];
}

+ (BOOL)isNativeSaveFilename:(NSString *)fileName {
    NSString *lower = fileName.lowercaseString;
    if ([lower hasSuffix:@".dat"] || [lower hasSuffix:@".json"] || [lower hasSuffix:@".bin"]) {
        return YES;
    }
    return NO;
}

- (void)actionExtractNativeGameSaves {
    NSFileManager *fm = [NSFileManager defaultManager];
    NSString *docsDir = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
    NSString *appSupDir = NSSearchPathForDirectoriesInDomains(NSApplicationSupportDirectory, NSUserDomainMask, YES).firstObject;
    NSString *localSandboxPrefix = [docsDir stringByAppendingPathComponent:@"LocalSandbox"];

    NSDateFormatter *fmt = [[NSDateFormatter alloc] init];
    fmt.dateFormat = @"yyyyMMdd_HHmmss";
    NSString *stamp = [fmt stringFromDate:[NSDate date]];
    NSString *outRoot = [[docsDir stringByAppendingPathComponent:@"LocalSandbox/GameSaves"]
                         stringByAppendingPathComponent:stamp];
    [fm createDirectoryAtPath:outRoot withIntermediateDirectories:YES attributes:nil error:nil];

    NSMutableArray<NSDictionary *> *manifestEntries = [NSMutableArray array];
    NSUInteger copiedCount = 0;

    NSArray<NSDictionary *> *scanRoots = @[
        @{@"label": @"Documents", @"path": docsDir ?: @""},
        @{@"label": @"Library_Application_Support", @"path": appSupDir ?: @""}
    ];

    for (NSDictionary *rootInfo in scanRoots) {
        NSString *label = rootInfo[@"label"];
        NSString *basePath = rootInfo[@"path"];
        if (basePath.length == 0 || ![fm fileExistsAtPath:basePath]) continue;

        NSDirectoryEnumerator *enumerator = [fm enumeratorAtPath:basePath];
        NSString *relPath = nil;
        while ((relPath = [enumerator nextObject]) != nil) {
            NSString *fullSrc = [basePath stringByAppendingPathComponent:relPath];
            if ([fullSrc hasPrefix:localSandboxPrefix]) {
                [enumerator skipDescendants];
                continue;
            }
            BOOL isDir = NO;
            if (![fm fileExistsAtPath:fullSrc isDirectory:&isDir] || isDir) continue;
            if (![SandboxOverlayManager isNativeSaveFilename:fullSrc.lastPathComponent]) continue;

            NSString *destFile = [[outRoot stringByAppendingPathComponent:label]
                                  stringByAppendingPathComponent:relPath];
            [fm createDirectoryAtPath:destFile.stringByDeletingLastPathComponent
          withIntermediateDirectories:YES
                           attributes:nil
                                error:nil];
            [fm removeItemAtPath:destFile error:nil];
            if ([fm copyItemAtPath:fullSrc toPath:destFile error:nil]) {
                NSDictionary *attrs = [fm attributesOfItemAtPath:destFile error:nil];
                [manifestEntries addObject:@{
                    @"root": label,
                    @"relative_path": relPath,
                    @"size_bytes": attrs[NSFileSize] ?: @0
                }];
                copiedCount++;
            }
        }
    }

    NSDictionary *manifest = @{
        @"extracted_at": stamp,
        @"file_count": @(copiedCount),
        @"files": manifestEntries
    };
    NSData *mData = [NSJSONSerialization dataWithJSONObject:manifest options:NSJSONWritingPrettyPrinted error:nil];
    if (mData) {
        [mData writeToFile:[outRoot stringByAppendingPathComponent:@"manifest.json"] atomically:YES];
    }

    self.toastLabel.text = [NSString stringWithFormat:@"Đã sao lưu %lu tệp save -> GameSaves/%@/",
                            (unsigned long)copiedCount, stamp];
}

- (void)actionRestoreNativeGameSaves {
    NSFileManager *fm = [NSFileManager defaultManager];
    NSString *docsDir = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
    NSString *appSupDir = NSSearchPathForDirectoriesInDomains(NSApplicationSupportDirectory, NSUserDomainMask, YES).firstObject;
    NSString *restoreDir = [docsDir stringByAppendingPathComponent:@"LocalSandbox/GameSaves/Restore"];
    [fm createDirectoryAtPath:restoreDir withIntermediateDirectories:YES attributes:nil error:nil];

    NSDirectoryEnumerator *enumerator = [fm enumeratorAtPath:restoreDir];
    NSString *relPath = nil;
    NSUInteger restoredCount = 0;

    while ((relPath = [enumerator nextObject]) != nil) {
        NSString *srcFile = [restoreDir stringByAppendingPathComponent:relPath];
        BOOL isDir = NO;
        if (![fm fileExistsAtPath:srcFile isDirectory:&isDir] || isDir) continue;
        NSString *fileName = srcFile.lastPathComponent;
        if ([fileName isEqualToString:@"manifest.json"] || [fileName hasPrefix:@"."]) continue;
        if (![SandboxOverlayManager isNativeSaveFilename:fileName]) continue;

        NSString *targetPath = nil;
        if ([relPath hasPrefix:@"Documents/"]) {
            targetPath = [docsDir stringByAppendingPathComponent:[relPath substringFromIndex:10]];
        } else if ([relPath hasPrefix:@"Library_Application_Support/"] && appSupDir.length > 0) {
            targetPath = [appSupDir stringByAppendingPathComponent:[relPath substringFromIndex:28]];
        } else {
            // Flat filename mapping: config & AssetPack files go to Application Support, profile saves to Documents
            NSString *lower = fileName.lowercaseString;
            if (([lower isEqualToString:@"dlsconfig.dat"] || [lower isEqualToString:@"assetpack_config.dat"]) &&
                appSupDir.length > 0) {
                targetPath = [appSupDir stringByAppendingPathComponent:fileName];
            } else if (appSupDir.length > 0 &&
                       [fm fileExistsAtPath:[appSupDir stringByAppendingPathComponent:fileName]] &&
                       ![fm fileExistsAtPath:[docsDir stringByAppendingPathComponent:fileName]]) {
                targetPath = [appSupDir stringByAppendingPathComponent:fileName];
            } else {
                targetPath = [docsDir stringByAppendingPathComponent:fileName];
            }
        }

        if (targetPath.length > 0) {
            [fm createDirectoryAtPath:targetPath.stringByDeletingLastPathComponent
          withIntermediateDirectories:YES
                           attributes:nil
                                error:nil];
            [fm removeItemAtPath:targetPath error:nil];
            if ([fm copyItemAtPath:srcFile toPath:targetPath error:nil]) {
                restoredCount++;
            }
        }
    }

    if (restoredCount == 0) {
        self.toastLabel.text = @"Hãy chép tệp .dat/.json vào Tệp -> LocalSandbox/GameSaves/Restore/";
    } else {
        self.toastLabel.text = [NSString stringWithFormat:@"Đã khôi phục %lu tệp save (hãy đóng hẳn game mở lại)",
                                (unsigned long)restoredCount];
    }
}

- (void)actionRefillResources {
    sandbox::dls27::DLS27PrDEngine::Instance().QARefillAllResources();
    (void)sandbox::db::SandboxDatabase::Instance().QARefillResources();
    [self refreshMetricsHeader];
    self.toastLabel.text = @"Đã nạp 88M Vàng + 888K KC + 999 HLV/Scout & Mở Khóa 100% Tính Năng!";
}

- (void)actionUnlockFullSeasonPass {
    int32_t tier = sandbox::dls27::DLS27PrDEngine::Instance().QAUnlockFullSeasonPassTiers();
    [self refreshMetricsHeader];
    self.toastLabel.text = [NSString stringWithFormat:
        @"Đã kích hoạt Season Pass Premium + Mở Cấp %d/21 (vào Season Pass để nhận quà)",
        static_cast<int>(tier)];
}

- (void)actionMaxClubFacilities {
    sandbox::dls27::DLS27PrDEngine::Instance().QAMaxOutClubFacilitiesAndFormations();
    [self refreshMetricsHeader];
    self.toastLabel.text = @"Đã nâng Max 5 Sao cho cả 6 Cơ Sở CLB (Accommodation Max 64 + Mở Full Sơ Đồ)";
}

- (void)actionMaxOutSquadStats {
    size_t cnt = sandbox::dls27::DLS27PrDEngine::Instance().QAMaxOutCurrentSquadStats();
    [self refreshMetricsHeader];
    self.toastLabel.text = [NSString stringWithFormat:
        @"Đã nâng Max 100 chỉ số cho %zu cầu thủ (vào Đội Hình/TTCN hoặc mở lại game để cập nhật)", cnt];
}

- (void)actionHealAndRefreshMarket {
    size_t mcnt = sandbox::dls27::DLS27PrDEngine::Instance().QARefreshStarTransferMarketAndHeal();
    (void)sandbox::db::SandboxDatabase::Instance().QAHealSquadAndRefreshMarket();
    [self refreshMetricsHeader];
    self.toastLabel.text = [NSString stringWithFormat:
        @"Đã hồi 100%% thể lực & làm mới %zu siêu sao trên TTCN!", mcnt];
}

- (void)actionReloadSandboxConfig {
    std::string summary;
    bool ok = sandbox::server::SandboxConfigManager::Instance().ReloadConfig(summary);
    [self refreshMetricsHeader];
    self.toastLabel.text = [NSString stringWithFormat:@"%@: %s",
                            ok ? @"Đã tải lại cấu hình" : @"Cảnh báo cấu hình", summary.c_str()];
}

- (void)actionExportSnapshot {
    NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
    NSString *exportDir = [docs stringByAppendingPathComponent:@"LocalSandbox/Exports"];
    [[NSFileManager defaultManager] createDirectoryAtPath:exportDir
                              withIntermediateDirectories:YES
                                               attributes:nil
                                                    error:nil];

    NSDateFormatter *fmt = [[NSDateFormatter alloc] init];
    fmt.dateFormat = @"yyyyMMdd_HHmmss";
    NSString *fileName = [NSString stringWithFormat:@"dls2027_sandbox_%@.db", [fmt stringFromDate:[NSDate date]]];
    NSString *destPath = [exportDir stringByAppendingPathComponent:fileName];

    std::string msg;
    bool ok = sandbox::db::SandboxDatabase::Instance().ExportSnapshot(destPath.UTF8String, msg);
    self.toastLabel.text = ok
        ? [NSString stringWithFormat:@"Đã xuất -> Tệp/LocalSandbox/Exports/%@", fileName]
        : [NSString stringWithFormat:@"Xuất thất bại: %s", msg.c_str()];
}

- (void)actionImportSnapshot {
    NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
    NSString *importDir = [docs stringByAppendingPathComponent:@"LocalSandbox/Imports"];
    [[NSFileManager defaultManager] createDirectoryAtPath:importDir
                              withIntermediateDirectories:YES
                                               attributes:nil
                                                    error:nil];

    NSArray<NSString *> *files = [[NSFileManager defaultManager] contentsOfDirectoryAtPath:importDir error:nil];
    NSString *candidate = nil;
    for (NSString *f in files) {
        if ([f.lowercaseString hasSuffix:@".db"] || [f.lowercaseString hasSuffix:@".sqlite"]) {
            candidate = [importDir stringByAppendingPathComponent:f];
            break;
        }
    }
    if (!candidate) {
        self.toastLabel.text = @"Hãy chép tệp .db vào Tệp -> LocalSandbox/Imports/";
        return;
    }

    std::string msg;
    bool ok = sandbox::db::SandboxDatabase::Instance().HotSwapImport(candidate.UTF8String, msg);
    [self refreshMetricsHeader];
    self.toastLabel.text = [NSString stringWithFormat:@"%@ (%s)",
                            ok ? @"Đã nhập snapshot thành công" : @"Nhập thất bại", msg.c_str()];
}

- (void)actionCloseOverlay {
    self.panelContainer.hidden = YES;
    self.overlayWindow.hidden = YES;
}

@end

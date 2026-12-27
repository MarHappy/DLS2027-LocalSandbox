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
    BOOL isLocal = (mode == sandbox::server::SandboxMode::kLocalSandbox);
    NSString *modeBadge = isLocal ? @"LOCAL_SANDBOX" : @"PASSTHROUGH_CAPTURE";

    uint64_t st_pairs = sandbox::server::TrafficLogger::Instance().SecureTransportPairs();
    size_t cap_tpls   = sandbox::server::SecureTransportCaptureManager::Instance().CountSavedTemplates();

    auto prof = sandbox::db::SandboxDatabase::Instance().HandleGetFullProfile();
    int64_t rev   = prof["account"].value("revision", 1LL);
    int64_t coins = prof["wallet"].value("coins", 0LL);
    int64_t gems  = prof["wallet"].value("gems", 0LL);

    self.metricsLabel.text = [NSString stringWithFormat:
        @"MODE: %@ | ST_Pairs:%llu | Tpl:%zu | Rev:%lld | C:%lld G:%lld",
        modeBadge, st_pairs, cap_tpls, rev, coins, gems];

    auto& trace = sandbox::server::BootTraceLogger::Instance();
    uint64_t dnsCnt = trace.DnsQueryCount();
    uint64_t evCnt  = trace.EventCount();
    std::string lastEv = trace.LastEvent();
    NSString *lastEvObj = [NSString stringWithUTF8String:lastEv.c_str()] ?: @"";
    self.bootTraceLabel.text = [NSString stringWithFormat:@"DNS:%llu | Trace#%llu: %@",
                                dnsCnt, evCnt, lastEvObj];

    if (self.modeToggleButton) {
        if (isLocal) {
            self.modeToggleButton.backgroundColor = [UIColor colorWithRed:0.84 green:0.42 blue:0.12 alpha:0.92];
            [self.modeToggleButton setTitle:@"切换模式: 当前[本地沙盒] -> 切回透传抓包" forState:UIControlStateNormal];
        } else {
            self.modeToggleButton.backgroundColor = [UIColor colorWithRed:0.14 green:0.58 blue:0.44 alpha:0.92];
            [self.modeToggleButton setTitle:@"切换模式: 当前[透传抓包] -> 切至本地沙盒" forState:UIControlStateNormal];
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
    titleLabel.text = @"DLS27 Dual-Mode QA Console (SecureTransport arm64)";
    titleLabel.font = [UIFont boldSystemFontOfSize:13.5];
    titleLabel.textColor = UIColor.whiteColor;
    [self.panelContainer.contentView addSubview:titleLabel];

    self.metricsLabel = [[UILabel alloc] initWithFrame:CGRectMake(14.0, 31.0, 382.0, 15.0)];
    self.metricsLabel.font = [UIFont monospacedDigitSystemFontOfSize:10.0 weight:UIFontWeightMedium];
    self.metricsLabel.textColor = [UIColor colorWithRed:0.42 green:0.95 blue:0.66 alpha:1.0];
    self.metricsLabel.adjustsFontSizeToFitWidth = YES;
    self.metricsLabel.minimumScaleFactor = 0.72;
    self.metricsLabel.text = @"MODE: PASSTHROUGH_CAPTURE";
    [self.panelContainer.contentView addSubview:self.metricsLabel];

    self.bootTraceLabel = [[UILabel alloc] initWithFrame:CGRectMake(14.0, 47.0, 382.0, 15.0)];
    self.bootTraceLabel.font = [UIFont monospacedDigitSystemFontOfSize:9.8 weight:UIFontWeightRegular];
    self.bootTraceLabel.textColor = [UIColor colorWithRed:0.64 green:0.84 blue:1.0 alpha:1.0];
    self.bootTraceLabel.lineBreakMode = NSLineBreakByTruncatingTail;
    self.bootTraceLabel.text = @"DNS:0 | Trace#0: Waiting...";
    [self.panelContainer.contentView addSubview:self.bootTraceLabel];

    self.toastLabel = [[UILabel alloc] initWithFrame:CGRectMake(14.0, 63.0, 382.0, 15.0)];
    self.toastLabel.font = [UIFont systemFontOfSize:10.8 weight:UIFontWeightRegular];
    self.toastLabel.textColor = [UIColor colorWithRed:1.0 green:0.86 blue:0.42 alpha:1.0];
    self.toastLabel.adjustsFontSizeToFitWidth = YES;
    self.toastLabel.minimumScaleFactor = 0.75;
    self.toastLabel.text = @"3-Finger Double-Tap anywhere to show/hide";
    [self.panelContainer.contentView addSubview:self.toastLabel];

    UIScrollView *scroll = [[UIScrollView alloc] initWithFrame:CGRectMake(0.0, 82.0, 410.0, 254.0)];
    scroll.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
    scroll.showsVerticalScrollIndicator = YES;

    NSArray<NSString *> *btnTitles = @[
        @"切换模式：透传抓包进游戏 <-> 本地沙盒接管",
        @"提取游戏原生存档 (RemoteProfile.dat / LocalSave.dat / dlsconfig.dat)",
        @"从 GameSaves/Restore/ 写回覆盖游戏原生存档",
        @"补满本地沙盒货币与教练道具配额 (Ledger Refill)",
        @"加载自定义阵容预设 (presets/custom_career_preset.json)",
        @"全队满体能消伤停 + 强制刷新转会市场",
        @"热重载配置 (sandbox_config.json)",
        @"导出 SQLite 存档快照至 Exports/",
        @"从 Imports/ 热导入外部 SQLite 存档",
        @"关闭悬浮控制台"
    ];

    SEL actions[10] = {
        @selector(actionToggleSandboxMode),
        @selector(actionExtractNativeGameSaves),
        @selector(actionRestoreNativeGameSaves),
        @selector(actionRefillResources),
        @selector(actionImportCustomPreset),
        @selector(actionHealAndRefreshMarket),
        @selector(actionReloadSandboxConfig),
        @selector(actionExportSnapshot),
        @selector(actionImportSnapshot),
        @selector(actionCloseOverlay)
    };

    CGFloat curY = 4.0;
    for (NSUInteger i = 0; i < btnTitles.count; ++i) {
        UIButton *btn = [UIButton buttonWithType:UIButtonTypeSystem];
        btn.frame = CGRectMake(14.0, curY, 382.0, 34.0);
        btn.autoresizingMask = UIViewAutoresizingFlexibleWidth;
        if (i == 0) {
            self.modeToggleButton = btn;
            btn.backgroundColor = [UIColor colorWithRed:0.14 green:0.58 blue:0.44 alpha:0.92];
        } else if (i == 1 || i == 2) {
            btn.backgroundColor = [UIColor colorWithRed:0.42 green:0.32 blue:0.78 alpha:0.90];
        } else if (i == 9) {
            btn.backgroundColor = [UIColor colorWithWhite:1.0 alpha:0.12];
        } else {
            btn.backgroundColor = [UIColor colorWithRed:0.15 green:0.46 blue:0.90 alpha:0.88];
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
    self.toastLabel.text = [NSString stringWithFormat:@"已切换至 [%s] 并持久化至 sandbox_config.json", newMode.c_str()];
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

    self.toastLabel.text = [NSString stringWithFormat:@"已提取 %lu 个原生存档 -> GameSaves/%@/",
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
        self.toastLabel.text = @"请先将 .dat/.json 放入 文件App -> LocalSandbox/GameSaves/Restore/";
    } else {
        self.toastLabel.text = [NSString stringWithFormat:@"已写回覆盖 %lu 个原生存档（杀后台重启生效）",
                                (unsigned long)restoredCount];
    }
}

- (void)actionRefillResources {
    auto res = sandbox::db::SandboxDatabase::Instance().QARefillResources();
    int64_t rev = res.value("revision", 0LL);
    [self refreshMetricsHeader];
    self.toastLabel.text = [NSString stringWithFormat:@"已通过事务账本补齐满资源 (Rev=%lld)", rev];
}

- (void)actionImportCustomPreset {
    std::string presetPath = sandbox::server::SandboxConfigManager::Instance().GetCustomPresetPath();
    nlohmann::json result;
    bool ok = sandbox::db::SandboxDatabase::Instance().ImportCustomCareerPreset(presetPath, result);
    [self refreshMetricsHeader];
    if (ok) {
        std::string club = result.value("club_name", "Custom FC");
        int div          = result.value("division_tier", 1);
        int rounds       = result.value("simulated_rounds", 0);
        size_t rcnt      = result.value("roster_count", 0ULL);
        self.toastLabel.text = [NSString stringWithFormat:@"已导入预设 [%s] Div:%d 轮次:%d 球员:%zu",
                                club.c_str(), div, rounds, rcnt];
    } else {
        std::string err = result.value("error", "IMPORT_FAILED");
        self.toastLabel.text = [NSString stringWithFormat:@"预设导入失败: %s", err.c_str()];
    }
}

- (void)actionHealAndRefreshMarket {
    auto res = sandbox::db::SandboxDatabase::Instance().QAHealSquadAndRefreshMarket();
    size_t mcnt = res.value("market_count", 0ULL);
    [self refreshMetricsHeader];
    self.toastLabel.text = [NSString stringWithFormat:@"全队体能 100%% 伤停清零，市场已重刷 (%zu 人)", mcnt];
}

- (void)actionReloadSandboxConfig {
    std::string summary;
    bool ok = sandbox::server::SandboxConfigManager::Instance().ReloadConfig(summary);
    [self refreshMetricsHeader];
    self.toastLabel.text = [NSString stringWithFormat:@"%@: %s",
                            ok ? @"配置重载成功" : @"配置重载告警", summary.c_str()];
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
        ? [NSString stringWithFormat:@"已导出至 文件App -> LocalSandbox/Exports/%@", fileName]
        : [NSString stringWithFormat:@"导出失败: %s", msg.c_str()];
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
        self.toastLabel.text = @"请先将备份 .db 放入 文件App -> LocalSandbox/Imports/";
        return;
    }

    std::string msg;
    bool ok = sandbox::db::SandboxDatabase::Instance().HotSwapImport(candidate.UTF8String, msg);
    [self refreshMetricsHeader];
    self.toastLabel.text = [NSString stringWithFormat:@"%@ (%s)",
                            ok ? @"存档热替换成功" : @"热替换拒绝", msg.c_str()];
}

- (void)actionCloseOverlay {
    self.panelContainer.hidden = YES;
    self.overlayWindow.hidden = YES;
}

@end

// SandboxOverlay.mm
// Landscape/Portrait Safe UIKit QA Overlay Console with Custom Career Preset Loader,
// Resource Ledger Refill, Dynamic Config Hot-Reload, and Files.app DB Snapshot Backup.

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
@property (nonatomic, strong) UILabel *toastLabel;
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
    CGFloat w = MIN(400.0, bounds.size.width - 32.0);
    CGFloat h = MIN(315.0, bounds.size.height - 32.0);
    CGRect frame = self.panelContainer.frame;
    frame.size = CGSizeMake(w, h);
    if (frame.origin.x < 16.0 || frame.origin.x + w > bounds.size.width - 16.0) {
        frame.origin.x = 24.0;
    }
    if (frame.origin.y < 16.0 || frame.origin.y + h > bounds.size.height - 16.0) {
        frame.origin.y = 24.0;
    }
    self.panelContainer.frame = frame;
}

- (void)refreshMetricsHeader {
    auto prof = sandbox::db::SandboxDatabase::Instance().HandleGetFullProfile();
    int64_t rev   = prof["account"].value("revision", 1LL);
    int64_t coins = prof["wallet"].value("coins", 0LL);
    int64_t gems  = prof["wallet"].value("gems", 0LL);
    int div       = prof["career"].value("division_tier", 1);
    uint64_t total_req = sandbox::server::TrafficLogger::Instance().TotalRequests();
    uint64_t unm_req   = sandbox::server::TrafficLogger::Instance().UnmatchedRequests();

    self.metricsLabel.text = [NSString stringWithFormat:
        @"Rev:%lld | Div:%d | Coins:%lld | Gems:%lld | Req:%llu (Unmatched:%llu)",
        rev, div, coins, gems, total_req, unm_req];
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
    self.panelContainer.frame = CGRectMake(24.0, 28.0, 390.0, 310.0);
    self.panelContainer.layer.cornerRadius = 14.0;
    self.panelContainer.layer.masksToBounds = YES;
    self.panelContainer.layer.borderWidth = 1.0;
    self.panelContainer.layer.borderColor = [UIColor colorWithWhite:1.0 alpha:0.24].CGColor;
    self.panelContainer.hidden = YES;

    UIPanGestureRecognizer *pan = [[UIPanGestureRecognizer alloc] initWithTarget:self action:@selector(onDragPanel:)];
    [self.panelContainer addGestureRecognizer:pan];

    UILabel *titleLabel = [[UILabel alloc] initWithFrame:CGRectMake(14.0, 10.0, 360.0, 20.0)];
    titleLabel.text = @"DLS2027 Offline QA Sandbox Console (arm64)";
    titleLabel.font = [UIFont boldSystemFontOfSize:13.5];
    titleLabel.textColor = UIColor.whiteColor;
    [self.panelContainer.contentView addSubview:titleLabel];

    self.metricsLabel = [[UILabel alloc] initWithFrame:CGRectMake(14.0, 31.0, 362.0, 16.0)];
    self.metricsLabel.font = [UIFont monospacedDigitSystemFontOfSize:10.5 weight:UIFontWeightMedium];
    self.metricsLabel.textColor = [UIColor colorWithRed:0.42 green:0.95 blue:0.66 alpha:1.0];
    self.metricsLabel.text = @"Sandbox Engine Online";
    [self.panelContainer.contentView addSubview:self.metricsLabel];

    self.toastLabel = [[UILabel alloc] initWithFrame:CGRectMake(14.0, 48.0, 362.0, 16.0)];
    self.toastLabel.font = [UIFont systemFontOfSize:11.0 weight:UIFontWeightRegular];
    self.toastLabel.textColor = [UIColor colorWithRed:1.0 green:0.86 blue:0.42 alpha:1.0];
    self.toastLabel.text = @"3-Finger Double-Tap anywhere to show/hide";
    [self.panelContainer.contentView addSubview:self.toastLabel];

    UIScrollView *scroll = [[UIScrollView alloc] initWithFrame:CGRectMake(0.0, 68.0, 390.0, 238.0)];
    scroll.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
    scroll.showsVerticalScrollIndicator = YES;

    NSArray<NSString *> *btnTitles = @[
        @"1. 补满全量货币与教练道具配额 (Ledger Refill)",
        @"2. 加载自定义阵容预设 (presets/custom_career_preset.json)",
        @"3. 全队满体能消伤停 + 强制刷新转会市场",
        @"4. 热重载域名与路由配置 (sandbox_config.json)",
        @"5. 导出当前 SQLite 存档快照至「文件」Exports/",
        @"6. 从「文件」Imports/ 热导入外部 SQLite 存档",
        @"关闭悬浮控制台"
    ];

    SEL actions[7] = {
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
        btn.frame = CGRectMake(14.0, curY, 360.0, 34.0);
        btn.autoresizingMask = UIViewAutoresizingFlexibleWidth;
        if (i == 1) {
            btn.backgroundColor = [UIColor colorWithRed:0.14 green:0.60 blue:0.42 alpha:0.90];
        } else if (i == 6) {
            btn.backgroundColor = [UIColor colorWithWhite:1.0 alpha:0.12];
        } else {
            btn.backgroundColor = [UIColor colorWithRed:0.15 green:0.46 blue:0.90 alpha:0.88];
        }
        btn.layer.cornerRadius = 8.0;
        [btn setTitle:btnTitles[i] forState:UIControlStateNormal];
        [btn setTitleColor:UIColor.whiteColor forState:UIControlStateNormal];
        btn.titleLabel.font = [UIFont systemFontOfSize:12.5 weight:UIFontWeightSemibold];
        [btn addTarget:self action:actions[i] forControlEvents:UIControlEventTouchUpInside];
        [scroll addSubview:btn];
        curY += 40.0;
    }
    scroll.contentSize = CGSizeMake(360.0, curY + 8.0);
    [self.panelContainer.contentView addSubview:scroll];

    [rootVC.view addSubview:self.panelContainer];
    self.overlayWindow.interactivePanel = self.panelContainer;
    self.overlayWindow.hidden = YES;
}

- (void)onDragPanel:(UIPanGestureRecognizer *)pan {
    CGPoint delta = [pan translationInView:self.overlayWindow];
    self.panelContainer.center = CGPointMake(self.panelContainer.center.x + delta.x,
                                             self.panelContainer.center.y + delta.y);
    [pan setTranslation:CGPointZero inView:self.overlayWindow];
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

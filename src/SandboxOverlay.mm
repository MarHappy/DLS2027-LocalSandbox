// SandboxOverlay.mm
// Landscape/Portrait Safe 100% Vietnamese UIKit Control Console (v5.1):
//   - Solo With Friends on Same Wi-Fi / Personal Hotspot (UDP Auto-Discovery + Manual IP)
//   - Solo With Friends Remotely Over the Internet (6-Digit Room Code Cloud Relay + Direct IP / VPN)
//   - Full Resource Refill, Season Pass Level 21, Max 6 Club Facilities, Max 100 Squad, Star Market & Heal
//   - Dual/Tri-Mode Hot Switch, Native GameSave Backup/Restore, and Footer Credit: Tran Trong.

#import "SandboxOverlay.h"
#include "DLS27MultiplayerEngine.h"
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
    // Allow interactive UIAlertController popups presented on rootViewController to receive touches
    if (self.rootViewController.presentedViewController != nil) {
        return [super hitTest:point withEvent:event];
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
@property (nonatomic, strong) UILabel *soloStatusLabel;
@property (nonatomic, strong) UILabel *toastLabel;
@property (nonatomic, strong) UIButton *modeToggleButton;
@property (nonatomic, strong) NSTimer *liveRefreshTimer;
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

+ (NSString *)vietnameseModeName:(sandbox::server::SandboxMode)mode {
    switch (mode) {
        case sandbox::server::SandboxMode::kSmartAuto:
            return @"TỰ ĐỘNG";
        case sandbox::server::SandboxMode::kLocalSandbox:
            return @"SANDBOX NỘI BỘ";
        case sandbox::server::SandboxMode::kPassthroughCapture:
            return @"MẶC ĐỊNH GỐC";
    }
    return @"TỰ ĐỘNG";
}

- (void)startLiveRefreshTimer {
    [self stopLiveRefreshTimer];
    self.liveRefreshTimer = [NSTimer scheduledTimerWithTimeInterval:1.0
                                                             target:self
                                                           selector:@selector(onLiveTimerTick)
                                                           userInfo:nil
                                                            repeats:YES];
}

- (void)stopLiveRefreshTimer {
    if (self.liveRefreshTimer != nil) {
        [self.liveRefreshTimer invalidate];
        self.liveRefreshTimer = nil;
    }
}

- (void)onLiveTimerTick {
    if (self.overlayWindow.hidden || self.panelContainer.hidden) {
        [self stopLiveRefreshTimer];
        return;
    }
    [self refreshMetricsHeader];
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
        [self startLiveRefreshTimer];
    } else {
        [self stopLiveRefreshTimer];
    }
}

- (void)clampPanelInsideScreen {
    CGRect bounds = self.overlayWindow.bounds;
    CGFloat w = MIN(432.0, bounds.size.width - 24.0);
    CGFloat h = MIN(368.0, bounds.size.height - 20.0);
    CGRect frame = self.panelContainer.frame;
    frame.size = CGSizeMake(w, h);
    if (frame.origin.x < 12.0 || frame.origin.x + w > bounds.size.width - 12.0) {
        frame.origin.x = 18.0;
    }
    if (frame.origin.y < 10.0 || frame.origin.y + h > bounds.size.height - 10.0) {
        frame.origin.y = 14.0;
    }
    self.panelContainer.frame = frame;
}

- (void)refreshMetricsHeader {
    auto mode = sandbox::server::SandboxConfigManager::Instance().GetSandboxMode();
    NSString *modeBadge = [SandboxOverlayManager vietnameseModeName:mode];

    auto snap = sandbox::dls27::DLS27PrDEngine::Instance().GetOverlaySnapshot();
    NSString *clubObj = [NSString stringWithUTF8String:snap.club_name.c_str()] ?: @"DLS27 FC";
    NSString *lastTxObj = [NSString stringWithUTF8String:snap.last_tx.c_str()] ?: @"CHƯA CÓ";
    if ([lastTxObj isEqualToString:@"NONE"]) {
        lastTxObj = @"CHƯA CÓ";
    }

    self.metricsLabel.text = [NSString stringWithFormat:
        @"CHẾ ĐỘ: %@ | CLB: %@ | Đội hình: %zu | Vé Mùa: CAO CẤP (%d/21)",
        modeBadge, clubObj, snap.squad_size, static_cast<int>(snap.season_pass_tier)];

    self.bootTraceLabel.text = [NSString stringWithFormat:
        @"Vàng: %lld | Kim Cương: %lld | Giao dịch #%llu: %@",
        static_cast<long long>(snap.coins),
        static_cast<long long>(snap.gems),
        static_cast<unsigned long long>(snap.tx_count),
        lastTxObj];

    auto soloSnap = sandbox::mp::DLS27MultiplayerEngine::Instance().GetStatusSnapshot();
    NSString *soloText = [NSString stringWithUTF8String:soloSnap.status_vi.c_str()] ?: @"SOLO: Tắt";
    self.soloStatusLabel.text = soloText;
    if (soloSnap.mode == sandbox::mp::SoloSessionMode::kInactive) {
        self.soloStatusLabel.textColor = [UIColor colorWithRed:0.74 green:0.80 blue:0.88 alpha:1.0];
    } else {
        self.soloStatusLabel.textColor = [UIColor colorWithRed:0.32 green:0.98 blue:0.86 alpha:1.0];
    }

    if (self.modeToggleButton) {
        if (mode == sandbox::server::SandboxMode::kSmartAuto) {
            self.modeToggleButton.backgroundColor = [UIColor colorWithRed:0.14 green:0.58 blue:0.44 alpha:0.92];
            [self.modeToggleButton setTitle:@"Chế Độ Mạng: [TỰ ĐỘNG] -> Đổi Sang SANDBOX NỘI BỘ"
                                   forState:UIControlStateNormal];
        } else if (mode == sandbox::server::SandboxMode::kLocalSandbox) {
            self.modeToggleButton.backgroundColor = [UIColor colorWithRed:0.84 green:0.42 blue:0.12 alpha:0.92];
            [self.modeToggleButton setTitle:@"Chế Độ Mạng: [SANDBOX NỘI BỘ] -> Đổi Sang MẶC ĐỊNH GỐC"
                                   forState:UIControlStateNormal];
        } else {
            self.modeToggleButton.backgroundColor = [UIColor colorWithRed:0.35 green:0.42 blue:0.55 alpha:0.92];
            [self.modeToggleButton setTitle:@"Chế Độ Mạng: [MẶC ĐỊNH GỐC] -> Đổi Sang TỰ ĐỘNG"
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
    self.panelContainer.frame = CGRectMake(18.0, 14.0, 424.0, 360.0);
    self.panelContainer.layer.cornerRadius = 14.0;
    self.panelContainer.layer.masksToBounds = YES;
    self.panelContainer.layer.borderWidth = 1.0;
    self.panelContainer.layer.borderColor = [UIColor colorWithWhite:1.0 alpha:0.24].CGColor;
    self.panelContainer.hidden = YES;

    UIPanGestureRecognizer *pan = [[UIPanGestureRecognizer alloc] initWithTarget:self action:@selector(onDragPanel:)];
    [self.panelContainer addGestureRecognizer:pan];

    UILabel *titleLabel = [[UILabel alloc] initWithFrame:CGRectMake(14.0, 8.0, 396.0, 19.0)];
    titleLabel.autoresizingMask = UIViewAutoresizingFlexibleWidth;
    titleLabel.text = @"DLS 2027 Bảng Điều Khiển v5.1 (Solo Wi-Fi & Online)";
    titleLabel.font = [UIFont boldSystemFontOfSize:13.2];
    titleLabel.textColor = UIColor.whiteColor;
    [self.panelContainer.contentView addSubview:titleLabel];

    self.metricsLabel = [[UILabel alloc] initWithFrame:CGRectMake(14.0, 28.0, 396.0, 14.0)];
    self.metricsLabel.autoresizingMask = UIViewAutoresizingFlexibleWidth;
    self.metricsLabel.font = [UIFont monospacedDigitSystemFontOfSize:9.8 weight:UIFontWeightMedium];
    self.metricsLabel.textColor = [UIColor colorWithRed:0.42 green:0.95 blue:0.66 alpha:1.0];
    self.metricsLabel.adjustsFontSizeToFitWidth = YES;
    self.metricsLabel.minimumScaleFactor = 0.72;
    self.metricsLabel.text = @"CHẾ ĐỘ: TỰ ĐỘNG";
    [self.panelContainer.contentView addSubview:self.metricsLabel];

    self.bootTraceLabel = [[UILabel alloc] initWithFrame:CGRectMake(14.0, 43.0, 396.0, 14.0)];
    self.bootTraceLabel.autoresizingMask = UIViewAutoresizingFlexibleWidth;
    self.bootTraceLabel.font = [UIFont monospacedDigitSystemFontOfSize:9.6 weight:UIFontWeightRegular];
    self.bootTraceLabel.textColor = [UIColor colorWithRed:0.64 green:0.84 blue:1.0 alpha:1.0];
    self.bootTraceLabel.lineBreakMode = NSLineBreakByTruncatingTail;
    self.bootTraceLabel.text = @"Vàng: 88888888 | Kim Cương: 888888";
    [self.panelContainer.contentView addSubview:self.bootTraceLabel];

    self.soloStatusLabel = [[UILabel alloc] initWithFrame:CGRectMake(14.0, 58.0, 396.0, 15.0)];
    self.soloStatusLabel.autoresizingMask = UIViewAutoresizingFlexibleWidth;
    self.soloStatusLabel.font = [UIFont monospacedDigitSystemFontOfSize:10.0 weight:UIFontWeightSemibold];
    self.soloStatusLabel.textColor = [UIColor colorWithRed:0.32 green:0.98 blue:0.86 alpha:1.0];
    self.soloStatusLabel.adjustsFontSizeToFitWidth = YES;
    self.soloStatusLabel.minimumScaleFactor = 0.70;
    self.soloStatusLabel.text = @"SOLO: Tắt (Chạm nút Solo bên dưới để đá với bạn bè)";
    [self.panelContainer.contentView addSubview:self.soloStatusLabel];

    self.toastLabel = [[UILabel alloc] initWithFrame:CGRectMake(14.0, 74.0, 396.0, 15.0)];
    self.toastLabel.autoresizingMask = UIViewAutoresizingFlexibleWidth;
    self.toastLabel.font = [UIFont systemFontOfSize:10.5 weight:UIFontWeightRegular];
    self.toastLabel.textColor = [UIColor colorWithRed:1.0 green:0.86 blue:0.42 alpha:1.0];
    self.toastLabel.adjustsFontSizeToFitWidth = YES;
    self.toastLabel.minimumScaleFactor = 0.72;
    self.toastLabel.text = @"Chạm đúp 3 ngón tay vào màn hình để ẩn hoặc hiện menu";
    [self.panelContainer.contentView addSubview:self.toastLabel];

    UIScrollView *scroll = [[UIScrollView alloc] initWithFrame:CGRectMake(0.0, 92.0, 424.0, 244.0)];
    scroll.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
    scroll.showsVerticalScrollIndicator = YES;

    NSArray<NSString *> *btnTitles = @[
        @"[Solo Wi-Fi] Tạo Phòng Chủ (Cùng Wi-Fi / Điểm Phát Sóng)",
        @"[Solo Wi-Fi] Tìm & Vào Phòng Bạn Bè (Cùng Wi-Fi)",
        @"[Solo Online] Tạo Phòng Đá Từ Xa Qua Mạng (Mã 6 Số)",
        @"[Solo Online] Vào Phòng Từ Xa (Nhập Mã Phòng / IP)",
        @"[Solo] Ngắt Kết Nối Phòng Solo & Về Mặc Định",
        @"Bơm Đầy Tài Nguyên & Mở Khóa 100% Tính Năng",
        @"Kích Hoạt Vé Mùa Cao Cấp & Mở Khóa Đủ Cấp 21",
        @"Nâng Tối Đa 6 Cơ Sở CLB (Ký Túc Xá Tối Đa 64 Chỗ)",
        @"Nâng Tối Đa Chỉ Số Đội Hình Hiện Tại (Full 100)",
        @"Làm Mới TTCN Toàn Siêu Sao 84-87+ & Hồi 100% Thể Lực",
        @"Chế Độ Mạng: [TỰ ĐỘNG] -> Đổi Sang SANDBOX NỘI BỘ",
        @"Sao Lưu Hồ Sơ Gốc Ra Tệp (LocalSandbox/GameSaves/)",
        @"Khôi Phục Hồ Sơ Gốc Từ GameSaves/Restore/",
        @"Đóng Bảng Điều Khiển"
    ];

    SEL actions[14] = {
        @selector(actionStartLanHost),
        @selector(actionScanAndJoinLan),
        @selector(actionStartOnlineHost),
        @selector(actionJoinOnlineByCodeOrIp),
        @selector(actionStopSoloSession),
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
        btn.frame = CGRectMake(14.0, curY, 396.0, 33.0);
        btn.autoresizingMask = UIViewAutoresizingFlexibleWidth;
        if (i == 0 || i == 1) {
            btn.backgroundColor = [UIColor colorWithRed:0.08 green:0.56 blue:0.68 alpha:0.95];
        } else if (i == 2 || i == 3) {
            btn.backgroundColor = [UIColor colorWithRed:0.52 green:0.24 blue:0.84 alpha:0.95];
        } else if (i == 4) {
            btn.backgroundColor = [UIColor colorWithRed:0.72 green:0.22 blue:0.24 alpha:0.92];
        } else if (i == 6) {
            btn.backgroundColor = [UIColor colorWithRed:0.78 green:0.54 blue:0.10 alpha:0.94];
        } else if (i == 7) {
            btn.backgroundColor = [UIColor colorWithRed:0.16 green:0.62 blue:0.32 alpha:0.93];
        } else if (i == 10) {
            self.modeToggleButton = btn;
            btn.backgroundColor = [UIColor colorWithRed:0.14 green:0.58 blue:0.44 alpha:0.92];
        } else if (i == 11 || i == 12) {
            btn.backgroundColor = [UIColor colorWithRed:0.42 green:0.32 blue:0.78 alpha:0.90];
        } else if (i == 13) {
            btn.backgroundColor = [UIColor colorWithWhite:1.0 alpha:0.15];
        } else {
            btn.backgroundColor = [UIColor colorWithRed:0.15 green:0.46 blue:0.90 alpha:0.90];
        }
        btn.layer.cornerRadius = 8.0;
        [btn setTitle:btnTitles[i] forState:UIControlStateNormal];
        [btn setTitleColor:UIColor.whiteColor forState:UIControlStateNormal];
        btn.titleLabel.font = [UIFont systemFontOfSize:11.8 weight:UIFontWeightSemibold];
        btn.titleLabel.adjustsFontSizeToFitWidth = YES;
        btn.titleLabel.minimumScaleFactor = 0.78;
        [btn addTarget:self action:actions[i] forControlEvents:UIControlEventTouchUpInside];
        [scroll addSubview:btn];
        curY += 38.5;
    }

    // End-of-scroll Credit row
    UILabel *scrollCreditLabel = [[UILabel alloc] initWithFrame:CGRectMake(14.0, curY + 2.0, 396.0, 22.0)];
    scrollCreditLabel.autoresizingMask = UIViewAutoresizingFlexibleWidth;
    scrollCreditLabel.textAlignment = NSTextAlignmentCenter;
    scrollCreditLabel.font = [UIFont boldSystemFontOfSize:11.5];
    scrollCreditLabel.textColor = [UIColor colorWithRed:1.0 green:0.84 blue:0.35 alpha:0.98];
    scrollCreditLabel.text = @"Credit: Tran Trong";
    [scroll addSubview:scrollCreditLabel];
    curY += 28.0;

    scroll.contentSize = CGSizeMake(396.0, curY + 6.0);
    [self.panelContainer.contentView addSubview:scroll];

    // Pinned bottom bar credit so "Credit: Tran Trong" is always visible at the bottom of the menu
    UILabel *footerCredit = [[UILabel alloc] initWithFrame:CGRectMake(14.0, 338.0, 396.0, 18.0)];
    footerCredit.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleTopMargin;
    footerCredit.textAlignment = NSTextAlignmentCenter;
    footerCredit.font = [UIFont systemFontOfSize:11.0 weight:UIFontWeightBold];
    footerCredit.textColor = [UIColor colorWithRed:0.96 green:0.82 blue:0.36 alpha:0.96];
    footerCredit.text = @"Credit: Tran Trong";
    [self.panelContainer.contentView addSubview:footerCredit];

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

- (void)presentVietnameseAlertWithTitle:(NSString *)title
                                message:(NSString *)message
                               copyCode:(NSString *)copyCode {
    UIViewController *rootVC = self.overlayWindow.rootViewController;
    if (!rootVC || rootVC.presentedViewController != nil) return;

    UIAlertController *alert = [UIAlertController alertControllerWithTitle:title
                                                                   message:message
                                                            preferredStyle:UIAlertControllerStyleAlert];
    if (copyCode.length > 0) {
        [alert addAction:[UIAlertAction actionWithTitle:[NSString stringWithFormat:@"Sao Chép Mã (%@)", copyCode]
                                                  style:UIAlertActionStyleDefault
                                                handler:^(__unused UIAlertAction *act) {
            [UIPasteboard generalPasteboard].string = copyCode;
            self.toastLabel.text = [NSString stringWithFormat:@"Đã sao chép mã: %@", copyCode];
        }]];
    }
    [alert addAction:[UIAlertAction actionWithTitle:@"Đã Hiểu"
                                              style:UIAlertActionStyleCancel
                                            handler:nil]];
    [rootVC presentViewController:alert animated:YES completion:nil];
}

// ==================== Solo Wi-Fi & Online Actions ====================

- (void)actionStartLanHost {
    auto snap = sandbox::dls27::DLS27PrDEngine::Instance().GetOverlaySnapshot();
    std::string msg;
    bool ok = sandbox::mp::DLS27MultiplayerEngine::Instance().StartLanHostRoom(snap.club_name, msg);
    [self refreshMetricsHeader];
    NSString *nsMsg = [NSString stringWithUTF8String:msg.c_str()] ?: @"Đã xử lý phòng Wi-Fi.";
    self.toastLabel.text = nsMsg;

    if (ok) {
        auto solo = sandbox::mp::DLS27MultiplayerEngine::Instance().GetStatusSnapshot();
        NSString *codeStr = [NSString stringWithUTF8String:solo.room_code.c_str()] ?: @"12345";
        NSString *ipStr   = [NSString stringWithUTF8String:solo.local_lan_ip.c_str()] ?: @"127.0.0.1";
        NSString *guide = [NSString stringWithFormat:
            @"IP Chủ Phòng: %@\nMã Giao Hữu: %@\n\n"
            @"Bước 1: Bảo bạn bè (cùng Wi-Fi hoặc bắt Hotspot của bạn) mở menu 3 ngón bấm 'Tìm & Vào Phòng Bạn Bè'.\n"
            @"Bước 2: Cả 2 cùng vào Dream League Live -> Giao Hữu Bạn Bè (Friend Match) -> Nhập mã %@ và bấm Bắt Đầu!",
            ipStr, codeStr, codeStr];
        [self presentVietnameseAlertWithTitle:@"Đã Tạo Phòng Chủ Wi-Fi"
                                      message:guide
                                     copyCode:codeStr];
    }
}

- (void)promptManualLanIpInput {
    UIViewController *rootVC = self.overlayWindow.rootViewController;
    if (!rootVC || rootVC.presentedViewController != nil) return;

    UIAlertController *alert = [UIAlertController
        alertControllerWithTitle:@"Nhập IP Chủ Phòng Wi-Fi"
                         message:@"Nhập địa chỉ IP hiện trên máy chủ phòng (ví dụ: 192.168.1.25 hoặc 172.20.10.1) và Mã Giao Hữu:"
                  preferredStyle:UIAlertControllerStyleAlert];

    [alert addTextFieldWithConfigurationHandler:^(UITextField *tf) {
        tf.placeholder = @"Địa chỉ IP chủ phòng (VD: 192.168.1.25)";
        tf.keyboardType = UIKeyboardTypeNumbersAndPunctuation;
        tf.clearButtonMode = UITextFieldViewModeWhileEditing;
    }];
    [alert addTextFieldWithConfigurationHandler:^(UITextField *tf) {
        tf.placeholder = @"Mã Giao Hữu (VD: 12345)";
        tf.keyboardType = UIKeyboardTypeASCIICapable;
        tf.clearButtonMode = UITextFieldViewModeWhileEditing;
    }];

    [alert addAction:[UIAlertAction actionWithTitle:@"Hủy" style:UIAlertActionStyleCancel handler:nil]];
    [alert addAction:[UIAlertAction actionWithTitle:@"Kết Nối Ngay"
                                              style:UIAlertActionStyleDefault
                                            handler:^(__unused UIAlertAction *act) {
        NSString *ipInput   = alert.textFields.firstObject.text ?: @"";
        NSString *codeInput = (alert.textFields.count > 1) ? (alert.textFields[1].text ?: @"") : @"";
        std::string msg;
        sandbox::mp::DLS27MultiplayerEngine::Instance().JoinLanOrDirectIpRoom(
            ipInput.UTF8String ?: "", codeInput.UTF8String ?: "", true, msg);
        [self refreshMetricsHeader];
        self.toastLabel.text = [NSString stringWithUTF8String:msg.c_str()] ?: @"Đã cập nhật kết nối.";
    }]];
    [rootVC presentViewController:alert animated:YES completion:nil];
}

- (void)actionScanAndJoinLan {
    self.toastLabel.text = @"Đang quét phòng bạn bè trong cùng mạng Wi-Fi / Hotspot...";
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        auto rooms = sandbox::mp::DLS27MultiplayerEngine::Instance().ScanLanRooms(650);
        dispatch_async(dispatch_get_main_queue(), ^{
            UIViewController *rootVC = self.overlayWindow.rootViewController;
            if (!rootVC || rootVC.presentedViewController != nil) return;

            if (rooms.empty()) {
                self.toastLabel.text = @"Không thấy sóng quảng bá tự động -> Mở khung nhập IP trực tiếp.";
                [self promptManualLanIpInput];
                return;
            }

            UIAlertController *sheet = [UIAlertController
                alertControllerWithTitle:@"Tìm Thấy Phòng Solo Wi-Fi"
                                 message:@"Chọn phòng bạn bè để kết nối tự động:"
                          preferredStyle:UIAlertControllerStyleAlert];

            for (const auto &r : rooms) {
                NSString *club  = [NSString stringWithUTF8String:r.club_name.c_str()] ?: @"DLS27 FC";
                NSString *ip    = [NSString stringWithUTF8String:r.host_ip.c_str()] ?: @"";
                NSString *rcode = [NSString stringWithUTF8String:r.room_code.c_str()] ?: @"12345";
                uint16_t mport  = r.matching_port;

                NSString *btnText = [NSString stringWithFormat:@"%@ (%@) - Mã: %@", club, ip, rcode];
                [sheet addAction:[UIAlertAction actionWithTitle:btnText
                                                          style:UIAlertActionStyleDefault
                                                        handler:^(__unused UIAlertAction *act) {
                    std::string endpoint = std::string(ip.UTF8String) + ":" + std::to_string(mport);
                    std::string msg;
                    bool ok = sandbox::mp::DLS27MultiplayerEngine::Instance().JoinLanOrDirectIpRoom(
                        endpoint, rcode.UTF8String, true, msg);
                    [self refreshMetricsHeader];
                    self.toastLabel.text = [NSString stringWithUTF8String:msg.c_str()] ?: @"Đã vào phòng.";
                    if (ok) {
                        NSString *tip = [NSString stringWithFormat:
                            @"Đã nối máy chủ %@!\nBây giờ hãy vào Dream League Live -> Giao Hữu Bạn Bè -> Nhập mã %@ để bắt đầu đá!",
                            ip, rcode];
                        [self presentVietnameseAlertWithTitle:@"Kết Nối Phòng Wi-Fi Thành Công"
                                                      message:tip
                                                     copyCode:rcode];
                    }
                }]];
            }

            [sheet addAction:[UIAlertAction actionWithTitle:@"Nhập IP Chủ Phòng Thủ Công..."
                                                      style:UIAlertActionStyleDefault
                                                    handler:^(__unused UIAlertAction *act) {
                [self promptManualLanIpInput];
            }]];
            [sheet addAction:[UIAlertAction actionWithTitle:@"Đóng" style:UIAlertActionStyleCancel handler:nil]];
            [rootVC presentViewController:sheet animated:YES completion:nil];
        });
    });
}

- (void)actionStartOnlineHost {
    auto snap = sandbox::dls27::DLS27PrDEngine::Instance().GetOverlaySnapshot();
    std::string msg;
    bool ok = sandbox::mp::DLS27MultiplayerEngine::Instance().StartOnlineHostRoom(snap.club_name, msg);
    [self refreshMetricsHeader];
    self.toastLabel.text = [NSString stringWithUTF8String:msg.c_str()] ?: @"Đã tạo phòng Online.";

    if (ok) {
        auto solo = sandbox::mp::DLS27MultiplayerEngine::Instance().GetStatusSnapshot();
        NSString *codeStr = [NSString stringWithUTF8String:solo.room_code.c_str()] ?: @"100000";
        NSString *guide = [NSString stringWithFormat:
            @"Mã Phòng Từ Xa Của Bạn: %@\n\n"
            @"Bước 1: Gửi mã 6 số này cho bạn bè ở xa (khác Wi-Fi hoặc dùng 4G/5G).\n"
            @"Bước 2: Bạn bè mở menu 3 ngón -> bấm 'Vào Phòng Từ Xa' -> nhập mã %@.\n"
            @"Bước 3: Khi dòng trạng thái báo 'Relay: Đã nối', cả 2 cùng vào Dream League Live -> Giao Hữu Bạn Bè -> Nhập mã %@ để đá!",
            codeStr, codeStr, codeStr];
        [self presentVietnameseAlertWithTitle:@"Đã Tạo Phòng Solo Từ Xa Qua Mạng"
                                      message:guide
                                     copyCode:codeStr];
    }
}

- (void)actionJoinOnlineByCodeOrIp {
    UIViewController *rootVC = self.overlayWindow.rootViewController;
    if (!rootVC || rootVC.presentedViewController != nil) return;

    UIAlertController *alert = [UIAlertController
        alertControllerWithTitle:@"Vào Phòng Solo Từ Xa"
                         message:@"Nhập Mã Phòng 6 số bạn bè gửi (đá xuyên mạng Wi-Fi / 4G / 5G), hoặc nhập IP:Cổng nếu dùng Tailscale/VPN:"
                  preferredStyle:UIAlertControllerStyleAlert];

    [alert addTextFieldWithConfigurationHandler:^(UITextField *tf) {
        tf.placeholder = @"Mã Phòng 6 số (VD: 682941) hoặc IP";
        tf.keyboardType = UIKeyboardTypeNumbersAndPunctuation;
        tf.clearButtonMode = UITextFieldViewModeWhileEditing;
    }];

    [alert addAction:[UIAlertAction actionWithTitle:@"Hủy" style:UIAlertActionStyleCancel handler:nil]];
    [alert addAction:[UIAlertAction actionWithTitle:@"Vào Phòng"
                                              style:UIAlertActionStyleDefault
                                            handler:^(__unused UIAlertAction *act) {
        NSString *raw = alert.textFields.firstObject.text ?: @"";
        NSString *trimmed = [raw stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
        std::string msg;
        bool ok = false;

        if ([trimmed containsString:@"."] || [trimmed containsString:@":"]) {
            ok = sandbox::mp::DLS27MultiplayerEngine::Instance().JoinLanOrDirectIpRoom(
                trimmed.UTF8String ?: "", "12345", false, msg);
        } else {
            ok = sandbox::mp::DLS27MultiplayerEngine::Instance().JoinOnlineRoomByCode(
                trimmed.UTF8String ?: "", msg);
        }
        [self refreshMetricsHeader];
        self.toastLabel.text = [NSString stringWithUTF8String:msg.c_str()] ?: @"Đã xử lý kết nối.";

        if (ok && ![trimmed containsString:@"."]) {
            NSString *guide = [NSString stringWithFormat:
                @"Đã kích hoạt đường hầm Phòng Online [%@]!\n"
                @"Chờ 1-2 giây cho 'Relay: Đã nối', sau đó vào Dream League Live -> Giao Hữu Bạn Bè -> Nhập mã %@ cùng lúc với chủ phòng!",
                trimmed, trimmed];
            [self presentVietnameseAlertWithTitle:@"Đã Vào Phòng Từ Xa"
                                          message:guide
                                         copyCode:trimmed];
        }
    }]];
    [rootVC presentViewController:alert animated:YES completion:nil];
}

- (void)actionStopSoloSession {
    std::string msg;
    sandbox::mp::DLS27MultiplayerEngine::Instance().StopSoloSession(&msg);
    [self refreshMetricsHeader];
    self.toastLabel.text = [NSString stringWithUTF8String:msg.c_str()] ?: @"Đã ngắt kết nối Solo.";
}

// ==================== Existing Sandbox & Profile Actions (100% Vietnamese) ====================

- (void)actionToggleSandboxMode {
    std::string newModeRaw, msg;
    sandbox::server::SandboxConfigManager::Instance().ToggleSandboxModeAndPersist(newModeRaw, msg);
    auto modeEnum = sandbox::server::SandboxConfigManager::Instance().GetSandboxMode();
    NSString *viMode = [SandboxOverlayManager vietnameseModeName:modeEnum];
    [self refreshMetricsHeader];
    self.toastLabel.text = [NSString stringWithFormat:@"Đã chuyển sang chế độ mạng [%@]", viMode];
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

    self.toastLabel.text = [NSString stringWithFormat:@"Đã sao lưu %lu tệp hồ sơ -> GameSaves/%@/",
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
        self.toastLabel.text = @"Hãy chép tệp .dat/.json vào ứng dụng Tệp -> LocalSandbox/GameSaves/Restore/";
    } else {
        self.toastLabel.text = [NSString stringWithFormat:@"Đã khôi phục %lu tệp hồ sơ (hãy đóng hẳn game rồi mở lại)",
                                (unsigned long)restoredCount];
    }
}

- (void)actionRefillResources {
    sandbox::dls27::DLS27PrDEngine::Instance().QARefillAllResources();
    (void)sandbox::db::SandboxDatabase::Instance().QARefillResources();
    [self refreshMetricsHeader];
    self.toastLabel.text = @"Đã nạp 88M Vàng + 888K Kim Cương + 999 HLV/Tuyển Trạch & Mở 100% Tính Năng!";
}

- (void)actionUnlockFullSeasonPass {
    int32_t tier = sandbox::dls27::DLS27PrDEngine::Instance().QAUnlockFullSeasonPassTiers();
    [self refreshMetricsHeader];
    self.toastLabel.text = [NSString stringWithFormat:
        @"Đã kích hoạt Vé Mùa Cao Cấp + Mở Cấp %d/21 (vào mục Vé Mùa để nhận thưởng)",
        static_cast<int>(tier)];
}

- (void)actionMaxClubFacilities {
    sandbox::dls27::DLS27PrDEngine::Instance().QAMaxOutClubFacilitiesAndFormations();
    [self refreshMetricsHeader];
    self.toastLabel.text = @"Đã nâng tối đa 5 Sao cho cả 6 Cơ Sở CLB (Ký Túc Xá 64 chỗ + Mở Đủ Sơ Đồ)";
}

- (void)actionMaxOutSquadStats {
    size_t cnt = sandbox::dls27::DLS27PrDEngine::Instance().QAMaxOutCurrentSquadStats();
    [self refreshMetricsHeader];
    self.toastLabel.text = [NSString stringWithFormat:
        @"Đã nâng tối đa 100 chỉ số cho %zu cầu thủ (vào Đội Hình/TTCN để đồng bộ ngay)", cnt];
}

- (void)actionHealAndRefreshMarket {
    size_t mcnt = sandbox::dls27::DLS27PrDEngine::Instance().QARefreshStarTransferMarketAndHeal();
    (void)sandbox::db::SandboxDatabase::Instance().QAHealSquadAndRefreshMarket();
    [self refreshMetricsHeader];
    self.toastLabel.text = [NSString stringWithFormat:
        @"Đã hồi 100%% thể lực toàn đội & làm mới %zu siêu sao trên TTCN!", mcnt];
}

- (void)actionCloseOverlay {
    [self stopLiveRefreshTimer];
    self.panelContainer.hidden = YES;
    self.overlayWindow.hidden = YES;
}

@end

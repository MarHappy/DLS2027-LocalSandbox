// FCMobileOverlay.mm
// 100% Vietnamese 3-Finger Double-Tap Draggable Control Panel with "Credit: Tran Trong"

#import "FCMobileOverlay.h"
#import "FCMobileCompatAndUnlock.h"
#import "FCMobileCoreEngine.hpp"

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <mach-o/dyld.h>
#import <mach-o/loader.h>

#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

namespace {

fcmobile::FCMobileHookControlBlock* ResolveControlBlockForUi() {
    const intptr_t slide = fcmobile::compat::GetMainExecutableSlide();
    const uint32_t count = _dyld_image_count();
    for (uint32_t i = 0; i < count; ++i) {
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
                        const uintptr_t target =
                            static_cast<uintptr_t>(slide) + fcmobile::offsets::kDataHookControlBlockVa;
                        if (target >= seg_start &&
                            target + sizeof(fcmobile::FCMobileHookControlBlock) <= seg_end) {
                            return reinterpret_cast<fcmobile::FCMobileHookControlBlock*>(target);
                        }
                    }
                }
                cmd_ptr += lc->cmdsize;
            }
            break;
        }
    }
    return nullptr;
}

// Export downloaded FC Mobile DBs, configs, manifests, saves & Protobuf captures to Files app
std::string ExportGameDataSnapshotToSandbox(size_t& out_copied_count, uint64_t& out_total_bytes) {
    out_copied_count = 0;
    out_total_bytes = 0;

    const std::string sandbox_root = fcmobile::CaptureStorageEngine::Instance().RootDir();
    if (sandbox_root.empty()) return "";

    const std::string ts = fcmobile::util::CompactTimestampForFolder();
    const std::filesystem::path export_dir =
        std::filesystem::path(sandbox_root) / "GameDataExport" / ts;
    std::error_code ec;
    std::filesystem::create_directories(export_dir, ec);

    NSString* homeDir = NSHomeDirectory();
    std::vector<std::pair<std::string, std::filesystem::path>> scan_roots = {
        {"Documents", std::filesystem::path([homeDir stringByAppendingPathComponent:@"Documents"].UTF8String)},
        {"AppSupport", std::filesystem::path([homeDir stringByAppendingPathComponent:@"Library/Application Support"].UTF8String)},
        {"Preferences", std::filesystem::path([homeDir stringByAppendingPathComponent:@"Library/Preferences"].UTF8String)},
        {"Caches", std::filesystem::path([homeDir stringByAppendingPathComponent:@"Library/Caches"].UTF8String)},
    };

    nlohmann::json manifest;
    manifest["exported_at"] = fcmobile::util::UtcTimestampIso8601();
    manifest["app"] = "com.ea.ios.fifamobile v28.0.01";
    manifest["captured_rpc_pairs"] = fcmobile::CaptureStorageEngine::Instance().TotalCapturedPairs();
    manifest["files"] = nlohmann::json::array();

    const std::filesystem::path sandbox_canon = std::filesystem::weakly_canonical(sandbox_root, ec);

    auto should_export_file = [](const std::filesystem::path& p, uint64_t fsize) -> bool {
        if (fsize == 0 || fsize > 32ULL * 1024ULL * 1024ULL) return false;
        const std::string ext = fcmobile::util::ToLowerAscii(p.extension().string());
        static const std::vector<std::string> kSkipExts = {
            ".png", ".jpg", ".jpeg", ".webp", ".ktx", ".astc", ".mp3", ".mp4", ".wav", ".ogg"
        };
        for (const auto& sk : kSkipExts) {
            if (ext == sk) return false;
        }
        return true;
    };

    for (const auto& [bucket_name, root_path] : scan_roots) {
        if (!std::filesystem::exists(root_path, ec)) continue;
        for (auto it = std::filesystem::recursive_directory_iterator(
                 root_path, std::filesystem::directory_options::skip_permission_denied, ec);
             it != std::filesystem::recursive_directory_iterator();
             it.increment(ec)) {
            if (ec) { ec.clear(); continue; }
            const auto cur = it->path();
            const auto cur_canon = std::filesystem::weakly_canonical(cur, ec);
            if (!sandbox_canon.empty() && !cur_canon.empty()) {
                const std::string s_cur = cur_canon.string();
                const std::string s_sbx = sandbox_canon.string();
                if (s_cur.size() >= s_sbx.size() && s_cur.compare(0, s_sbx.size(), s_sbx) == 0) {
                    if (it->is_directory(ec)) it.disable_recursion_pending();
                    continue;
                }
            }
            if (!it->is_regular_file(ec)) continue;
            const uint64_t fsize = static_cast<uint64_t>(it->file_size(ec));
            if (ec || !should_export_file(cur, fsize)) { ec.clear(); continue; }

            const auto rel = std::filesystem::relative(cur, root_path, ec);
            if (ec) { ec.clear(); continue; }
            const std::filesystem::path dst = export_dir / bucket_name / rel;
            std::filesystem::create_directories(dst.parent_path(), ec);
            if (std::filesystem::copy_file(
                    cur, dst, std::filesystem::copy_options::overwrite_existing, ec)) {
                ++out_copied_count;
                out_total_bytes += fsize;
                nlohmann::json item;
                item["bucket"] = bucket_name;
                item["relative_path"] = fcmobile::util::SanitizeUtf8(rel.generic_string());
                item["size_bytes"] = fsize;
                manifest["files"].push_back(std::move(item));
            }
            if (out_copied_count >= 600) break;
        }
    }

    manifest["copied_file_count"] = out_copied_count;
    manifest["copied_total_bytes"] = out_total_bytes;

    std::ofstream mofs(export_dir / "manifest.json", std::ios::out | std::ios::trunc | std::ios::binary);
    if (mofs.is_open()) {
        mofs << manifest.dump(2, ' ', false, nlohmann::json::error_handler_t::replace) << "\n";
    }
    return ts;
}

} // namespace

@interface FCMobileSandboxOverlayController : NSObject
@property (nonatomic, strong) UIView* panelView;
@property (nonatomic, strong) UILabel* statsLabel;
@property (nonatomic, strong) UILabel* endpointLabel;
@property (nonatomic, strong) UILabel* feedbackLabel;
@property (nonatomic, strong) UIButton* fpsButton;
@property (nonatomic, strong) UIButton* ultraButton;
@property (nonatomic, strong) UIButton* http1Button;
@property (nonatomic, strong) NSTimer* refreshTimer;
+ (instancetype)shared;
- (void)attachGesturesToAllWindows;
- (void)togglePanel;
@end

@implementation FCMobileSandboxOverlayController

+ (instancetype)shared {
    static FCMobileSandboxOverlayController* s_ctrl = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        s_ctrl = [[FCMobileSandboxOverlayController alloc] init];
    });
    return s_ctrl;
}

- (UIWindow*)activeKeyWindow {
    for (UIScene* scene in [UIApplication sharedApplication].connectedScenes) {
        if (![scene isKindOfClass:[UIWindowScene class]]) continue;
        UIWindowScene* ws = (UIWindowScene*)scene;
        if (ws.activationState == UISceneActivationStateForegroundActive ||
            ws.activationState == UISceneActivationStateForegroundInactive) {
            for (UIWindow* w in ws.windows) {
                if (w.isKeyWindow && !w.isHidden) return w;
            }
            for (UIWindow* w in ws.windows) {
                if (!w.isHidden && w.bounds.size.width > 100) return w;
            }
        }
    }
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
    for (UIWindow* w in [UIApplication sharedApplication].windows) {
        if (w.isKeyWindow && !w.isHidden) return w;
    }
    return [UIApplication sharedApplication].windows.firstObject;
#pragma clang diagnostic pop
}

- (void)attachGesturesToAllWindows {
    dispatch_async(dispatch_get_main_queue(), ^{
        NSMutableArray<UIWindow*>* windows = [NSMutableArray array];
        for (UIScene* scene in [UIApplication sharedApplication].connectedScenes) {
            if ([scene isKindOfClass:[UIWindowScene class]]) {
                [windows addObjectsFromArray:((UIWindowScene*)scene).windows];
            }
        }
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
        for (UIWindow* w in [UIApplication sharedApplication].windows) {
            if (![windows containsObject:w]) [windows addObject:w];
        }
#pragma clang diagnostic pop

        for (UIWindow* win in windows) {
            win.multipleTouchEnabled = YES;
            BOOL alreadyInstalled = NO;
            for (UIGestureRecognizer* gr in win.gestureRecognizers) {
                if ([gr isKindOfClass:[UITapGestureRecognizer class]] &&
                    ((UITapGestureRecognizer*)gr).numberOfTouchesRequired == 3 &&
                    ((UITapGestureRecognizer*)gr).numberOfTapsRequired == 2) {
                    alreadyInstalled = YES;
                    break;
                }
            }
            if (!alreadyInstalled) {
                UITapGestureRecognizer* tap =
                    [[UITapGestureRecognizer alloc] initWithTarget:self action:@selector(onThreeFingerDoubleTap:)];
                tap.numberOfTouchesRequired = 3;
                tap.numberOfTapsRequired = 2;
                tap.cancelsTouchesInView = NO;
                [win addGestureRecognizer:tap];
            }
        }
    });
}

- (void)onThreeFingerDoubleTap:(UITapGestureRecognizer*)gr {
    if (gr.state == UIGestureRecognizerStateEnded) {
        [self togglePanel];
    }
}

- (UIButton*)buildActionButtonWithTitle:(NSString*)title
                                bgColor:(UIColor*)bgColor
                                 action:(SEL)action {
    UIButton* btn = [UIButton buttonWithType:UIButtonTypeSystem];
    btn.translatesAutoresizingMaskIntoConstraints = NO;
    [btn setTitle:title forState:UIControlStateNormal];
    [btn setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
    btn.titleLabel.font = [UIFont boldSystemFontOfSize:13.0];
    btn.titleLabel.numberOfLines = 2;
    btn.titleLabel.textAlignment = NSTextAlignmentCenter;
    btn.backgroundColor = bgColor;
    btn.layer.cornerRadius = 9.0;
    btn.layer.masksToBounds = YES;
    [btn.heightAnchor constraintEqualToConstant:38.0].active = YES;
    [btn addTarget:self action:action forControlEvents:UIControlEventTouchUpInside];
    return btn;
}

- (void)ensurePanelBuiltInWindow:(UIWindow*)win {
    if (self.panelView != nil) {
        if (self.panelView.superview != win) {
            [self.panelView removeFromSuperview];
            [win addSubview:self.panelView];
        }
        [win bringSubviewToFront:self.panelView];
        return;
    }

    const CGFloat W = std::min<CGFloat>(370.0, win.bounds.size.width - 24.0);
    const CGFloat H = 408.0;
    const CGFloat X = (win.bounds.size.width - W) * 0.5;
    const CGFloat Y = std::max<CGFloat>(24.0, (win.bounds.size.height - H) * 0.5);

    UIView* card = [[UIView alloc] initWithFrame:CGRectMake(X, Y, W, H)];
    card.backgroundColor = [UIColor colorWithRed:0.06 green:0.08 blue:0.13 alpha:0.95];
    card.layer.cornerRadius = 16.0;
    card.layer.borderWidth = 1.2;
    card.layer.borderColor = [UIColor colorWithRed:0.18 green:0.78 blue:0.52 alpha:0.75].CGColor;
    card.layer.shadowColor = [UIColor blackColor].CGColor;
    card.layer.shadowOpacity = 0.55;
    card.layer.shadowRadius = 16.0;

    UIPanGestureRecognizer* pan =
        [[UIPanGestureRecognizer alloc] initWithTarget:self action:@selector(onDragPanel:)];
    [card addGestureRecognizer:pan];

    UIStackView* stack = [[UIStackView alloc] init];
    stack.translatesAutoresizingMaskIntoConstraints = NO;
    stack.axis = UILayoutConstraintAxisVertical;
    stack.spacing = 7.0;
    stack.alignment = UIStackViewAlignmentFill;
    [card addSubview:stack];

    [NSLayoutConstraint activateConstraints:@[
        [stack.topAnchor constraintEqualToAnchor:card.topAnchor constant:12.0],
        [stack.leadingAnchor constraintEqualToAnchor:card.leadingAnchor constant:14.0],
        [stack.trailingAnchor constraintEqualToAnchor:card.trailingAnchor constant:-14.0],
        [stack.bottomAnchor constraintEqualToAnchor:card.bottomAnchor constant:-10.0],
    ]];

    UILabel* titleLbl = [[UILabel alloc] init];
    titleLbl.text = @"FC Mobile Bảng Điều Khiển v1.0";
    titleLbl.textColor = [UIColor colorWithRed:0.25 green:0.95 blue:0.65 alpha:1.0];
    titleLbl.font = [UIFont boldSystemFontOfSize:16.0];
    titleLbl.textAlignment = NSTextAlignmentCenter;
    [stack addArrangedSubview:titleLbl];

    self.statsLabel = [[UILabel alloc] init];
    self.statsLabel.textColor = [UIColor colorWithWhite:0.92 alpha:1.0];
    self.statsLabel.font = [UIFont monospacedSystemFontOfSize:11.0 weight:UIFontWeightMedium];
    self.statsLabel.numberOfLines = 2;
    self.statsLabel.textAlignment = NSTextAlignmentCenter;
    [stack addArrangedSubview:self.statsLabel];

    self.endpointLabel = [[UILabel alloc] init];
    self.endpointLabel.textColor = [UIColor colorWithRed:0.62 green:0.82 blue:1.0 alpha:1.0];
    self.endpointLabel.font = [UIFont monospacedSystemFontOfSize:10.5 weight:UIFontWeightRegular];
    self.endpointLabel.numberOfLines = 2;
    self.endpointLabel.lineBreakMode = NSLineBreakByTruncatingMiddle;
    self.endpointLabel.textAlignment = NSTextAlignmentCenter;
    [stack addArrangedSubview:self.endpointLabel];

    self.fpsButton = [self buildActionButtonWithTitle:@"Khung Hình: 120 FPS (Bấm Đổi 60 / 30 FPS)"
                                              bgColor:[UIColor colorWithRed:0.10 green:0.50 blue:0.34 alpha:1.0]
                                               action:@selector(onCycleFpsTapped)];
    [stack addArrangedSubview:self.fpsButton];

    self.ultraButton = [self buildActionButtonWithTitle:@"Mở Khóa Đồ Họa Ultra & Điểm GPU Tối Đa"
                                                bgColor:[UIColor colorWithRed:0.16 green:0.38 blue:0.72 alpha:1.0]
                                                 action:@selector(onUnlockUltraTapped)];
    [stack addArrangedSubview:self.ultraButton];

    self.http1Button = [self buildActionButtonWithTitle:@"Ép HTTP/1.1 Ghi Mẫu Protobuf: [ĐANG BẬT]"
                                                bgColor:[UIColor colorWithRed:0.42 green:0.26 blue:0.66 alpha:1.0]
                                                 action:@selector(onToggleHttp1Tapped)];
    [stack addArrangedSubview:self.http1Button];

    UIButton* exportBtn = [self buildActionButtonWithTitle:@"Xuất Dữ Liệu Game & Mẫu Protobuf Ra Tệp"
                                                   bgColor:[UIColor colorWithRed:0.72 green:0.42 blue:0.10 alpha:1.0]
                                                    action:@selector(onExportDataTapped)];
    [stack addArrangedSubview:exportBtn];

    UIStackView* bottomRow = [[UIStackView alloc] init];
    bottomRow.axis = UILayoutConstraintAxisHorizontal;
    bottomRow.spacing = 8.0;
    bottomRow.distribution = UIStackViewDistributionFillEqually;

    UIButton* clearBtn = [self buildActionButtonWithTitle:@"Xóa Gói Tin Cũ"
                                                  bgColor:[UIColor colorWithRed:0.55 green:0.18 blue:0.20 alpha:1.0]
                                                   action:@selector(onClearCapturesTapped)];
    UIButton* closeBtn = [self buildActionButtonWithTitle:@"Đóng Menu"
                                                  bgColor:[UIColor colorWithWhite:0.24 alpha:1.0]
                                                   action:@selector(togglePanel)];
    [bottomRow addArrangedSubview:clearBtn];
    [bottomRow addArrangedSubview:closeBtn];
    [stack addArrangedSubview:bottomRow];

    self.feedbackLabel = [[UILabel alloc] init];
    self.feedbackLabel.text = @"Gõ đúp 3 ngón tay bất kỳ lúc nào để mở / ẩn menu.";
    self.feedbackLabel.textColor = [UIColor colorWithRed:0.95 green:0.84 blue:0.45 alpha:1.0];
    self.feedbackLabel.font = [UIFont systemFontOfSize:11.0 weight:UIFontWeightMedium];
    self.feedbackLabel.numberOfLines = 2;
    self.feedbackLabel.textAlignment = NSTextAlignmentCenter;
    [stack addArrangedSubview:self.feedbackLabel];

    UILabel* creditLbl = [[UILabel alloc] init];
    creditLbl.text = @"Credit: Tran Trong";
    creditLbl.textColor = [UIColor colorWithWhite:0.72 alpha:1.0];
    creditLbl.font = [UIFont boldSystemFontOfSize:11.5];
    creditLbl.textAlignment = NSTextAlignmentCenter;
    [stack addArrangedSubview:creditLbl];

    self.panelView = card;
    self.panelView.hidden = YES;
    [win addSubview:self.panelView];
}

- (void)onDragPanel:(UIPanGestureRecognizer*)pan {
    UIView* v = pan.view;
    if (!v || !v.superview) return;
    CGPoint delta = [pan translationInView:v.superview];
    v.center = CGPointMake(v.center.x + delta.x, v.center.y + delta.y);
    [pan setTranslation:CGPointZero inView:v.superview];
}

- (void)refreshStatusLabels {
    if (!self.panelView || self.panelView.isHidden) return;
    auto& engine = fcmobile::CaptureStorageEngine::Instance();
    const auto cfg = engine.GetConfig();

    self.statsLabel.text = [NSString stringWithFormat:
        @"FPS: %d | Ultra: %@ | Quảng cáo: ĐÃ TẮT\nGói RPC đã ghi: %llu (ProtoSSL:%llu | NSURL:%llu | ST:%llu)",
        cfg.target_fps,
        cfg.ultra_graphics_unlock ? @"BẬT" : @"TẮT",
        static_cast<unsigned long long>(engine.TotalCapturedPairs()),
        static_cast<unsigned long long>(engine.ProtoSSLPairs()),
        static_cast<unsigned long long>(engine.NSURLPairs()),
        static_cast<unsigned long long>(engine.SecureTransportPairs())];

    const std::string last_ep = engine.LastCapturedEndpoint();
    const std::string last_tr = fcmobile::BootTraceLogger::Instance().LastEvent();
    self.endpointLabel.text = [NSString stringWithFormat:
        @"API: %@\nTrace#%llu: %@",
        [NSString stringWithUTF8String:last_ep.c_str()] ?: @"-",
        static_cast<unsigned long long>(fcmobile::BootTraceLogger::Instance().EventCount()),
        [NSString stringWithUTF8String:last_tr.c_str()] ?: @"-"];

    [self.fpsButton setTitle:[NSString stringWithFormat:@"Khung Hình: %d FPS (Bấm Đổi 120 / 60 / 30)",
                                                        cfg.target_fps]
                    forState:UIControlStateNormal];
    [self.http1Button setTitle:[NSString stringWithFormat:@"Ép HTTP/1.1 Ghi Mẫu Protobuf: [%@]",
                                                          cfg.force_http1_for_capture ? @"ĐANG BẬT" : @"ĐANG TẮT"]
                      forState:UIControlStateNormal];
}

- (void)togglePanel {
    dispatch_async(dispatch_get_main_queue(), ^{
        UIWindow* win = [self activeKeyWindow];
        if (!win) return;
        [self ensurePanelBuiltInWindow:win];

        const BOOL willShow = self.panelView.isHidden;
        self.panelView.hidden = !willShow;
        if (willShow) {
            [win bringSubviewToFront:self.panelView];
            [self refreshStatusLabels];
            if (!self.refreshTimer) {
                self.refreshTimer = [NSTimer scheduledTimerWithTimeInterval:1.0
                                                                     target:self
                                                                   selector:@selector(refreshStatusLabels)
                                                                   userInfo:nil
                                                                    repeats:YES];
            }
        } else {
            [self.refreshTimer invalidate];
            self.refreshTimer = nil;
        }
    });
}

- (void)onCycleFpsTapped {
    auto cfg = fcmobile::CaptureStorageEngine::Instance().GetConfig();
    int next_fps = 120;
    if (cfg.target_fps >= 90) next_fps = 60;
    else if (cfg.target_fps >= 45) next_fps = 30;
    else next_fps = 120;

    fcmobile::compat::ApplyTargetFpsAndUltraSettings(next_fps, cfg.ultra_graphics_unlock);
    self.feedbackLabel.text =
        [NSString stringWithFormat:@"Đã áp dụng ngay mức khung hình %d FPS cho toàn bộ trận đấu & menu!", next_fps];
    [self refreshStatusLabels];
}

- (void)onUnlockUltraTapped {
    auto cfg = fcmobile::CaptureStorageEngine::Instance().GetConfig();
    fcmobile::compat::ApplyTargetFpsAndUltraSettings(cfg.target_fps, true);
    self.feedbackLabel.text =
        @"Đã nâng điểm GPU/CPU lên 9999 (Level 4)! Vào Cài đặt Đồ họa trong game để bật Ultra.";
    [self refreshStatusLabels];
}

- (void)onToggleHttp1Tapped {
    auto cfg = fcmobile::CaptureStorageEngine::Instance().GetConfig();
    cfg.force_http1_for_capture = !cfg.force_http1_for_capture;
    fcmobile::CaptureStorageEngine::Instance().UpdateConfig(cfg);
    if (auto* cb = ResolveControlBlockForUi()) {
        cb->force_http1_flag = cfg.force_http1_for_capture ? 1ULL : 0ULL;
    }
    self.feedbackLabel.text = cfg.force_http1_for_capture
        ? @"Đã BẬT ép HTTP/1.1 để ghi đầy đủ mẫu Protobuf rõ ràng (khuyên dùng)."
        : @"Đã TẮT ép HTTP/1.1 (dùng giao thức gốc cho kết nối mới).";
    [self refreshStatusLabels];
}

- (void)onExportDataTapped {
    self.feedbackLabel.text = @"Đang trích xuất dữ liệu tải về & cấu hình ra ứng dụng Tệp...";
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        size_t count = 0;
        uint64_t bytes = 0;
        const std::string folder = ExportGameDataSnapshotToSandbox(count, bytes);
        const double mb = static_cast<double>(bytes) / (1024.0 * 1024.0);
        dispatch_async(dispatch_get_main_queue(), ^{
            self.feedbackLabel.text = [NSString stringWithFormat:
                @"Đã xuất %zu tệp (%.2f MB) vào Tệp -> FC Mobile -> LocalSandbox/GameDataExport/%s",
                count, mb, folder.c_str()];
            [self refreshStatusLabels];
        });
    });
}

- (void)onClearCapturesTapped {
    const size_t removed = fcmobile::CaptureStorageEngine::Instance().ClearCapturedFiles();
    self.feedbackLabel.text =
        [NSString stringWithFormat:@"Đã xóa sạch %zu tệp mẫu cũ trong LocalSandbox/captures/.", removed];
    [self refreshStatusLabels];
}

@end

namespace fcmobile::ui {

void InstallOverlayGestureSystem() {
    dispatch_async(dispatch_get_main_queue(), ^{
        [[FCMobileSandboxOverlayController shared] attachGesturesToAllWindows];

        [[NSNotificationCenter defaultCenter]
            addObserverForName:UIWindowDidBecomeKeyNotification
                        object:nil
                         queue:[NSOperationQueue mainQueue]
                    usingBlock:^(NSNotification* _Nonnull note) {
                        [[FCMobileSandboxOverlayController shared] attachGesturesToAllWindows];
                    }];

        [[NSNotificationCenter defaultCenter]
            addObserverForName:UIApplicationDidBecomeActiveNotification
                        object:nil
                         queue:[NSOperationQueue mainQueue]
                    usingBlock:^(NSNotification* _Nonnull note) {
                        [[FCMobileSandboxOverlayController shared] attachGesturesToAllWindows];
                    }];

        // Re-scan after Haxe/EAGL/Metal game window swaps in during boot
        for (double delay_s : {1.0, 3.0, 6.0}) {
            dispatch_after(
                dispatch_time(DISPATCH_TIME_NOW, static_cast<int64_t>(delay_s * NSEC_PER_SEC)),
                dispatch_get_main_queue(), ^{
                    [[FCMobileSandboxOverlayController shared] attachGesturesToAllWindows];
                });
        }
        BootTraceLogger::Instance().Log("UI", "3-finger double-tap Vietnamese overlay armed");
    });
}

void ToggleOverlayPanel() {
    [[FCMobileSandboxOverlayController shared] togglePanel];
}

} // namespace fcmobile::ui

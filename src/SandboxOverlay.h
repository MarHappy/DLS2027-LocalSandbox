#pragma once
// SandboxOverlay.h
// Non-Intrusive UIKit Passthrough QA Floating Console (3-Finger Double-Tap Trigger).

#import <UIKit/UIKit.h>

#ifdef __cplusplus
extern "C" {
#endif

@interface SandboxOverlayManager : NSObject
+ (void)installOverlayGesture;
+ (void)toggleOverlay;
@end

#ifdef __cplusplus
}
#endif

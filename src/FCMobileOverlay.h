#pragma once
// FCMobileOverlay.h
// 3-Finger Double-Tap Vietnamese Control Console ("Credit: Tran Trong")

namespace fcmobile::ui {

// Installs 3-finger double-tap gesture recognizer onto active UIWindows and observes window notifications
void InstallOverlayGestureSystem();

// Programmatically toggles the control overlay panel
void ToggleOverlayPanel();

} // namespace fcmobile::ui

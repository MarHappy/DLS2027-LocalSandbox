#pragma once
// FCMobileCompatAndUnlock.h
// Sideload Compatibility Layer (LCSign / Non-Jailbroken iOS 15-26),
// Native 30/60/120 FPS & Ultra Hardware Spec Unlock, and Runtime Ad Blocker.

#include <cstdint>

namespace fcmobile::compat {

// Stage 1 (called from dylib constructor): installs SecItem* kSecAttrAccessGroup stripper
void InstallEarlyKeychainCompatHooks();

// Stage 2 (called post-launch on main thread): installs iOS 26 DeclaredAgeRange bypass,
// GameCenter non-blocking watchdog, UIScreen/CADisplayLink/MTKView 120Hz hooks, and Ad blockers.
void InstallRuntimeObjCAndSwiftHooks();

// Live FPS & Ultra hardware unlock controller (can be called any time from UI or startup)
void ApplyTargetFpsAndUltraSettings(int target_fps, bool enable_ultra);

// Read current active native Mach-O slide of main executable (index 0)
intptr_t GetMainExecutableSlide();

} // namespace fcmobile::compat

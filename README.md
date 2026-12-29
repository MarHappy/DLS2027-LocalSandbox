# FCMobile-LocalSandbox (v1.0 — com.ea.ios.fifamobile v28.0.01 arm64)

Non-jailbroken iOS (`LCSign`) compatibility, native 120/60 FPS & Ultra hardware unlock, ad removal, Vietnamese 3-finger double-tap console (`Credit: Tran Trong`), and full DirtySDK `ProtoSSL` + `SecureTransport` + `NSURLSession` HTTP/1.1 Protobuf `Batch` capture engine for EA SPORTS FC Mobile `v28.0.01`.

## Layout

- `CMakeLists.txt` — Cross-compiles `arm64` `@rpath/libFCMobileSandbox.dylib` (`iphoneos` SDK, iOS 15.0+).
- `src/FCMobileCoreEngine.hpp` — Cross-platform C++17 streaming HTTP/1.1 reassembler, gzip/zlib decoder, RFC 3629 UTF-8 validator, and schema-less Google Protobuf wire inspector.
- `src/FCMobileCompatAndUnlock.{h,mm}` — Keychain `kSecAttrAccessGroup` stripper, iOS 26 `DeclaredAgeRange` bypass, `GKLocalPlayer` non-blocking watchdog, native `BECoreFPSLevel` (`0x1036b8f18`) + `DeviceSettings` (`0x1051bf9b0`) 120 FPS & Ultra unlock, and runtime interstitial ad silencer.
- `src/FCMobileBootstrap.mm` — Constructor bootstrap, `__DATA` control block binding (`0x10c043f40`), `SecureTransport` & `NSURLProtocol` capture hooks.
- `src/FCMobileOverlay.{h,mm}` — 3-finger double-tap Vietnamese control panel (`Credit: Tran Trong`).
- `tests/test_fcmobile_engine.cpp` — Automated 7/7 C++17 regression suite.
- `tools/package_fcmobile_ipa.py` — Capstone-verified ARM64 cave trampoline patcher & LCSign IPA packager.

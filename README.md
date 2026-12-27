# DLS2027-LocalSandbox (`arm64` Self-Contained iOS Offline QA Sandbox)

面向 3D 足球经理与竞技类 iOS 客户端（2027 测试迭代包，原生 C++ 引擎 + Objective-C 运行时层）的单包独立运行本地全功能沙盒动态库组件（`libLocalSandbox.dylib`）。支持通过 **ESign** 重签名直接安装于**非越狱（Non-Jailbroken）iPhone 真机**，在飞行模式断网状态下 1:1 驱动完整单机与异步业务状态机。

---

## 1. 工程目录结构

```text
E:\DLS2027-LocalSandbox\
├── CMakeLists.txt                          # iOS iphoneos SDK arm64 动态库构建配置 (链接系统原生 libsqlite3)
├── README.md                               # 构建、域名提取与 ESign 真机签名部署手册
├── .github\workflows\
│   └── build-ios-dylib.yml                 # GitHub Actions macos-latest 自动交叉编译与 otool 依赖审计流水线
├── presets\
│   ├── sandbox_config.json                 # 可配置拦截域名、路由别名映射与未知请求抓包配置
│   └── custom_career_preset.json           # 自定义初始俱乐部、联赛级别、满级设施与全明星球员预设模板
├── scripts\
│   └── fetch_deps.ps1                      # Windows 一键拉取 cpp-httplib 与 nlohmann/json 单头文件脚本
├── third_party\
│   ├── httplib.h                           # cpp-httplib 单头文件嵌入式 HTTP 微服务端
│   └── nlohmann\json.hpp                   # nlohmann/json 单头文件 JSON 引擎
├── tools\
│   ├── inspect_ipa.py                      # Windows 端 .ipa Mach-O / Info.plist 静态域名与 API 路由扫描器
│   └── inspect_ipa.ps1                     # PowerShell 一键分析启动包装脚本
└── src\
    ├── MachORebind.hpp                     # 非越狱 W^X 合规 __DATA / __DATA_CONST PLT/GOT 符号表重绑定引擎
    ├── SandboxBootstrap.mm                 # __attribute__((constructor)) 自启动、网络接管与后台回环线程引导
    ├── SandboxDatabase.hpp                 # SQLite3 WAL 状态机、安全满资源账本与自定义预设导入器接口声明
    ├── SandboxDatabase.cpp                 # 转会市场/联赛杯赛/教练强化/球场设施/实时降级 1:1 仿真完整实现
    ├── SandboxServer.hpp                   # 动态路由映射器与 traffic_capture.jsonl 未知请求实时捕获器
    ├── SandboxOverlay.h                    # 无侵入三指双击 UIKit 透传调试浮层头文件
    └── SandboxOverlay.mm                   # 支持横竖屏拖拽、一键加载阵容预设与存档快照导入导出的悬浮控制台
```

---

## 2. Windows 端 `.ipa` 静态域名提取与路由生成

在编译或实机联调前，可在当前 Windows 工作站对测试底包 `.ipa` 运行静态扫描，自动解析主 Mach-O `arm64` 二进制与 `Info.plist` 中的业务域名、API 路由字符串及 `CFBundleIdentifier`，并直接生成匹配的 `presets\sandbox_config.json`：

```powershell
# 1. 运行内置合成 arm64 Mach-O .ipa 自检测试
powershell -ExecutionPolicy Bypass -File E:\DLS2027-LocalSandbox\tools\inspect_ipa.ps1 -SelfTest

# 2. 扫描真实测试底包并自动更新 presets\sandbox_config.json
powershell -ExecutionPolicy Bypass -File E:\DLS2027-LocalSandbox\tools\inspect_ipa.ps1 `
  -IpaPath "E:\Packages\DLS2027_QA_Base.ipa"
```

---

## 3. GitHub Actions 云端 macOS 交叉编译 `libLocalSandbox.dylib`

在 Windows 工作站初始化 Git 仓库并推送到 GitHub 私有仓库，云端 `macos-latest` Runner 将自动调用 Xcode `iphoneos` SDK 编译 `arm64` 动态库并校验零外部第三方依赖：

```powershell
cd E:\DLS2027-LocalSandbox
git init
git add .
git commit -m "feat: initial DLS2027 arm64 in-process offline QA sandbox"
git branch -M main
git remote add origin https://github.com/<your-org>/DLS2027-LocalSandbox.git
git push -u origin main
```

编译完成后，打开 GitHub 仓库 **Actions -> Build iOS arm64 LocalSandbox Dylib**，下载构建产物 **`DLS2027-LocalSandbox-arm64-ESign-Bundle.zip`**（内含已 `strip -x` 并设置 `@rpath/libLocalSandbox.dylib` 的动态库与 `presets/` JSON 模板）。

---

## 4. 非越狱 iPhone 真机 ESign 集成与重签名安装 SOP

1. 将测试底包 `.ipa` 与解压出的 **`libLocalSandbox.dylib`** 传输至 iPhone，导入 **ESign** App「文件」列表。
2. 在 ESign 中点击测试底包 `.ipa` -> **导入应用库**，进入「应用 -> 未签名」点击目标应用 -> **签名** -> **更多设置**：
   - **添加库（Inject Libraries）**：点击添加 `libLocalSandbox.dylib`，注入路径选择 `@executable_path/Frameworks/`。
   - **开启文件共享**：开启（自动写入 `UIFileSharingEnabled = true` 与 `LSSupportsOpeningDocumentsInPlace = true`）。
   - **移除插件（Remove PlugIns/Extensions）**：开启（避免个人/企业描述文件因扩展 Bundle ID 不匹配导致安装失败）。
3. 返回点击 **立即签名** -> **安装**。
4. 首次启动应用后，`libLocalSandbox.dylib` 会在 `Documents/LocalSandbox/` 下自动初始化：
   - `sandbox.db`：满配额初始存档（`50,000,000` 金币、`500,000` 宝石、`9,999` 教练/医疗/体能道具、`999` 球探券）。
   - `sandbox_config.json`：可在 iOS 系统 **「文件」App -> 我的 iPhone -> 目标应用 -> LocalSandbox** 中直接编辑修改拦截域名与 `route_aliases`，并在游戏内**三指双击**点击「4. 热重载域名与路由配置」即时生效，无需重新编译 `.dylib`。
   - `presets/custom_career_preset.json`：直接编辑自定义联赛等级（`division_tier`）、已推进轮次（`simulate_rounds_completed`）、球场设施等级及指定球星列表，在游戏内**三指双击**点击「2. 加载自定义阵容预设」即可一键切换存档进度。
   - `logs/traffic_capture.jsonl`：所有未显式匹配路由的客户端请求（含 Method、Host、URI、Headers 与 JSON Payload）均实时追加记录至此文件，可通过「文件」App 直接打开对齐新接口字段。

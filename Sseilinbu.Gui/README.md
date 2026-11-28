# Sseilinbu.Gui

WinUI 3（C++/WinRT）桌面界面。**P0 阶段只有规格，没有工程文件。**

GUI 采用 **unpackaged** 构建，直接输出 exe，不使用 MSIX。

## 现在有什么

- 本 README；
- 本地开发资料中的 GUI 规格（职责、页面、进程模型、里程碑与风险），
  该资料不随仓库发布。

## 为什么没有工程

GUI 轮（P6）开始时会用 Visual Studio 模板生成 WinUI 3 工程，原因：

- 手写 `.vcxproj` 容易与 Windows App SDK 版本不匹配；
- 模板会生成资源、入口与构建配置，手工维护成本高；
- 届时要先验证 VS 2026 + Windows App SDK 的兼容组合，再固定版本；
- 选用 unpackaged 模板，不生成 `Package.appxmanifest`。

## 构建前置（本机已具备）

- Visual Studio 2026，工作负载 `NativeDesktop`；
- 组件 `WindowsAppSDK.Cpp`、`Windows11SDK.26100`；
- Windows SDK `10.0.26100.0`。

## 边界

GUI 只调用其他模块的 CLI，不链接、不复制任何 dump 逻辑。CLI 统一输出单个
JSON 信封，Schema 见 [`schemas/cli-envelope.schema.json`](../schemas/cli-envelope.schema.json)。

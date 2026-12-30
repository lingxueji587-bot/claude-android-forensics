# Claude for Android 1.261225.19 静态逆向报告

**设备标识 · Sift 遥测 · Play Integrity · 可信设备**

语言：[简体中文](README.md) ｜ [English](README.en.md) ｜ [日本語](README.ja.md) ｜ [한국어](README.ko.md)

🌐 在线查看（多语言，GitHub Pages）：[lingxueji587-bot.github.io/claude-android-forensics](https://lingxueji587-bot.github.io/claude-android-forensics/)

对 Claude for Android（`com.anthropic.claude`）**1.261225.19** 的静态逆向整理：它读取了哪些设备与系统设置、向第三方（Sift Science）和自家接口上报了什么、设备完整性与可信设备链路如何工作。

> **只做静态分析**：未运行 APK、未抓包、未登录账号；结论只对样本 1.261225.19 成立。

## 样本

- 包名 `com.anthropic.claude`，versionName `1.261225.19`，versionCode `26122519`，minSdk 32，targetSdk 37，7 个 dex。
- base APK `com.anthropic.claude.apk`：74,580,226 B，SHA-256 `93dc21c5c5c0d602cb066989fc3d101b722c794286a9c0a7a090f50bde80202e`。
- 来源 XAPK：40,383,675 B，SHA-256 `026844e3ed4c4eb844d271b688b34f72d07d12db8c3ddbf3ae59401fae9db2b2`，另含 `config.armeabi_v7a.apk`（6,525,892 B）与 `config.xhdpi.apk`（49,015 B）。

## 结论速览

| 类别 | 发现 | 关键代码位置 |
|---|---|---|
| 第三方设备风控 SDK | **Sift Science**（`com.anthropic.claude.sift`，`sdk_version="1.3.1"`）：上报设备属性 + App 状态到 `https://api3.siftscience.com/` → `v3/accounts/{account}/mobile_events`（JSON → gzip） | `i80\h.java:340`、`k24\q.java:131`、`k24\d.java`、`k24\b.java`、`k24\h.java` |
| 设备完整性 | **Play Integrity** 令牌：登录（MagicLink / Google / Google Mobile）、购买、积分领取、会话重认证均带 `play_integrity_token` | `i13\bb.java:214-251`、`f93\h.java:83`、`d11\h.java:7`、`d27\b3.java:5` |
| 设备绑定 / 可信设备 | Android Keystore（StrongBox → TEE 降级）密钥证明；`auth/trusted_devices` 注册、`auth/session_reattest/device_key`、`rotate_reattest`；Cookie `__Host-ant_trusted_device` | `d77\st.java:251`、`j60\cw.java:1783,1790,417,431`、`j60\cv.java:37`、`j60\c3.java` |
| 系统设置读取 | `android_id`、`adb_enabled`、`boot_count`、`navigation_mode`、`power_button_long_press`、`claude_api_server` 等 15+ 项 | `d42\fm.java:66-236`、`d63\f.java:136` 等（见 `REPORT.md` §6） |
| 遥测 | Sentry DSN 硬编码；Datadog RUM 基础设施存在 | `j56\c4.java:191`、`d43\bk.java:741` |
| 未观测 | 无 OAID / AdvertisingId / IMEI / MAC / 位置 / getInstalledPackages 的直接调用（源码层 grep） | `REPORT.md` §8 |

## 报告结构

| 文件 | 内容 |
|---|---|
| [`REPORT.md`](REPORT.md) | 主报告（531 行）：结论速览、样本校验、Manifest 要点、Sift、可信设备 / Play Integrity、Sentry / Datadog、系统设置读取清单、未观测 / UNKNOWN、产物与复现 |
| [`block2_trusted_device.md`](block2_trusted_device.md) | 块 2 · 可信设备再认证：5 个端点顺序、Keystore 别名 / 算法 / StrongBox 回退、本地持久化与自愈 |
| [`block3_play_integrity.md`](block3_play_integrity.md) | 块 3 · Play Integrity 链路：Classic / Standard 双通道、requestHash、云项目号 90637372055、远端开关、失败降级、hcaptcha 字段 |
| [`block4_login_session.md`](block4_login_session.md) | 块 4 · 登录 / 会话链路：`auth/send_magic_link` → `auth/verify_magic_link` 等三步流程、DTO、Cookie 落盘、再认证入口 |
| [`block5_signals.md`](block5_signals.md) | 块 5 · 设备信号注册表：`h44.l` 29 个 case、`f47.dp3.B4` 44 个注册 key、`h47.z.B` 唯一调用方 |
| [`block6_sift_payload.md`](block6_sift_payload.md) | 块 6 · Sift 事件 payload：两种事件、数据模型、`android_id` / `user_id` 来源、开关链与上报时序 |

## 方法

- 工具：jadx 1.5.7 全量反编译（69,967 个 `.java`，rc=3，1,419 处错误）+ 单类 `--show-bad-code` 补解 + androguard 4.1.4 字节码核对（分支、switch、指令索引）。
- 证据口径：每个结论标到 `类名:行号` 或字节码指令索引；jadx 反编译失真处（如 `h47.b4.D` 的类型标注）以字节码为准。
- 复现：样本与脚本路径见 `REPORT.md` §9；已发布内容不含 APK 与反编译源码，仅含 Markdown 报告。

## 边界与未解项

- 纯静态分析：无网络侧证据、无运行时验证；「未观测」只表示静态源码中未发现，不代表运行时一定不存在。
- 各分块的 UNKNOWN 列表原样保留（如 `c14.b4.B1` 1504 units 未解、`k75\t.B` 未解、局部字段映射待确认）。
- 报告中出现的 Google API key 与 Sentry DSN 均为 APK 内嵌字符串，仅用于证据定位。

## 相关公开研究

第三方独立工作，样本为 **1.261218.19**（比本报告早 7 个 build、split 不同），仅作互证参照，结论不逐条套用。

- [LiteLoaderCC/LiteloaderCC · android/REPORT-1.261218.19.md](https://github.com/LiteLoaderCC/LiteloaderCC/blob/main/android/REPORT-1.261218.19.md) — Claude Android 1.261218.19 账号限制、设备上报与隐私调研；三端横比、权限清单、原生库复核。
- [LiteLoaderCC/claude-risk-control-report](https://github.com/LiteLoaderCC/claude-risk-control-report) — 风控上报披露：Play Integrity 独立链路（`h83.d.C`、云项目号 90637372055、取令牌失败仍发请求）。

已在本文核过的互证点：云项目号 90637372055、`h83.d.C`、失败不阻断由服务端裁决、`device_check_token` 与 Sift / Play Integrity 是三条独立链路、Sift 阈值 8 条 / 1 分钟与设备信息 1 小时去重。


## 许可

Apache License 2.0，见 [`LICENSE`](LICENSE)。
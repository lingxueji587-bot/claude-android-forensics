# Claude Android 1.261225.19 静态逆向：读用户设置 / 设备标识 / 风控监控

样本：`Claude_by_Anthropic_v1.261225.19_armeabi-v7a.xapk` → base `com.anthropic.claude.apk`（com.anthropic.claude，versionName 1.261225.19 / versionCode 26122519）。
反编译产物：`D:\炒股复刻\claude_apk_20261229\jadx_out2\sources\`（jadx 1.5.7，69,967 个 .java，rc=3，1419 处错误）。

## 0. 结论速览

| 类别 | 发现 | 关键代码位置 |
|---|---|---|
| 第三方设备风控 SDK | **Sift Science**（`com.anthropic.claude.sift`，`sdk_version="1.3.1"`）：上报设备属性 + App 状态到 `https://api3.siftscience.com/` → `v3/accounts/{account}/mobile_events` | `i80\h.java:340`、`k24\q.java:131`、`k24\d.java`、`k24\b.java`、`k24\h.java` |
| 设备完整性 | **Play Integrity** 令牌：登录（MagicLink / Google / Google Mobile）、购买、积分领取、会话重认证均带 `play_integrity_token` | `i13\bb.java:214-251`、`f93\h.java:83`、`d11\h.java:7`、`d27\b3.java:5` |
| 设备绑定 / 可信设备 | Android Keystore（StrongBox→TEE 降级）密钥证明，`auth/trusted_devices` 注册、`auth/session_reattest/device_key`、`rotate_reattest`，Cookie `__Host-ant_trusted_device` | `d77\st.java:251`、`j60\cw.java:1783,1790,417,431`、`j60\cv.java:37`、`j60\c3.java` |
| 系统设置读取 | `android_id`、`adb_enabled`、`boot_count`、`navigation_mode`、`power_button_long_press`、`claude_api_server`（staging 开关）等 15+ 项 | `d42\fm.java:66-236`、`d63\f.java:136` 等（见 §6） |
| 遥测 | Sentry DSN 硬编码；Datadog RUM 基础设施存在 | `j56\c4.java:191`、`d43\bk.java:741` |
| 未观测 | 无 OAID / AdvertisingId / IMEI / MAC / 位置 / getInstalledPackages 的直接调用（源码层 grep） | §8 |

## 1. 样本校验

- XAPK：40,383,675 B，sha256 `026844e3ed4c4eb844d271b688b34f72d07d12db8c3ddbf3ae59401fae9db2b2`；内含 base `com.anthropic.claude.apk` 74,580,226 B sha256 `93dc21c5c5c0d602cb066989fc3d101b722c794286a9c0a7a090f50bde80202e`，`config.armeabi_v7a.apk` 6,525,892 B，`config.xhdpi.apk` 49,015 B。
- androguard：minSdk 32，targetSdk 37，signed=True；证书 `CN=Android, O=Google Inc.`，sha256 `30 5A 1E 8A 43 2E 5E C0 C6 12 B2 46 53 59 C3 B8 8E 3C 95 D6 25 35 99 AC 60 88 56 2B 81 8B 64 A0`；权限 72 项；entries 1225；7 个 dex。
- assets：`datadog.buildId`=`3160f92f-c523-4ffb-a1d1-2854d12c0855`；`sentry-debug-meta.properties` 内 `io.sentry.ProguardUuids=16af16e0-582d-3151-8d0b-0dc3de612c94`。

## 2. Manifest 要点（`manifest_v2.txt`，196 行）

- application `com.anthropic.claude.application.ClaudeApplication`，`allowBackup=true`。
- 权限：`ACCESS_FINE/COARSE_LOCATION`、`ACCESS_WIFI_STATE`、`RECORD_AUDIO`、`READ/WRITE_CALENDAR`、`USE_BIOMETRIC`、`DETECT_SCREEN_CAPTURE`、`DETECT_SCREEN_RECORDING`、`REQUEST_PASSWORD_COMPLEXITY`、`RECEIVE_BOOT_COMPLETED`、`FOREGROUND_SERVICE*`、`MANAGE_OWN_CALLS`、约 45 个 `android.permission.health.READ_*`（Health Connect）、`com.android.vending.BILLING`、`BIND_GET_INSTALL_REFERRER_SERVICE`、`c2dm.RECEIVE`。
- providers：`SentryInitProvider`/`SentryPerformanceProvider`（`io.sentry.auto-init=false`）、`DdProfilingContentProvider`/`DdRumContentProvider`、`PlaidFileProvider`、`MlKitInitProvider`。
- meta-data：`io.sentry.auto-init=false`；`com.google.android.geo.API_KEY=AIzaSyCXwR57UpRfok8poBStnqrHKxnzFG8cx-Y`；`com.android.play.billingclient.version=9.2.1`；`com.android.stamp.type=STAMP_TYPE_DISTRIBUTION_APK`。
- 暴露组件：`MainActivity`、`AssistantOverlayActivity`、`SecretLinkActivity`、`PermissionsRationaleActivity`、`com.plaid.internal.redirect.LinkRedirectActivity`、`HealthDataSdkService(exported=true)` 等。

## 3. Sift Science（k24 包）

### 3.1 端点与开关
- 客户端：`i80\h.java:340` → `new c0("https://api3.siftscience.com/", ...)`；请求路径模板 `v3/accounts/{account}/mobile_events`。
- 开关/配置：`c71\cg.java:160-198` 设置页对 product analytics / Sentry / Sift 三个开关逐一调用，失败文案 `Could not turn Sift ...; it may not match the organization's setting until it is next applied`；`c71\cg.java:106` 写 `third_party_analytics_disabled_for_org`。
- 采集总开关：`k17\cl.java:150` `boolean z6 = !b8Var.B9();` 传入 `k24.q` 构造的 `Z`（`k24\q.java:96`）；`g78\b8.java:235-239` `B9()` 读 `third_party_analytics_disabled_for_org`（默认 false → Z=true）。`k24\q.java:404-413` `C(str)`：`Z==false` 直接放行；否则看 `M.invoke()` 布尔（`k24\q.java:72` 构造参数 `g84.g gVar2`，即远程/设置开关）。
- 队列与上传：`k24\q.java:419-446` `F()` 序列化→`g40.h.B` 哈希去重→入队 `gVar.G`→超条数 `gVar.D` 或超时 `gVar.F` 触发 `p85.h.B7(..., czVar)` 调 `k24\p.java` 上传（`p.invokeSuspend` 被 jadx 跳过，未解）；`c65\r.java:37` 返回 `"sift_queue"`；`c74\b.java:108` 埋点 `sift.upload`（outcome/status_code/event_kind/event_count/attempts）；`f54\n.java:786-788` 失败日志 `Sift <op> failed: ...`；`e65\df.java:616` 登出时 `deleteSharedPreferences("siftscience")`。
- 两条写密钥常量：`k24\l.java:22-23` `i67.b("64e6742e35ba4d3981f27c05","99dfa2e716")` 与 `("64e6742e35ba4d3981f27c08","88af42bf8a")`；`k17\cl.java:140` 按 `l04.b.ordinal()` 二选一（env 区分）。
- 采样间隔：`k24\q.java:69` `B2` = 0s / 3s / 12s 三档；`k24\q.java:94-95` 队列窗口 W=APP_STATE(8 条, 1 分钟)、X=DEVICE(8 条, 1 分钟)。

### 3.2 上报字段
- `k24\d.java` AndroidDeviceProperties（`sdk_version` 硬编码 `1.3.1`）：app_name、app_version、sdk_version、mobile_carrier_name、mobile_iso_country_code、device_manufacturer（Build.MANUFACTURER）、device_model（Build.MODEL）、device_system_version（Build.VERSION.RELEASE）、android_id、build_tags（Build.TAGS）、evidence_files_present、evidence_packages_present、evidence_properties、evidence_directories_writable、installed_apps（默认空 list）。
- `k24\b.java` AndroidAppState（`1.3.1`）：activity_class_name、battery_level、battery_state、battery_health、plug_state、network_addresses。
- `k24\h.java` MobileEvent：time、user_id、installation_id、android_device_properties、android_app_state；`k24\j.java` MobileEventsRequest(data: List<MobileEvent>)。

### 3.3 采集点（`k24\q.java`）
- 设备属性（:177-249）：`getApplicationLabel`、`getPackageInfo(getPackageName(),0).versionName`、`TelephonyManager.getNetworkOperatorName`、`TelephonyManager.getSimCountryIso`、`Build.MANUFACTURER/MODEL/VERSION.RELEASE/TAGS`、`Settings.Secure.getString(cr,"android_id")`（:192，未小写）。
- Root 证据：`k24\m.java` 文件清单（`/system/xbin/su` 等 10 项）、包清单（`eu.chainfire.supersu` 等）、`getprop` 输出匹配 `[ro.debuggable]→[1]`、`[ro.secure]→[0]`、`mount` 输出中 `rw` 挂载点匹配 `/system`,`/system/bin`,`/system/sbin`,`/system/xbin`,`/vendor/bin`,`/sbin`,`/etc`。命令通过 `l.java:45-73` `ProcessBuilder(str).start()` 执行，读 stdout 后 `destroy()`。
- App 状态（:255-315）：`registerReceiver(null, ACTION_BATTERY_CHANGED)` 取 level/scale/status/health/plugged；`NetworkInterface.getNetworkInterfaces()` 枚举非 loopback 的 `InetAddress.getHostAddress()`；再次读 `android_id`（:317）。
- 触发：`k24\n.java` `ActivityLifecycleCallbacks.onActivityCreated` → `q.D(q.Q, "collection", new fq(q, activity.getClass().getSimpleName(), null))` 采集 Activity 类名；`k24\l.java:75-79` 注册生命周期回调。

## 4. 可信设备 / Play Integrity

- 注册端点：`d77\st.java:251` `new i63.q(i63.bk.CJ, "auth/trusted_devices")`；请求体 `d37.c(str, str2, str3, "android", str5, str6)`（含 `no_token` 失败码）。
- 重认证/轮换：`j60\cw.java:1783,1790` `auth/session_reattest/device_key`；`j60\cv.java:37` `auth/trusted_devices/{device_id}/rotate_reattest`；WebAuthn 挑战 `j43\h6.java:161` `auth/session_reattest/webauthn/challenge`。
- 令牌存储：`j60\cw.java:417,431` 响应查找 Cookie `__Host-ant_trusted_device`；`j60\cw.java:462-478` 写 Prefs `token`、`device_id`、`reattest_kid`、`device_binding_kid`、`uses_v2_keys`、`uses_tee_binding_key`。
- 密钥证明：`j60\c3.java:40` `anthropic.device_binding_test.v1`、`:499` `setAttestationChallenge`、`:57-59` `trusted_device_reattest_*`/`trusted_device_binding_*`/`trusted_device_binding_tee_*`；StrongBox 失败文案 `New StrongBox device-binding key failed its test signature; fell back to TEE`（:559）；`j60\c5.java:9-10` `anthropic.reattest.v1`、`anthropic.reattest_rotate.v1`；`j60\d.java:10-11` `anthropic.trusted_device_request.v1/v2`。
- `g36\j.java:26-35`：Prefs 无 `device_id` 时生成并存盘（生成器 `g95.b.B().C()`）。
- Play Integrity：`i13\bb.java:214-251` `K(str, bl, c1)` 请求令牌，`:220` `Skipping integrity token request: AppBuildConfig.requestsPlayIntegrity is false.`；`f93\h.java:83` 积分领取 `"gplay-credit/v1:" + id` 作为 requestHash；`j05\ch.java:60` `claudeai_play_integrity_credit_purchase_max_mints`。
- 上报 schema：`d11\h.java:7` ClientAttestation（`play_integrity_token`、`play_integrity_mint_error`、`play_integrity_standard_token`…）；登录请求 `d11\bv.java:8`、`d11\bp.java:9`、`d11\bn.java:9` 含 `play_integrity_token`/`client_attestation`；购买 `d27\b3.java:5` PurchaseAttestation（`play_integrity_token`、`play_integrity_mint_error`、`hcaptcha_token`、`hcaptcha_mint_error`）。

## 5. Sentry / Datadog

- Sentry DSN：`https://319c8a3f9b835a5d37221a81401d500e@o1158394.ingest.us.sentry.io/4507346684477440`（`j56\c4.java:191` `sentryAndroidOptions.setDsn(...)`；`h69\c1.java:1392`、`i80\t.java:44` 同串）。
- Datadog intake 基址：`d43\bk.java:741` `new i63.c0("https://browser-intake-us5-datadoghq.com/", ...)`；SDK 内容（`com.datadog.android.rum.*`）大量以混淆引用存在。

## 6. 系统设置读取清单（jadx 源码 grep）

| 键 / API | 位置 | 备注 |
|---|---|---|
| `Settings.Secure android_id` | `d42\fm.java:215-221`（小写）、`k24\q.java:192,317`、`com\plaid\internal\f.java:296` | Sift、设备信号、Plaid |
| `Settings.Global adb_enabled` | `d42\fm.java:197` | 布尔 |
| `Settings.Global boot_count` | `d42\fm.java:209`、`d64\c.java:243` | 字符串转 int |
| `Settings.Global power_button_long_press` / `Settings.Secure navigation_mode` | `d42\fm.java:66-79`、`d91\p.java:34-54` | 助手设置页 |
| `Settings.Global claude_api_server` | `d63\f.java:136-139` | 值为 `staging` 时切 staging API；写入 `api_base_url_staging_from_adb` |
| `KeyguardManager.isDeviceSecure()` | `d42\fm.java:199` | 锁屏 |
| `ConnectivityManager` VPN（hasTransport 4）/ 默认代理 | `d42\fm.java:201-205` | |
| `TelephonyManager.getSimState()` | `d42\fm.java:207` | |
| `ActivityManager.MemoryInfo.totalMem` | `d42\fm.java:224-228` | |
| `hasSystemFeature(pc/arc/leanback)` | `d42\fm.java:231` | 设备形态 |
| `getDataDir()/shared_prefs` 文件名 | `d42\fm.java:104-108` | |
| `Settings.Secure high_text_contrast_enabled` | `h21\b1.java:27` | |
| `Settings.Global use_external_surround_sound_flag` 等 | `b21\f.java:309-317` | |
| `Settings.Global airplane_mode_on` | `com\plaid\internal\r7.java:52` | Plaid SDK |
| `Settings.Global mode_ringer` | `k00\bq.java:346` | |
| `Settings.System screen_brightness` | `h01\h.java:432`、`m40\c.java:675` | |
| 泛化 `Settings.Global/Secure getString` | `h47\bt.java:996-1002` | |
| `/proc/sys/kernel/random/boot_id` | `k50\j1.java:47` | 读取归属未定（共享 lambda） |

`d42\fm.java` 是 R8 合并的 `q48.b` lambda 容器（`fm implements q48.b`，构造 `fm(Context, byte)`，`invoke()` 按 `this.CH` switch，case 0..29，每个 case 来自不同调用点），不是聚合器；各 case 与调用方见 §10.3。信号注册表 `f47\dp3.java:253-320 B4(Context)` 把 6 位 hex key 映射到 `fm(ctx,11)=adb_enabled`、`fm(ctx,12)=isDeviceSecure`、`fm(ctx,13)=VPN`、`fm(ctx,14)=默认代理`、`fm(ctx,15)=sim state`、`fm(ctx,16)=boot_count`、`fm(ctx,17)=android_id`、`fm(ctx,18)=totalMem`、`fm(ctx,19)=设备形态`、`fm(ctx,20)=传感器列表` 等 provider；但 dex 字节码中没有任何对 `Lf47/dp3;->B4` 的引用，判定为静态死代码/仅反射或测试路径（见 §10.4）。

## 7. 其他设备/隐私相关调用点

- 已安装应用：`k75\bs.java:55` 与 `k75\t.java:69` `PackageManager.getInstalledApplications`，过滤自身包名，收集 packageName、`flags&1`、`storageUuid==UUID_DEFAULT`（:70-82）；同文件 `:260` 读 `Settings.Secure default_input_method`。 第二轮补解（§10.5）：`k75\bs.B(...)` 是『最近一年使用量聚合 → 排序取 TOP i(1..25) → loadLabel』的常用应用列表；`k75\t.C(String)` 是 Launcher 应用 + 全部已安装应用 + 名称匹配排序；两者经 Hilt/Dagger 注入（`k68\x.java:160,167`），未找到 `k75.bs.B` 的显式调用点，用途推定为 UI 应用选择/使用排序，**非已证风控上报**。
- 无障碍：`i12\cf.java:206` `Settings.Secure enabled_accessibility_services` + `AccessibilityManager.getEnabledAccessibilityServiceList(-1)`。
- 通知监听：`b64\k.java:70` `Settings.Secure enabled_notification_listeners`。
- 剪贴板（第二轮全部站点定性，§10.2）：全源 grep `getPrimaryClip*`/`OnPrimaryClipChangedListener`/`setPrimaryClip`/`clearPrimaryClip` 共 17 处，全部为 UI 粘贴/粘贴可用性判断：`j37\bk.java:197-241` 注册 `OnPrimaryClipChangedListener`，回调只取 `getPrimaryClipDescription().hasMimeType("text/*")` 布尔写 UI 状态；`j44\g0.java:104-133` 用户粘贴时 `getPrimaryClip()→getText()` 灌入输入框草稿（`j45.b3` 输入事件）；`k90\p.java:120-140` 粘贴失败时只上报 description 的 mime 类型（埋点 tag `clipboard_read_failed`）；其余为 Compose Clipboard 抽象（`m6\l`）、无障碍 ACTION_PASTE 可用性（`m6\b3:929,1782`）、Compose 文本状态（`h0\cq:173`、`g7\b7:596`）、反射分发器（`h47\bt:574`）。**未发现把剪贴板内容写入网络或埋点的路径**（静态结论，未动态抓包）。
- 通知监听 URI：`i07\cg.java:1337` `Settings.Secure.getUriFor`（JobInfo.TriggerContentUri）。
- 已确认零命中（源码层）：`getLastKnownLocation`、`getImei`、`getMeid`、`getSubscriberId`、`getSimSerialNumber`、`getMacAddress`、OAID/AdvertisingId；`getAccounts` 仅 `com.plaid` LinkSuccessMetadata。

## 8. 未观测 / UNKNOWN

- ~~`k24\p.java` `invokeSuspend`~~ → 已补解（§10.1）：`v3/accounts/{account}/mobile_events`，gzip body，重试表 `q.B2`，200/400/null 分支与 `sift.upload` 埋点 outcome 1/2/3/4。
- ~~`d42\fm.java` 各信号被谁消费~~ → 部分补解（§10.3/§10.4）：lambda 容器 case 0..29 已逐个定性并定位调用方；信号注册表 `f47.dp3.B4` 已解出 key→provider 映射；**第三轮推翻『dex 零引用』：唯一调用方 `h47.z.B:58`（§11），其返回值经 `h47.r` 进入 `organizations/{organization}/device_check_token` 二次上报**。
- ~~`k75\bs.java` 已安装应用列表上层用途~~ → 补解（§10.5）：Launcher 应用列表 / 最近使用 TOP N，Hilt 注入，推定 UI 用途，未见上报。
- ~~剪贴板监听是否上传~~ → 补解（§10.2）：未发现剪贴板内容进入埋点或网络请求的静态路径。
- 仍 UNKNOWN：Sift 上报字节流是否含 `fm` 信号（未动态抓包）；`k75\t.B`（227 units）与 `d77\st.invokeSuspend`（2016 指令，JadxOverflowException）未解；`h44.l(16..29)` 各设备信号未逐个读源；`d11.p` 的 D/F/G 字段 jadx 映为常量 null（构造只设 B/C），赋值路径未解；`h47.b4.D` 的 `function1` 回调实现（`h47.c` 的 List B / String C / Integer D 来源）未读源。
- 未做动态运行/抓包，无网络侧证据（不连真实账号，仅静态）。
- `@` 字符串扫描中 'adjust' 26、'iterable' 7 多为噪声，未确认 Adjust SDK 集成。

## 9. 产物与复现

- 目录：`D:\炒股复刻\claude_apk_20261229\`
  - `xapk_inspect.py`、`v3_inspect.py`、`extract_v2.py`、`manifest_v2.py` → `manifest_v2.txt`
  - `scan_strings.py` → `str_hits.json`/`scan_strings.log`；`grep_str.py`、`near_str.py` → `near_sift.txt`、`ctx.py`
  - `xapk\`（XAPK 解出三包）、`extracted_v2\`（base 解压）、`jadx_out2\sources\`（反编译源码）
  - `tools\jadx\lib\jadx-1.5.7-all.jar`（jadx 1.5.7）
- 第二轮单类产物：`single\`（`k24_p.java`、`i13_bb.java`、`d77_st.java`、`j37_bk.java`、`k75_bs.java`、`k75_t.java`、`g89_g.java`、`h83_g.java`、`d43_dp.java`）；命令 `java -cp tools\jadx\lib\jadx-1.5.7-all.jar jadx.cli.JadxCLI --show-bad-code --single-class <类> --single-class-output single\<名>.java xapk\com.anthropic.claude.apk`（rc=3 仍出产物）。
- 重跑反编译：`java.exe -Xmx6g -cp tools\jadx\lib\jadx-1.5.7-all.jar jadx.cli.JadxCLI -d jadx_out2 -j 8 xapk\com.anthropic.claude.apk`（可加 `--show-bad-code`；注意不要写 `=false`）。

## 10. 第二轮补解（单类反编译 + 调用方追踪，2026-12-29）

### 10.1 Sift 上传 `k24\p.invokeSuspend`（`single\k24_p.java:60-208`）
- 端点 `new i63.q(i63.bk.CK, "v3/accounts/{account}/mobile_events")`，路径参数 `account = ((i67.b)dVar.CJ).B`，Header `Authorization: (String)dVar.CM`、`Accept: application/json`。
- 序列化 `((q31.p)dVar.CH).getValue()).C(new j(list), g73.r.B(j.class))` → `r18.l` 用 `p85.h.F(strC)` gzip → `qVar.D("application/json", gzBytes, "gzip")`、`qVar.B1=true`。
- 重试：迭代 `q.B2` 延迟表 + `b8.P(j,this)` 等待；`CP.Z` 为假直接返回；否则 `dVar2.C5(rVarC, new dp(dVar2,this,(byte)18))` 取 HTTP 码：200→outcome=1；null→4；400→outcome=2 并日志 `b02.f.N(size,"Sift rejected a batch of "," ",cr.CH," event(s) as malformed (HTTP 400)")` 标签 ("sift","rejected")；其他码重试耗尽→ 日志 `Sift answered a batch of ... with a status other than 200 on all ... tries (last: HTTP ...); the batch was dropped` 标签 ("sift","refused")、outcome=3。收尾 `CP.L.invoke(new z(i81, num, this.CR, this.CQ.size(), tries))`。
- 结果类 `k24.z` 字段 (K6=outcome, K7=lastStatus, K8=事件类型字符串, K9=batch size, KB=tries)；`B32()` 用 `xs.J(i,1)` 枚举化。外层 `f54\n.java:784-788` catch 记 `"Sift "+op+" failed: "+异常` 标签 ("sift", op)。

### 10.2 剪贴板全部站点（17 处命中，无内容外传路径）
| 位置 | 做什么 | 读什么 |
|---|---|---|
| `j37\bk.java:197-241` | 注册 `OnPrimaryClipChangedListener`，回调算布尔写 `i1.c9` UI 状态（注册前先手工触发一次；返回 `j2.b` 清理句柄） | 仅 `getPrimaryClipDescription().hasMimeType("text/*")` |
| `j44\g0.java:104-133`（case 1） | 用户粘贴动作：取文本 → `\r\n` 归一 → `bvVar.DD(new j45.b3(str))` 灌输入框；前置 `bvVar.B8()` 输入状态 | `getPrimaryClip().getItemAt(0).getText()`，仅用户主动粘贴 |
| `j47\bq.java:41-49`、`j47\bj.java:48-49` | 键盘事件 → `j45.b3` 输入事件 | 不读剪贴板 |
| `k90\p.java:120-140`（case 1） | 粘贴失败异常 `Clipboard read failed; paste dropped: ` + 埋点 `clipboard_read_failed` | 仅 description 的 mime 类型 |
| `m6\l.java:17-41`、`m6\k`、`m6\cc` | Compose `Clipboard` 抽象实现（get/set/clear，API28+ 走 `l65.k.J()`） | 用户粘贴/复制 |
| `m6\b3.java:929-931,1782-1785` | 无障碍节点 ACTION_PASTE(32768) 可用性 | 仅 description mime |
| `h0\cq.java:173-190`、`g7\b7.java:596-601` | Compose 文本控件粘贴可用性状态 | 仅 description mime |
| `h47\bt.java:574-575`（case 62） | 1294 行反射/设备 API 分发器 | `getPrimaryClipDescription()` |
| `j69\dt0.java:1114`、`l65\k.java:580` | `setPrimaryClip` / `clearPrimaryClip`（API28+） | 写/清空，未细读 |

### 10.3 `d42\fm.java` = R8 合并 lambda 容器（`fm implements q48.b`，`:41`；`fm(Context, byte)` `:45`；`invoke()` switch `this.CH` `:51`）
| case | 行 | 读什么 | 已定位调用方 |
|---|---|---|---|
| 0 | 59 | `g61.q.C(ctx, ROUTINES)` 权限检查 | — |
| 1 | 61 | `g57.f.F(ctx, R.string…)` 字符串 | — |
| 2 | 63-84 | `power_button_long_press` + `navigation_mode`（助手设置页文案；失败日志 `The assistant's set-up page could not read the phone's settings...`） | `d91\p.java:69` |
| 3 | 85-90 | `r18.bd.F(bdVar, ctx.getCacheDir())` | `e00\r6.java:44` |
| 4 | 91-92 | `d93.b.B(AudioManager)` | — |
| 5 | 93-95 | `display.getRefreshRate()>62.0f` | `e00\r6.java:91` |
| 6 | 96-99 | `EmbeddedPhotoPickerProviderFactory.create(ctx)` | `c71\bh.java:460` |
| 7 | 100-102 | `!g36.k.D(ctx) && !g36.k.B(ctx)`（`hasSystemFeature(pc|arc)` / DisplayManager 形态） | `e12\kf.java:1218` |
| 8 | 103-108 | `new File(ctx.getDataDir(),"shared_prefs").list()` 文件名列表 | `f29\q7.java:174` |
| 9 | 109-130 | `notificationManager.cancelAll()` + 遍历 `StatusBarNotification` 取 id | — |
| 10 | 131-… | `g64.c7.H(ctx)` 快捷方式列表 | `d44\t.java:66` |
| 11 | 196-197 | `Settings.Global adb_enabled` | 注册表 `06f0da`（dp3） |
| 12 | 198-199 | `KeyguardManager.isDeviceSecure()` | 注册表 `c8c9be` |
| 13 | 200-203 | `NetworkCapabilities.hasTransport(4)`（VPN） | 注册表 `586166` |
| 14 | 204-205 | `getDefaultProxy()!=null` | 注册表 `57934d` |
| 15 | 206-207 | `TelephonyManager.getSimState()` | 注册表 `d2d346` |
| 16 | 208-213 | `Settings.Global boot_count` | 注册表 `efcaf5` |
| 17 | 214-221 | `Settings.Secure android_id` → 小写 | 注册表 `de321d` |
| 18 | 222-228 | `ActivityManager.MemoryInfo.totalMem`（/1048576） | 注册表 `2fe5ed` |
| 19 | 229-240 | 设备形态 hasSystemFeature + `Display.getDeviceProductInfo()` | 注册表 `hVarC2` |
| 20 | 241-248 | `SensorManager.getSensorList(-1)` → `name|vendor` | 注册表 `001cd7` |
| 21 | 249-255 | `h47.bs.G(ctx)` + `o35.b.B(ctx).R()` 2500ms 超时 | `h35\c.java:289` |
| 22 | 256-262 | `l61.s.W(ctx).B(0)` Locale → `toLanguageTag()` | `i18\b5.java:153` |
| 23 | 263-… | `assets.open("made-widget/prelude.js")` 替换构建标记 | `i26\b.java:230` |
| 24 | 279 | `f52.b.BZ(ctx)` | `i07\br.java:993` |
| 25 | 282-298 | PowerManager 省电/热状态/刷新率组合 | `i96\n.java:183` |
| 26 | 299-300 | `checkSelfPermission(RECORD_AUDIO)==0` | `k13\l.java:61` |
| 27 | 301-302 | `l31.b.G(ctx)` Activity | `l31\j.java:462` |
| 28 | 304-… | `c07.j.B(ctx)` extension 版本 ≥9 列表 | — |
| 29 | — | `q31.j.F(new fm(ctx,(byte)29))` | `f28\c1.java:28` |

其余构造点：`e00\r6.java:89`（byte 变量）、`i80\g.java:134`、`m44\f.java:982`、`f47\dp3.java:292-314`。同包 d42 内无其他 `new fm(`。

### 10.4 信号注册表 `f47\dp3.java:253-320 B4(Context) → f12.bh`
- 内部 `CH=LinkedHashMap`、`CJ=ConcurrentHashMap`，用 `BJ/BL/CF` 三种登记方法把 6 位 hex key 映射到 provider：`65d0ab`、`202b06`、`b15a9a`、`a0ac3e`、`48c782`、`3f76ec`、`c70412`、`4f0a13`、`827252`、`813462`、`71d698`、`84cfa5`、`5a859c`、`d4cb5e`、`7ff26c`、`0132bd`、`0944b8`、`87ce82`、`2b9c60`、`626436`、`e739cc`、`97dfbc`、`419372`、`06f0da`(→fm 11 adb)、`855209`、`c8c9be`(→fm 12 锁屏)、`586166`(→fm 13 VPN)、`57934d`(→fm 14 代理)、`d2d346`(→fm 15 sim)、`efcaf5`(→fm 16 boot_count)、`de321d`(→fm 17 android_id)、`2fe5ed`(→fm 18 totalMem)、`f84887`、`9ffb94`、`dbc937`、`7aeca4`、`fd51ca`、`7b45d9`、`4d8a17`、`a39071`、`001cd7`(→fm 20 传感器)、`2ad373`、`052b31`、`7b3c8b` 等；另有 `h44.l(16..29)` 系列设备信号（未逐个读源）。
- **调用方排查（2026-12-29 第三轮修正）**：jadx 全量输出里 `h47\z.java` 仅 44 行（`Method dump skipped`），故 grep 漏掉；「dex 字节搜字符串」方法本身无效（method ref 是指索引不是字符串）。改用自写 dex 扫描器 `xref_b4_scan.py`（解析 method_ids/class_defs/code_item，扫 invoke opcode 0x6e–0x72/0x74–0x78 的第二 unit）→ 结果 `classes2.dex Lh47/z; midx=21540 pos=58`，**全 7 个 dex 仅此 1 处调用**，方法定义在 classes5.dex method_idx 23794。**结论：`dp3.B4` 不是死代码，唯一调用方是 `h47.z.B`，见 §11。** `f12\bh.java` 为 1433 行 R8 垂直合并大类（65 方法，implements f82.z/tk/qw/q32.bc_/cn3/f82.br/h15.q），同名引用多为无关。

### 10.5 `k75` 已安装应用（两函数）
- `k75\bs.java:35 B(bx, fq, int i, h4)`：`:45` 超时预算 `cVar.B()+6000`；`:55` `getInstalledApplications(...)`；`:59` 过滤自身包名；`:70-82` 取 packageName、`flags&1`、`storageUuid==StorageManager.UUID_DEFAULT`；`:100` 逐包查询（usage，未细读）；`:113` `r.G(jD-31536000000L, jD)` 近一年时间窗聚合；`:119` 排序取前 `i`（1..25）条并 `loadLabel` → 『最近使用/常用应用 TOP N』。
- `k75\t.java:55-78 C(String)`：`queryIntentActivities(MAIN/LAUNCHER, 512)` 取 Launcher 包集合 + `getInstalledApplications(0)` → `ff(packageName, isLauncher, labelLoader)` → `bm.B(str, list)`（按名匹配/排序）。`k75\t.B`（`:47-53`，227 units）jadx 跳过未解。
- 注入：`k68\x.java:160`（`k75.bs.class`）、`:167`（`k75.t.class` + `q49.b8.B(k75.cr.class)`）Hilt/Dagger 绑定；引用 `k75.t`：`j13\cp.java:115`、`k72\b9.java:124`、`k71\r.java:449,952`、`k58\cv.java:155`、`k57\c31.java:711`、`k31\t.java:478`。未找到 `k75.bs.B` 显式调用点 → 推定 UI 应用选择/使用排序，**非已证风控上报**。

### 10.6 可信设备 DTO 字段（`d37\c.java:5`）
- `com.anthropic.claude.api.trusteddevice.EnrollTrustedDeviceRequest`：`display_name`, `device_public_key`, `reattest_public_key`, `platform`(="android"), `attestation_blob`, `attestation_mint_error`。`d77\st.java:276-313` 按此顺序组装并 POST `auth/trusted_devices`；`:294-299` 配置 `j58.b.K()` 开启且 blob 为 null 时 `attestation_mint_error="no_token"`；`:37-93` 首次用 `c3.G(...)` 生成，返回 `trusted_device_invalid_key` 且 `b9Var.D` 为真时重生成再 POST 一次。
- Play Integrity 令牌铸造（`i13\bb.java:694-732` → `g89\g.java:657-692` case 7 → `h83\b.java:30-43`）：云项目号 `90637372055`（`p27.d.B().C(90637372055L)`），StandardIntegrityTokenProvider；请求哈希两种：`d58\z(byte)21` = Base64URL 无填充(SHA-256(str))，`i13\bb.java:39-55` = 标准 Base64(带 padding)(原始 str)；`h83\m` 枚举 22 个错误码（`unsupported_build`/`timeout`/`no_token`/…），`h83\s` 冷却 8s/3s/15s/1m/2m/0；`i12\h5.java:62-66` 与 `i12\jf.java:77-100` 传入 `e75.bb` 三串（来自 `d11.bd` magic-link 响应的 attestation challenge，`i12\mh.java:380-390`）。

## 11. 第三轮：device_check_token 设备检查流（推翻 §10.4 死代码结论）

### 11.1 调用链（`single\h47_b4.java`、`single\h47_z.java`、`single\d11_p.java`）
- 触发：`h47.b4.F(d11.q, d11.bf)`（`:97-102`）→ `q69.b7.Q(this.R, this.S.C(), 0, vv(this,qVar,bfVar,(byte)27), 2)`（协程切线程）。
- 判定 `h47.b4.C()`（`:59`）：`this.H.J(d06.c.THIRD_PARTY_ANALYTICS) == d2.AVAILABLE && this.F.N(this.C) && !this.G.R().F()`。
- `h47.b4.B(qVar, bfVar)`（`:48-56`）：`g43.q.N(lVar, t.J(), dp4.BT(), g81.z.CK)` 拿 `h47.s` 配置后 `sVar.B(qVar, bfVar)`。`h47.s.B`（`h47\s.java:18-28`）按 `d11.q` ordinal 分支：SIGN_UP→B；SIGN_IN→ `C.equals("everyone") || (C.equals("no_token") && bfVar != CLASSIC)`；PURCHASE→D；OTHER→`B||D||B(SIGN_IN,NONE)`；字段 `a = "s5\nsign_up\nsign_in\npurchase\nwait_s\nczZk0TzZc1D"` 对应远程配置键。
- 上报 `h47.b4.G(d11.q, d11.bf, cont)`（`:104-208`，条件 `(qVar != OTHER || dVar.C().B) && C() && B(qVar,bfVar) && !q49.q.G(dr6.BT(new cr(this.K.B,(byte)15)), TRUE)`）：**POST `new i63.q(i63.bk.CJ, "organizations/{organization}/device_check_token")`**，`{organization}` = `this.C`（org id），body `new d11.s(new d11.f(qVar.B()))`（`d11.f`: int B=1006, C=事件类型(1/2/3/6), D=1, F=1）；响应 `d32.n.B0(d32.g)` → `d11.p`。
- `h47.b4.D(qVar, bfVar, pVar, Integer 1006, function1, cont)`（`:89-`，坏码状态机）：`function1.invoke` 得到 `h47.c`（`List B / String C / Integer D`）；`listT = q32.t.T(new Long(jB2-jB), new Long(cVar2.B()-jB2))` 两段耗时；随后 `if (C() && B(qVar3, bfVar2))`：
  - 若 `pVar.F().contains("dff438")` → `k23.j.BM(qVar3.B(), str, strC, string)` 字节 → `this.P.D(bArrB4, bArrBM, h83.s.CM, ...)`（`h47\bh.java`: KeyStore "AndroidKeyStore"、删 alias "sync_3"、硬件证明）。
  - 否则 → `listB2 = cVar.B()` 每项 base64（`q45.c.D(q45.c.H, ...)`）→ `new d11.l(qVar3.B(), strC, string, arrayList, Integer(strD), cVar.C(), listT, listB, listS, num2, c7Var.C(), c7Var.B())` → **再次 POST 同一路径 `organizations/{organization}/device_check_token`**（body `new d11.s(lVar)`，header `k54.g.C7(k23.j.BH())`，`qVar2.P=true; B1=true`）。
- `h47.z.B(pVar, q48.b, cont)`（`single\h47_z.java:44-286`）：先 `bxVarB4 = dp3.B4(context)`（`:58`），超时包装调 `q69.b7.G(this.C, this.D.C(), 0, new h03.m(bxVarB4, pVar, 2), 2)`；续体：`pVar.D()==null` → `c7(1,null,1)` 错误；否则起 `Thread(...,"worker",4194304L)`：base64 解 `pVar.D`/`pVar.F`（`q45.c.B`）→ `q32.s.BN(...)` 切 32/98 字节 → `q58.g.R(98,bArrB,0,6)`/`q58.x.G4(...,8,8,true)` → `q32.b1.BS/DM(...,512)` → 读 `assets/tables.bin` → `cl.G(bArrF,bArrBN,bbVar,jVar).Q(listDM,pVar.B,Integer.valueOf(i),bArrBN2,cl.F(),cl.H(ctx))`（返回 c7(2, base64 证明, null)）。异常码：GeneralSecurityException→1、Throwable→0、OutOfMemory→4、Timeout→5。
- 收尾 `:271`：`r rVarCB2 = bxVarB4.CB(pVar.F()); r rVar2 = new r(rVarCB2.D(), rVarCB2.B(), c7Var)` → `h47.r`（`Map B / List C / c7 D`）= **用服务端下发的 key 集合（`d11.p.C`，`F()` 访问器）调 `f12.bh.CB(Set)` 求值信号（map）+ 失败键 list + 证明 c7**。
- `f12.bh.CB(Set)` 语义（推定）：按 key 过滤 `dp3.B4` 注册的各 provider 并 `invoke()` 转 JsonElement（`CH` LinkedHashMap / `CJ` ConcurrentHashMap / `BJ·BL·CF` 三种登记）。

### 11.2 触发点（`scan_dc_callers.txt`, 158 行）
| 位置 | 调用 |
|---|---|
| `d51\bx.java:155` | `((h47.b4)obj).F(flag ? SIGN_UP : SIGN_IN, (d11.bf)obj2)` |
| `j05\bl.java`（:3151,3712,4063,4128,4713,5280,5346,5476,5698,6331…） | `ctVar.B.F(d11.q.PURCHASE, c05.h.BD(z))` |
| `f54\br.java:288-289` | `b4Var.F(d11.q.OTHER, null)` |
| `d54\cn.java:47` → `d54\ct.java:5` | `new ct((h47.b4)obj.G(h47.b4.class,null))` |
| `d57\b8.java:119` | cont 调 `h47.z.B(null,null,this)` |
| `f47\dn3.java:68` | cont 调 `h47.b4.G(null,null,this)` |
| `f47\ws.java:598` | `h47.z zVar = ((h47.b4)this.CM).M` |
| `h4\b4.java:162-163` | `b4Var.C() && b4Var.B((d11.q)CK, (d11.bf)CL)`（lambda） |
| `h34\cr.java:115` | `((h47.b4)obj).D.G()` |

DI：`g61\z.java:101` 构造 `h47.b4`（15 个参数）、`:95` 注入 `h47.z`；`h25\k.java:100` 构造 `h47.z`，`:110-111` 绑定 `h47.b4`/`h47.z`。

### 11.3 相关常量/功能开关
- `j58\b.java:70` 远程配置 `"android_device_check_opens_sign_in_sheet"` 默认 false；`d03\l.java:16` `Set("device_check_unavailable", "client_canceled")`；`e03\br.java:500` `"device_check"`；`m19\g.java:34` 文案 `"device_check_required"`。
- `d11.p`（`single\d11_p.java`）：`a = "s1\nc\nv\ng\nk\nb\nc:Ts(Tn?Tn?Tn?T"`；字段 String B(token)、Set C、String D/F/G（jadx 反编译为常量 null，构造只设 B/C → **D/F/G 谁赋值未解，UNKNOWN**）。

### 11.4 产物
- `single\h47_b4.java`、`single\h47_z.java`、`single\d11_p.java`、`xref_b4_scan.py/.txt`、`scan_dc_callers.py/.txt`。

## 12. 第四轮：'1-6 都解完'（2026-12-29 夜 → 12-30）

分工：块 1 由主线程解（单类补解 + androguard 字节码），块 2-6 由 subagent 并行解，分表写入 `parts\blockN_*.md`，此处汇总。

### 12.1 块 1 · device_check_token 二次上报（h47.b4.D / G）

**修正 jadx 误标**：`single\h47_b4.java` 把 D 里 `function1.invoke` 的返回值写作 `(c) objInvoke`；androguard 读 `b4_D_ins.txt` 指令 73 为 `check-cast v19, Lh47/r;` —— 返回类型是 `h47.r`（Map B / List C / c7 D），与 `h47.b3`、`f47.ws` 的返回一致；`h47.c` 是 c1.B 的返回（List B / String C / Integer D）。

| 步 | 位置（证据） | 动作 |
|---|---|---|
| 1 | `h47.b4.G` 前半（`h47_b4.java:373-420`） | 条件 `(qVar != OTHER || dVar.C().B) && C() && B(qVar,bfVar) && !q49.q.G(dr6.BT(new cr(this.K.B,(byte)15)), true)` → POST `organizations/{organization}/device_check_token`，body `d11.s(new d11.f(qVar.B()))`，header `k54.g.C7(io.sentry.config.b.B7())`；响应 `d32.n.B0((d32.g)objC)` → `d11.p` |
| 2 | `h47.b4.G` 中段 | `pVar.B()`(字段 G) 非空 → `pVar3 = new d11.p(G, pVar.F())` 否则 `pVar3 = pVar`；`function1 = new h47.b3(this, pVar3, b4Var, case 0/1)`；`D(qVar, bfVar, pVar3, num=null|1006, function1, new h47.b2(...))` |
| 3 | `h47.b3.invokeSuspend` | 调 `h47.z.B(pVar, q48.b, cont)` → 返回 `h47.r(Map, List, c7)`；case 1 时把外层 c7 换回原 `pVar` 的（`new r(rVar.B, rVar.C, null)`） |
| 4 | `h47.z.B`（`h47_z.java:44-105`，`127-250`） | `dp3.B4(context)` → `f12.bh` 注册表；withTimeout(`h47.b1.B`=10s) 起 worker 线程：`pVar.D()`(字段 D) 为空 → `c7=(1,null,1)`；否则读 `assets/tables.bin`，`h47.cl.G(表, pVar.D 解码, bb, j).Q(listDM, pVar.B, i, pVar.F 解码, cl.F(), cl.H(ctx,..))` → `c7=(2, base64(输出), null)`；异常码：OOM→4、TimeoutCancellation→5、GeneralSecurity→1、其它→0。同时 `bh.CB(pVar.F())` 产信号 Map/List → `new r(map, list, c7)` |
| 5 | `h47.b4.D` 指令 68-115（`b4_D_ins.txt`） | 取 `r.C()`=c7：若非空且 `c7.C()` 非空 → JSON 键 `"h"` = `q93.q.D(g40.h.B(c7.C()))`（先哈希）；`r.D()` 的 map 为底；`bfVar != null` 时再加键 `"7351c9"` = `q93.q.D(bfVar.B())`；`q93.b4(map).toString()` → `k23.j.B4(qVar.B(), v17, pVar.C()=token, json)` → byte[] body |
| 6 | `h47.b5.B`（`h47_b5.java`） | `z = pVar.C.containsAll(["c70412","48c782","3f76ec","a0ac3e"])`；超时常量 `B = q59.l.W(10, SECONDS)` |
| 7 | `h47.c1.B`（`h47_c1.java:22-62`） | `f41.w(22, body, this, z)` → 返回 `h47.c(List<byte[]> B, String C, Integer D)`；链长 <2 → `("no_chain", code)` |
| 8 | `h47.b4.D` 指令 156-267 | `if (C() && B(qVar,bfVar))`：`pVar.F().contains("dff438")` → KeyStore 分支 `k23.j.BM(...)` + `h47.bh.D(body, body2, h83.s.CM, cont)` → `d11.l.b`（`h47_bh.java:80`：KeyStore `AndroidKeyStore`、`deleteEntry("sync_3")`、超时 `dq1.C1("timeout")`，字段 B 固定 `"dff438"`）；否则把 `c.B()` 各 byte[] 经 `q45.c.D(q45.c.H, it, 0, 6)` base64 |
| 9 | `h47.b4.D` 指令 234-310 | `new d11.l(qVar.B(), token, json, ArrayList base64, Integer G = 可解析(c.D()), Integer H = c.C(), List J = [耗时1,耗时2], List K = r.B(), List L = listS, Integer M = num, String N = c7.C(), Integer P = c7.B())` → POST 同 endpoint，body `d11.s(d11.l)`，header `k54.g.C7(k23.j.BH())`，`((d11.n)this.J).B.C(req, q92.cm.C, cont)` |
| 10 | `h47.b4.G` 尾部 | `kVarG = this.L.G()`（g51.k）；`if (!kVarG.JD() && b4Var.invoke())` → num=1006，`new f30.b62(kVarG, this, pVar, b4Var, (byte)19)` 再调 `D(...)` |

**重试路径（b62 case 19 = packed-switch 单元 428，字节码）**：`new g94.h(1, kVarG, null, "", "dde5c11411be", ?, 10)`（byte 参数=10 → `g94_h.java:212 case 10:` → `((g51.h)receiver).C2(cont)`）；`new f47.ws(this, pVar, bVar, (byte)29)`（`f47_ws.java` 的 packed-switch 只有 0..28（29 键、首 0），键 29 落默认分支 = 单元 12 → 调 `h47.z.B(pVar, bVar, cont)`，与 b3 case 0 同路径）；`f47.dp3.Q(f1, f2, cont)` = `q69.b7.J(cont, new g10.r(f2, f1, byte 2))`（`f47_dp3_lead.java:2812`）；g10.r invokeSuspend case 2（unit 2180 字节码）：先 `q69.b7.Q(b6, …, new g13.cd(CQ=function1, c6, 15), …)` 起 `q69.cw` 作业，再 `CP=function2.invoke(this)`，结束 `c6.P(null)` 取消该作业 —— 即 f1 (`C2`) 并发起、f2 (`z.B`) 取值。

**DTO 字段表（d11 包）**

| 类 | 字段 | 证据 |
|---|---|---|
| `d11.f` | B=1006, C=int(orgId), D=1, F=1 | `single\d11_f.java:5-12` |
| `d11.s` | B: Object（JSON 适配器 `sync=false`） | `single\d11_s.java:8-20` |
| `d11.p` | B=token, C=Set<String>(challenge flags), D/F/G=String（默认 null）；`p(String,Set)` 只设 B,C；`C()=B, F()=C, B()=G, D()=D` | `single\d11_p.java` |
| `d11.l` | B int, C String, D String, F List, G Integer, H Integer, J List, K List, L List, M Integer, N String, P Integer（Q=2,R=1 常量）；内类 `l.b` = `dff438` KeyStore 结果（B="dff438", C int, D/F String, G boolean, H List, J Integer） | `single\d11_l.java:1-61` |
| `h47.c7` | B String(证明 base64), C Integer(错误码) | `single\h47_c7.java` |
| `h47.r` | B Map, C List, D c7 | 源码 h47/r.java |
| `h47.c` | B List<byte[]>, C String, D Integer | 源码 h47/c.java |
| `d11.f` 的 JSON 描述串 | `s4\nf\nm\na\np\nc:I:Ik0Ik1I`（l 类 `s2...`、s 类 `s0...`） | `single\d11_f.java:3` |

**UNKNOWN（块 1 剩余）**：k23.j.B4/BM 的具体编码（JSON 键名/字段布局）、f41.w(22,...) 内部、`h47.cl`(tables.bin 证明算法) 未逐行展开。

### 12.5 块 5 · 设备信号注册表（h44.l / dp3.B4 / f12.bh）

来源：`parts\block5_signals.md`（subagent blk5-signals，20573 B / 273 行，scratch 在 `parts\scratch_blk5\`）。lead 复核：`h47.r` 字段 B=Map/C=List/D=c7，而方法 `B()`→List、`C()`→c7、`D()`→Map（`jadx_out2\sources\h47\r.java:11-27`）——§12.1 中 `r.D()` 取 map、`r.B()` 取 list、`r.C()` 取 c7 成立。

**订正**
| 项 | jadx 失真 | 字节码事实 |
|---|---|---|
| `h44.l` switch | 源码看似有 case 29 | packed-switch payload（u610）`size=29, first_key=0` → 只有 0..28；`switch` 后首条 i6/u10 `Build.HARDWARE` 是 **default**，`l(29)` 落 default |
| `h44.l` case 18/19 | 反编译成 `z 恒 false` | 实为 `for p in paths: if File(p).exists(): return true; return false`（i160-188：`/system/bin/su`,`/system/xbin/su`,`/sbin/su`,`/su/bin/su`；i133-159：`/vendor/bin/qemu-props`,`/system/bin/qemu-props`） |
| `de321d` | — | 不是裸 SHA(android_id)：`sha256hex("app-report-id/v1:android_id:" + trim(lower(android_id)))`（`h34\cr.java:160-170`） |

**h44.l(byte) 全表（`h44\l.java:36-219`；classes3.dex）**

| i | 值 | i | 值 |
|---|---|---|---|
| 0 | null | 15 | `Build.SUPPORTED_ABIS` 白名单 {arm64-v8a, armeabi-v7a, armeabi, x86, x86_64, riscv64} |
| 1 | `h46.w(false)` | 16 | API≥31 `Build.SOC_MANUFACTURER` else null |
| 2,3,5 | null | 17 | `Os.uname().release` 正则 `^\d+\.\d+(\.\d+)?(-android\d+)?` 截取，无匹配 null |
| 4 | `Unit` | 18 | su 探针（见订正） |
| 6 | Build.PRODUCT | 19 | qemu-props 探针 |
| 7 | Build.BOARD | 20 | `Debug.isDebuggerConnected()` |
| 8 | Build.BOOTLOADER | 21 | API≥31 `Build.SOC_MODEL` else null |
| 9 | Build.ID | 22 | `h47.l` CPU 信息（/proc/cpuinfo） |
| 10 | Build.VERSION.RELEASE | 23 | Build.MODEL |
| 11 | Build.VERSION.SECURITY_PATCH | 24 | MediaCodecList(1) 全部 codec 名 |
| 12 | singletonList(Build.FINGERPRINT) | 25 | EGL pbuffer 初始化 → `q31.k(glGetString(7936)=GL_VENDOR, 7937=GL_RENDERER)`，缓存 `dp3.M`；失败/异常 null |
| 13 | Build.getRadioVersion() | 26 | Build.DEVICE |
| 14 | getFingerprintedPartitions()：分区名白名单→`name:type/tags`（`h47.m.F/D/C`）去重截 12；API<29 null | 27 | Build.MANUFACTURER |
| | | 28 | Build.BRAND |
| | | default | Build.HARDWARE |

`h47.l`（cpuinfo 对象）：B=全部 key:value（值小写）；C=implementer:part 列表（正则 `0x[0-9a-f]{1,8}:0x[0-9a-f]{1,8}`，distinct，take 16，空→null）；D=Features/flags（`[a-z0-9_]{1,24}`，distinct，take 160）。
`h47.m` 清洗：`B(s)` 截 128，空或任一字 <32 / ≥127 → null；`C` 白名单 {release-keys,test-keys,dev-keys}→否则 "other"；`D` 白名单 {user,userdebug,eng}→否则 "other"；`F` 分区名白名单 {system, system_ext, system_dlkm, product, vendor, vendor_dlkm, odm, odm_dlkm, bootimage}。

**h47.cp 包装（`cp.java:24-85`）**：case0 List→去重 join "\n"→SHA-256 hex（`g40.h.B`）；case1 Number→Long；case2 String→m.B 清洗；case3 Boolean；case4 List→逐项 m.B 过滤→JsonArray；case5 try/catch→`q31.m`（异常→`q31.l`，供 `dr6.BB` 解包）。

**f12.bh 语义**：`CH`=LinkedHashMap<String,q48.b> 注册表；`CJ`=ConcurrentHashMap<String,q31.m> 求值缓存；`BJ`(L343)=put 原样；`CF`(L1292)=cp(case2 String)；`BL`(L383)=cp(case3 Boolean)；`CB(Set)`(L1185-1238)=取 CH∩set，逐个查 CJ：成功→`q93.p` 包装成 `q31.k(key,值)`→`Map<String,q93.p>`；CJ 缺或 `q31.l`→失败 key 列表；返回 `new h47.r(map, failedList, null)`。

**求值链**：全 7 dex 只有 `h47.z.B`（classes2.dex，instr 30）调 `B4`。`h03.m(bh,pVar,case 2)`：遍历 bh.CH，命中 pVar.C 且协程活跃时 `lambda.invoke()`（catch Exception/LinkageError→q31.l）→ `bh.CJ.put(key, new q31.m(v))`，**每轮只算一个 key 就 break**。之后 `bh.CB(pVar.F())`（F()→C）汇总。`Thread h47.x` 读 tables.bin 只影响 c7 状态。

**dp3.B4 注册的 44 个 key（`f47\dp3.java:253-320`）**

| # | key | 来源 / 计算 | 输出 |
|---|---|---|---|
| 1 | 65d0ab | Build.VERSION.SDK_INT | Long |
| 2 | 202b06 | SOC_MANUFACTURER | String/null |
| 3 | b15a9a | SOC_MODEL | String/null |
| 4 | a0ac3e | MODEL | String |
| 5 | 48c782 | DEVICE | String |
| 6 | 3f76ec | MANUFACTURER | String |
| 7 | c70412 | BRAND | String |
| 8 | 4f0a13 | HARDWARE | String |
| 9 | 827252 | m.D(Build.TYPE) | String |
| 10 | 813462 | m.C(Build.TAGS) | String |
| 11 | 71d698 | PRODUCT | String |
| 12 | 84cfa5 | BOARD | String |
| 13 | 5a859c | BOOTLOADER | String |
| 14 | d4cb5e | Build.ID | String |
| 15 | 7ff26c | VERSION.RELEASE | String |
| 16 | 0132bd | VERSION.SECURITY_PATCH | String |
| 17 | 0944b8 | FINGERPRINT 列表 sha256hex | String |
| 18 | 87ce82 | getRadioVersion() | String |
| 19 | 2b9c60 | fingerprintedPartitions 列表 | JsonArray |
| 20 | 626436 | SUPPORTED_ABIS 白名单 | JsonArray |
| 21 | e739cc | Os.uname().release 截取 | String |
| 22 | 97dfbc | su 探针 | Boolean |
| 23 | 419372 | qemu-props 探针 | Boolean |
| 24 | 06f0da | Settings.Global adb_enabled | Boolean |
| 25 | 855209 | Debug.isDebuggerConnected() | Boolean |
| 26 | c8c9be | KeyguardManager.isDeviceSecure() | Boolean |
| 27 | 586166 | activeNetwork hasTransport(VPN=4) | Boolean |
| 28 | 57934d | getDefaultProxy()!=null | Boolean |
| 29 | d2d346 | TelephonyManager.getSimState() | Long |
| 30 | efcaf5 | Settings.Global boot_count | Long/null |
| 31 | de321d | android_id → trim → sha256hex("app-report-id/v1:android_id:"+lower) | String |
| 32 | dbc937 | cpuinfo implementer:part 列表 | JsonArray |
| 33 | 7aeca4 | cpuinfo Features/flags | JsonArray |
| 34 | fd51ca | availableProcessors() | Long |
| 35 | 7b45d9 | 每核 cpufreq/cpuinfo_max_freq（至多 min(cpus,32)，全 0/无→null） | JsonArray<Long> |
| 36 | 2fe5ed | ActivityManager.MemoryInfo.totalMem | Long |
| 37 | f84887 | hasSystemFeature("android.hardware.type.pc") | Boolean |
| 38 | 9ffb94 | hasSystemFeature("org.chromium.arc") | Boolean |
| 39 | 4d8a17 | Display.DeviceProductInfo `manufacturerPnpId|name` | String/null |
| 40 | a39071 | getSupportedModes() `WxH@refresh` 去重截 32 | JsonArray |
| 41 | 001cd7 | 传感器 `name|vendor` 列表 sha256hex | String |
| 42 | 2ad373 | MediaCodec 名列表 sha256hex | String |
| 43 | 052b31 | GL_VENDOR | String/null |
| 44 | 7b3c8b | GL_RENDERER | String/null |

懒加载：`hVarC/hVarC2/hVarC3 = q31.j.C(3, new h47.cp(源,5))`——cpuinfo / Display / EGL 只在被请求时才初始化，异常包进 `q31.m` 由 `dr6.BB` 解包。

**块 5 UNKNOWN**：谁构造 d11.p（选哪些 key）不在本块；`h47.x` 与 tables.bin 校验协议未展开；dp3 其余 56 个静态方法（Compose/UI/脱敏/推送/URL/协程）仅按签名归类；静态结论未动态验证。

### 12.2 块 2 · 可信设备再认证（j60.cw / c3 / c5 / d / cx、j43.h6、d77.st）

来源：`parts\block2_trusted_device.md`（subagent blk2-trusted，25,797 字符 / 233 行，scratch `parts\_scratch_b2\`，其中 j43_h6.java 12,060 B、d77_st.java 16,655 B 单类补解）。

**5 个端点**

| # | Method + Path | 调用方 | 请求 → 响应 |
|---|---|---|---|
| E1 | `POST auth/trusted_devices` | `d77/st.java:276-313` | `d37.c`(display_name, device_public_key, reattest_public_key, platform, attestation_blob, attestation_mint_error) → `d37.d`(device_id, device_token, reattest_kid, device_binding_kid) |
| E2 | `POST auth/session_reattest/device_key` | `j60/cw.java:1781-1798` | `d37.q`(challenge_id, trusted_device_id, signature, kid) → `q92.cm.C`；header 用 `cw.B2(ck.C(), "POST", "api/auth/session_reattest/device_key", qVar)`，`X-Trusted-Device-Id` = trusted_device_id |
| E3 | `POST auth/session_reattest/webauthn/challenge` | `j43/h6.java:153-207`（G 无 body）、`j43_h6.java:47-167`（B：`bound_hash=<str>`） | → `d37.b2`（B 拒绝标志、C `d37.b4` allowCredentials、D/F bound_hash 相关、G prf 扩展）；`b4.B` 必须 == `"claude.ai"` |
| E4 | `POST auth/trusted_devices/{device_id}/rotate_reattest` | `j60/cv.java:34-37` | `d37.r`(new_reattest_public_key, device_binding_timestamp, device_binding_signature, predecessor_kid, device_binding_kid, platform="android", attestation_blob) → `d37.s` |
| E5 | 每个普通 API 请求 | `j56/s.java:1003-1025`、`j60.d` | 头 `X-Trusted-Device-Id / -Timestamp / -Signature / -Signature-Format: "2"|"3"`；签名前缀 `anthropic.trusted_device_request.v1` / `.v2`，字段 `\0` 分隔；要求 method/path/query 纯 ASCII（0x01..0x7F），path 以 `/` 开头 |

**注册时序（E1）**：`cw.R` → `st.H(null)` 调 `c3.G(heal, flagBG(), flagL(), cw.B5())` 得钥包 `b9`（B=device_public_key, C=reattest_public_key, D=uses_v2_keys, F=uses_tee_binding_key, G=attestation_blob 哈希）→ `st.M` POST → 响应 `d37.d`：先取 `device_token`，为空则遍历 cookie jar 找 `__Host-ant_trusted_device`；仍空 → `cj(3)`、日志 `Enrollment succeeded but no token in body or __Host-ant_trusted_device cookie`。错误 `trusted_device_invalid_key` 且 uses_v2_keys → 重造钥包重试一次（`d77_st.java:70-92`）。heal 且响应无 `device_binding_kid` → `BR`/`BT(false,"no_kid_in_response")` 返回 `cj(2)`。错误 message 三值 `session_too_old_for_enrollment`/`trusted_device_attestation_failed`/`session_stepped_up_not_fresh_login` → 均映射 NEEDS_RELOGIN_UNTRUSTED；400≤code<500 → `BR(true)` 清状态。成功返回 `cj(1)`。

**再认证时序（E2）**：`cw.BL` 在互斥锁内单飞 `BJ`（jadx 跳过，632 units，UNKNOWN）→ 产出 `ck` → `cw.BS` 取 `ck.D()` 结果：签名异常时若 gate `j58.b.B7()` && `c3.X==-26` && 消息不含 `No operation auth token received` && 安全级别==2(StrongBox) → 写 prefs `strongbox_refused_reattest_key=true`，发 `reattest_sign_failed`（附 keystore_security_level 等）；成功则 POST，日志 `Biometric reattest rejected: <body>`。

**WebAuthn（E3）**：`h6.F` 的验证端点位于 f87.l 的常量（未读出，UNKNOWN）；`h6.C/D` 为设备列表（推断 GET，UNKNOWN）。调用方 `i42/b8.java:359-365` case 14。

**Keystore 别名**（构造 `new j60.c3(context, accountId, cx)`，`j60/c3.java:51-61`）

| 角色 | v1 | v2 | TEE binding | legacy |
|---|---|---|---|---|
| reattest | `trusted_device_reattest_<acct>` | `trusted_device_reattest_v2_<acct>` | — | `trusted_device_reattest` |
| binding | `trusted_device_binding_<acct>` | `trusted_device_binding_v2_<acct>` | `trusted_device_binding_tee_<acct>` | `trusted_device_binding` |
| 测签 | `trusted_device_tee_trial`（生成→签 `anthropic.device_binding_test.v1`→删） | | | |

选择：`M()` = uses_v2_keys→v2 对；否则 uses_tee_binding_key→(v1 reattest, tee binding)；否则 `V()`（uses_legacy_key_aliases→无后缀，否则 v1 对）。`T()` = SDK≥37 && hasSystemFeature("android.hardware.hardware_keystore",500)（ML-DSA）；`Z()` = SDK≥28 && strongbox_keystore。

**算法（`j60/c3.java:481-515` J）**：reattest 且 `B0 && T()` → `ML-DSA-65`（KeyPairGenerator）；reattest 且 `!z6` → EC `secp521r1` + `SHA512withECDSA`；其余 → EC `secp256r1` + `SHA256withECDSA`。PURPOSE_SIGN=4；需认证时 `setUserAuthenticationRequired(true)`、SDK≥30 `setUserAuthenticationParameters(0,2)`（每用必生物识别）否则 `setUserAuthenticationValidityDurationSeconds(-1)`、`setInvalidatedByBiometricEnrollment(true)`；`bArr!=null` → `setAttestationChallenge(bArr)`；`z6 && SDK≥28` → `setIsStrongBoxBacked(true)`。签名 `B6`：SHA512withECDSA/ML-DSA-65 先 `sha384(msg)`，并 verify 防伪（`The key store gave a wrong signature`）；`B7` 首次失败且 `keystore_error != 12` 且耗时 < 240000ms → 重试一次（事件 `device_binding_signed_on_second_try`）。

**StrongBox→TEE 回退（`c3.K :517-578`、`L :99`）**：`strongbox_refused_reattest_key` 已置 → 直接跳 StrongBox；binding 钥（!z）先 StrongBox 失败落 TEE，再测签，失败建临时 `trusted_device_tee_trial` 测 TEE 可用性；reattest 钥失败日志 `StrongBox keygen failed for the <reattest|device-binding> key; falling back to TEE: `；带 challenge 造钥失败→去 challenge 重造并记 `reattest_key_not_attested`。`G`：先试 v2；失败→ TEE binding 或 v1；v2 成功但缺 binding 公钥→回退。Android 10 reattest 造钥失败：`Enroll: the reattest key could not be made on Android 10; enrolling with the binding key alone`。

**签名编码（c5）**：`anthropic.reattest.v1`（B）/ `anthropic.reattest_rotate.v1`（C）；v1 头签名输入 `str + "\n" + str2 + "\n" + ts`；`c5.F` → 三头 map；`c5.H(byte[])` 编码 attestation_blob/signature。

**prefs `trusted_device_row_<accountId>`（MODE_PRIVATE 明文；旧加密 `trusted_device_<accountId>` 迁移后删，失败保留重试）**

| key | 默认 | 语义 |
|---|---|---|
| token | null | device_token（`cw.java:462`） |
| device_id | null | `:463` |
| reattest_kid | null | `:464-466` |
| device_binding_kid | null | `:467-468`；用于 v2 签名/轮换 |
| uses_v2_keys | false | `:469-473` |
| uses_tee_binding_key | false | `:474-478` |
| device_binding_kid_unavailable_version | null | `cx.P`，与版本 `1.261225.19` 比较 |
| heal_enroll_attempts | 0 | `<3` 才 heal；`>=3` 跳过并记 `Heal re-enroll skipped: attempt budget exhausted` |
| strongbox_refused_reattest_key | false | `cw.BS:1741` 写，`c3.K` 读 |
| uses_legacy_key_aliases | false | 迁移写 `j5/c.java:175-183` |

Cookie `__Host-ant_trusted_device` 登出删除（`d77/js.java:67-70`）；清理 case 2 按 `clearToken`/`clearKeys` 组合删 cookie/别名。

**上报的证明**：仅 `attestation_blob = sha256(拼接 getCertificateChain(reattest 别名) 全部 encoded)`（链长>1 时），由 gate `j58.b.K()` 控制是否带 challenge（`cw.B5()`）；条件补 `attestation_mint_error="no_token"`；`platform="android"`；display_name 来自 `i07.bp.BS()`；事件附 keystore_security_level 等。本链路内**未观察到** IMEI/MAC/ANDROID_ID/Build 字段采集。

**触发时机**：POST_RELOGIN（`cw.B3`）、REACTIVE（服务端判 untrusted/stale，d37.f: NEEDS_RELOGIN_UNTRUSTED/STALE/NEEDS_REENROLL_ATTESTATION）、HEAL_KEYLESS / HEAL_KID_BACKFILL（预算 3 次，`cw.B8`）、APP_START_DUE（枚举存在、调用点未定位）、CHAT_STEP_UP / VOICE_CHAT_AGENT_STEP_UP / CHAT_DEVICE_PICKER、注册失败 4xx 清 token、`trusted_device_invalid_key` 重注册一次。遥测事件 `mobile_code_session_reattest_result / _prompted / _skipped`。

**结果码 `cj`**：1 成功、2 heal 无 kid、3 无 token/4xx、4 网络/无钥/5xx；`cw.B0` 映射 StateFlow（`j60.bc_`/`j60.bb`/`j60.bf.CK` Refused/`j60.bd.CK` Failed）。

**块 2 UNKNOWN**：`cw.BJ`(632 units)/`cw.BN`(522)、`d77.st.invokeSuspend`(2016 units) 与 `st.L`；`j43.h6.F` 验证端点字面路径、`C/D` 列表端点；APP_START_DUE / CHAT_STEP_UP / CHAT_DEVICE_PICKER 调用点；`j58.b` gate 默认值；`cw.B5()` 的 accountKey；`cw.V` 轮换调用方；再认证挑战来源。

### 12.6 块 6 · Sift 事件 payload 构造（k24 包）

来源：`parts\block6_sift_payload.md`（subagent blk6-sift，17,758 字符 / 214 行，scratch `parts\scratch_blk6\`）。

**请求体形态**：不是 Sift 标准 `$type/$api_key/$sdk_version`，而是自定义模型 `MobileEventsRequest{ data: List<MobileEvent> }` → `{"data":[…]}`（`k24\j.java:8,11-13`），经 `q93.c`（kotlinx JSON，`q93\c.java:12`：encodeDefaults=false、explicitNulls=true、classDiscriminator="type"）序列化。API key 不在 body，走 HTTP 头 `Authorization: Basic base64(apiKey)`（`m90\d.java:3023-3030`）；`sdk_version="1.3.1"` 只是 device_properties / app_state 的普通字段。

**MobileEvent（`k24\h.java:5,12-18`）**：`time`(long)、`user_id`、`installation_id`(=android_id)、`android_device_properties`、`android_app_state`；合成构造 mask 8→device=null，16→appstate=null。事件枚举 `x.APP_STATE="app_state"` / `x.DEVICE="device"` 只作本地桶 key 与遥测，不进 JSON。

| 事件 | 构造点 | mask | 字段 |
|---|---|---|---|
| APP_STATE | `c75\l.java:709-731` case19 | 8 | `android_app_state` 取自 `k24\q.java:316`（电池/网络），device=null |
| DEVICE | `e65\df.java:635-654` case21 | 16 | `android_device_properties` 取自 `k24\q.java:249`，appstate=null |

**android_device_properties 15 字段（`k24\d.java:10-47`）**：`app_name`(getApplicationLabel)、`app_version`(versionName)、`sdk_version="1.3.1"`、`mobile_carrier_name`(getNetworkOperatorName)、`mobile_iso_country_code`(getSimCountryIso)、`device_manufacturer`(Build.MANUFACTURER)、`device_model`(Build.MODEL)、`device_system_version`(Build.VERSION.RELEASE)、`android_id`(Settings.Secure)、`build_tags`(Build.TAGS)、`evidence_files_present`（10 条 root 路径存在性 `k24\m.B`）、`evidence_packages_present`（SDK<30 时 16 个 root 包检测 `k24\m.C`，否则空表）、`evidence_properties`（`getprop` 输出匹配 `{[ro.debuggable]→[1],[ro.secure]→[0]}`）、`evidence_directories_writable`（`mount` 行含 `rw` 且挂载点∈`k24\m.F` 7 项）、`installed_apps` **恒空**（`d.java:46` = `q32.b8.CH`）。

**android_app_state 7 字段（`k24\b.java:7-23`）**：`activity_class_name`（Activity getSimpleName）、`sdk_version="1.3.1"`、`battery_level`（level/scale，缺省 -1.0）、`battery_state`(status)、`battery_health`(health)、`plug_state`(plugged)（缺省 -1L）、`network_addresses`（非 loopback 地址小写去 `%`）。

**user_id 三态（`i1\bc_.java:302-316`）**：默认 `Unnamed`→user_id=null；per-key override 显式 false（`c71\cg.java:265-271`）→ `k24.r(account_id)`；`Withheld`→整条不报。

**闸门**：`M.invoke() = (z && c71.cg.W()) || g81.bf.G`（`b84\g.java:323-324`；z=last_subscription_level≠null，`k17\cl.java:137,151`），真→Withheld 丢弃；`Z = !g78.b8.B9()` 读 prefs `third_party_analytics_disabled_for_org`（默认 false，`g78\b8.java:235-239`），控制 `F()` 首行。

**F() 入桶/去重/阈值（`k24\q.java:419-446`）**：DEVICE 先算指纹 SHA-256 hex（time 置 0 序列化）；去重、入队，size>D 或 time>lastFlush+interval 时冲刷；APP_STATE：去重窗 0ms、阈值 8（>8）、定时窗 1min；DEVICE：去重窗 1h、阈值 0（收即发）、定时窗 1min（`q.java:94-95`）；状态类 `k24.f`（B=指纹、C=最后接收、D=最后冲刷）。

**时序**：App 启动 `k24.l.D` 注册 ActivityLifecycleCallbacks（`ClaudeApplication.java:652`、`k24\l.java:75-79`）→ onActivityCreated（`k24\n.java:20-31`）→ D(Q,"collection") → e93\fq 取 R → q.B 采集 → 发 W/X 两条；前台布尔 true→false 时两桶全量 flush（`f06\hd.java:823-863`）。

**上传（`single\k24_p.java:76-208`）**：POST `https://api3.siftscience.com/` + `v3/accounts/{account}/mobile_events`（account 为 query 参数），header Authorization、Accept json，body gzip；重试表 [0s,3s,12s]；200→z(1)、400→z(2) 放弃、重试耗尽→z(3)、null→z(4)。

**持久化**：DataStore `"sift_queue"`（`c65\r.java:36-37`）键 `app_state_last_upload_ms` / `device_event_time_ms` / `device_fingerprint`（`k24\l.java:18-20`）；读恢复 `k24\l.java:25-43` + `c70\m.java:299-314`；写回 `c65\bg.java:257-260` + `e65\df.java:621-634`；队列内容不落盘。

**块 6 UNKNOWN**：`g84.c.D()` 时间单位；encodeDefaults=false 下 sdk_version 是否被省略；`m90.d.C5` 状态码细节（坏码）；`cg.W()` 的 this.M/c4.CK 与 bf.G 语义；b96/f0 deferred 完成时机；q.B 内 APP_STATE 与 DEVICE 精确先后；q.java:237 mount 条件取反是否 jadx 失真；getprop/mount 权限受限时实际值；f06.hd 其余 case；c65.bg byte8 后续动作。

### 12.4 块 4 · 登录 / 会话链路（d77 包 + d11 登录 DTO）

来源：`parts\block4_login_session.md`（subagent blk4-login，15,364 字符 / 170 行，scratch `parts\scratch_blk4\`，含 16 个 d77 单类补解）。

**d77 包判定**：`jadx_out2/sources/d77/` 共 489 个类，含 `Method dump skipped` 的 30 个；其中**仅 `d77.st`** 属登录/会话/再认证链路（`:251` POST `auth/trusted_devices`、`:75` `trusted_device_invalid_key`、`:241-245` `no_token`）。其余 29 个：16 个单类补解确认是 Compose/WebView/协程壳（sv,sx,qd,q8,t,ql,w2,s2,s1,ss,sq,sp,sr,sd,pf…），14 个（gp,hs,hw,jv,ml,lx,lw,lp,ln,vh,lr,rb,v0,vf）仅源码 grep 鉴权关键字 0 命中。

**登录三步**：`auth/send_magic_link` → `auth/verify_magic_link`（或 `auth/verify_google` / `auth/verify_google_mobile`）→ 可选 MFA/SMS → `d11.c3`（VerifyResponse）即建会话。

**登录 DTO（JSON 字段名取自 `static String a`）**

| DTO | 字段 |
|---|---|
| `d11.bc_` SendMagicLink | email_address, utc_offset, source("android"), client("claude"), login_intent, attestation_issued_at, attestation_nonce, client_attestation |
| `d11.bv` VerifyMagicLink | credentials, source("claude"), play_integrity_token, client_attestation, attestation_nonce, kept_accounts |
| `d11.bp` VerifyGoogle | code, redirect_uri, play_integrity_token, client_attestation, source, code_verifier, kept_accounts |
| `d11.bn` VerifyGoogleMobile | token, join_token, login_token, play_integrity_token, client_attestation, source, kept_accounts |
| `d11.h` ClientAttestation | play_integrity_token, play_integrity_mint_error, play_integrity_standard_token, play_integrity_standard_mint_error（默认 `not_minted`） |
| `d11.c3` VerifyResponse | success, account, sso_url, sso_state, sso_return, state, created, account_banned, sso_required |
| `d11.bz` SecondFactorRequired | second_factor_required, pending_login_token, methods, code_length, max_sends, first_time_upgrade |
| `d11.b3` MfaChallengeSend | pending_login_token, source, client_attestation |
| `d11.b` AfterSignInReport | client_attestation, attestation_issued_at |
| `d11.br`/`d11.bs` Credentials | br={code, email_address}（code 型）；bs={nonce, encoded_email_address}；归并 `i08\b0.java:197-204` `verify_magic_link/v1:<code>:<email>:<第三段>` |

**三类登录 DTO 无 device_id / android_id 字段**（唯一环境字段是 bc_ 的 utc_offset）。组装：`i13.x.C(bt)` → `new d11.bv(bt,"claude",token,attestation,nonce,null)`；序列化 `b68\b.java:200/203/206`；调用点 `d42\k5.N`（verify_magic_link）、`d42\k5.Q`（google_mobile / google）。

**client_attestation 来源**：`i13.bh.B/C` 从 `h83.p`(token) 或 `h83.n`(错误码) 合成；`d11.bf` 三态 CLASSIC/STANDARD_ONLY/NONE 由 `i13.x.B()` 依 `bw.K6` 定；`i13.bb.K`（`single\i13_bb.java:694-732`）：`requestsPlayIntegrity=false` → 日志 `Skipping integrity token request…` → `h83.n(UNSUPPORTED_BUILD)`。

**其它 auth 端点（同包检索）**：`auth/verify_phone_code`、`auth/send_phone_code`、`auth/mfa` / `auth/mfa/send` / `verify_key`、`auth/mfa/sms/enroll/send|verify|disable`、`auth/account_phone[/new_number|proof]`、`auth/step_up/webauthn/credentials[/challenge]`、`auth/watch_session[/challenge]`、`auth/session_binding/page_token`、`auth/logout`、`enterprise_auth/sso_callback`、`api/auth/session_reattest/device_key[/challenge]`、`auth/trusted_devices[/...]`、`organizations/{organization}/device_check_token`。

**会话落地**：Cookie `sessionKey` 存持久化 cookie jar → prefs 文件 `user_cookies_login` / `user_cookies_<acct>` / `user_cookies___<host>__<acct>` / `user_cookies_login__<host>`（`i58\g.java:22-27`、`i58\f.java:22-28`，模型 `q99.w`）；`sessionKey` expiry≤0 也保留（`i58\q.java:144-147`），`__Host-ant_trusted_device` 同触发刷新（:179-183）；不存 `__cf_bm`、含 `sessionBinding` 的 cookie；变体 `sessionKeyV2/V3/LC/V3LC`（`l64\g6.java:16-17`）；登出清 `sessionKey`+`deviceBindingOffer`（`i12\ft.java:22`、`l64\g6.java:51`）。

**其它 prefs**：`app_prefs`（has_logged_in_before, app_last_account_id, app_known_account_ids, app_remembered_account, app_last_account_switch, app_magic_link_pending_email/at）、`account_prefs<acct>` 的 `selected_org_id`、`login_sso_sign_in`、`device_id_prefs`、`app_magic_link_step_*`、`bell_prefs/analytics_state/app_prefs_widget/app_stats`、`app_prefs_internal_settings`、`webview_profiles`、`plaid_link_prefs`。

**衔接点**：登录收尾 `d42\k5.N/P → c14.b4.B2`（`c14/b4:289-303`）→ `B1(...)`（`c14/b4:416-422` 被跳过，1504 units）；device_check 语义串 `device_check_required`（`m19\g:34`）、`device_check_unavailable`/`client_canceled`（`d03\l:16`）、`android_device_check_opens_sign_in_sheet`（`j58\b:70`）；再认证 device_key POST（`cw:1781-1795`，失败 `signing_failed`/`keystore_got_no_prompt_proof`）、webauthn challenge（`h6:161`）、device_key challenge（`f8`）、rotate_reattest（`cv:37-39`）、回退日志 `c55\d:129`；mobile code 变体埋点 `c73\g7:32`、`c73\t:38-40`。

**块 4 UNKNOWN**：`c14.b4.B1` 方法体（登录后落盘顺序无逐指令证据）；PI mint 请求自身（`i13.bz`/`g89.g`）；`i13.c2` 为 `--show-bad-code` 产物；cookie 值是否加密及其 key；是否存在 header 级设备标识；d77 未补解 14 类仅 grep 判定；SSO 分支落点；`d37.c`/`d37.d` 字段表（见块 2）。

### 12.3 块 3 · Play Integrity 链路（h83.b / h83.d / i13.bb / g89.g / i13.b4 / d11.h）

来源：`parts\block3_play_integrity.md`（subagent blk3-integrity，21,402 字符 / 163 行，scratch `parts\scratch_blk3\`）。注：该 subagent 已交付 ready 后被停止，不再派活；本块按其 part 文件汇总。

**双通道**

| 通道 | 实现 | 底层 | 说明 |
|---|---|---|---|
| Classic | `h83.b`（`h83/b.java:21-67`） | `p27.d.B().C(90637372055L).D(nonce).B()` = `requestIntegrityToken(IntegrityTokenRequest{nonce, cloudProjectNumber})`；绑定 `com.android.vending` BIND_INTEGRITY_SERVICE；Play Store ≥82380000；SDK 1.6.0 | 失败日志 `Play Integrity request failed: <SimpleName>`（:53）；空串→NO_TOKEN |
| Standard | `h83.d`（`h83/d.java:28-51,107-117`） | `prepareIntegrityToken(PrepareIntegrityTokenRequest{cloudProjectNumber=90637372055})` 缓存 provider；`StandardIntegrityTokenRequest{requestHash}` | `requestHash = q45.c.D(q45.c.K, sha256(utf8(str)), 0, 6)`；1 分钟超时；永久错或 provider 变化清缓存 |

统一入口 `h83.w`（`h83/w.java:4-7`）；云项目号两路均 90637372055。

**requestHash 前像（三种）**

| 场景 | 前像 | 变换 |
|---|---|---|
| verify_magic_link（Standard） | `verify_magic_link/v1:<C>:<B>:<nonce>`（br：C=email_address, B=code；bs：C=encoded_email_address, B=nonce；nonce=`i09.c1.B7` 16 随机字节 base64url） | sha256→base64(K)（`i08/b0.java:191-204`、`h83/d.java:107-111`） |
| 登录串（Standard） | `G.toLowerCase(Locale.ROOT)`（`i13/b4.java:461-463`） | 同上 |
| gplay-credit（Standard） | `"gplay-credit/v1:"+id`（`f93/h.java:83`） | 同上 |
| 登录（Classic，状态机路径 g89.g case7） | 小写化串**原样**当 nonce（`single\g89_g.java:665`） | 无哈希 |
| 发信校验 Classic 直调 `i13.bb.B` | `q45.c.D(q45.c.H, utf8(str), 0, 6)` 作 nonce（`i13/bb.java:40-45`） | — |

**闸门**：AppBuildConfig `d63.x.D = !debug`（`d63/x.java:7-9`）；为 false 时 `i13/bb.java:220` 日志 `Skipping integrity token request: AppBuildConfig.requestsPlayIntegrity is false.` → 状态 `h83.n(UNSUPPORTED_BUILD)`，`h83.b.C:30-31`、`h83.d.C:99-100` 再兜底。远端开关 `i12.fs`（`i12/fs.java:56-77`）：`android_sign_in_send_standard`(true)、`_send_classic`(true)、`_standard_over_credential`(true)、`_email_standard`(true)、`_play_retry_after_other`(false)、`_resubmit_asks_play`(true)、`_email_send_asks_play`(true)、`_email_send_longer_wait`(false)、`_email_standard_stands_in`(false)、`android_after_sign_in_play_report`(true)、`claudeai_google_sign_in_credential_attestation`(true)；消费点 `i13/b4.java:429,434,458`、`i13/v.java:26`、`i13/bb.java:128-172`、`i13/bp.C` 字节码 ins94/244/330。`((i13.g)bb.H).D.CV.getValue()` 是前台标志（`g51/d.java:54,83,88`），不是远端开关。

**上报字段**

| DTO | 字段映射 |
|---|---|
| `d11.h` ClientAttestation (`d11/h.java:7-27`) | B=play_integrity_token, C=play_integrity_mint_error, D=play_integrity_standard_token, F=play_integrity_standard_mint_error；初始 `new d11.h(null,"not_minted",13)`；`i13/bh.B(h83.q)`：p→(token,null,14)、n→(null,err.CH,13)；`i13/bh.C(h,q)`：p→B33(h,token,null,11)、n→B33(h,null,err.CH,7) |
| `d11.bv` VerifyMagicLink (`d11/bv.java:8-23`) | B=credentials, D=play_integrity_token(classic), F=client_attestation, G=attestation_nonce；组装 `i13/x.java:25-48`、`i13.c2.B` 字节码 ins168-210 |
| `d11.bp` VerifyGoogle / `d11.bn` VerifyGoogleMobile | 由 `i13/b5.B`（`i13/b5.java:20-42`）重建，顶层 play_integrity_token=classic 令牌 `km.CH`，client_attestation=`bh.C(km.CJ,q)` |
| `d11.bc_` SendMagicLink | 只有 attestation_issued_at/attestation_nonce/client_attestation，**无**顶层 token（`i13.bp.C` 字节码 ins101-108；`i12/m9.java:46` mask 247 保留旧值） |
| `d27.b3` PurchaseAttestation (`d27/b3.java:5-18`) | B=play_integrity_token, C=play_integrity_mint_error, D/F=hcaptcha_token/hcaptcha_mint_error（构造器写死 null，全包无赋值点）；默认 `j06.dd.C=(null,"timeout",13)` |

**错误分类（`h83.m` 21 枚举，wire 串：unsupported_build, timeout, no_token, api_not_available, play_store_not_found, network_error, play_store_account_not_found, app_not_installed, play_services_not_found, app_uid_mismatch, too_many_requests, cannot_bind_to_service, nonce_invalid, google_server_unavailable, play_store_version_outdated, play_services_version_outdated, cloud_project_number_invalid, client_transient_error, internal_error, play_store_app_connection_lost, other）**：`m.B()` 永久=false 不重试（UNSUPPORTED_BUILD、API_NOT_AVAILABLE、PLAY_STORE_NOT_FOUND、PLAY_STORE_ACCOUNT_NOT_FOUND、APP_NOT_INSTALLED、PLAY_SERVICES_NOT_FOUND、APP_UID_MISMATCH、NONCE_INVALID、PLAY_STORE_VERSION_OUTDATED、PLAY_SERVICES_VERSION_OUTDATED、CLOUD_PROJECT_NUMBER_INVALID）；`m.F()` 瞬时={NETWORK_ERROR, GOOGLE_SERVER_UNAVAILABLE, CLIENT_TRANSIENT_ERROR, INTERNAL_ERROR}；SDK 异常经 `f55/b2.java:663-674,429-470` 映射（-100 INTERNAL_ERROR、-18/-17 CLIENT_TRANSIENT、-16 CLOUD_PROJECT_NUMBER_INVALID、-15 PLAY_SERVICES_VERSION_OUTDATED、-14 PLAY_STORE_VERSION_OUTDATED、-13/-11/-10 NONCE_INVALID、-12 GOOGLE_SERVER_UNAVAILABLE、-9 CANNOT_BIND_TO_SERVICE、-8 TOO_MANY_REQUESTS、-7 APP_UID_MISMATCH、-6 PLAY_SERVICES_NOT_FOUND、-5 APP_NOT_INSTALLED、-4 PLAY_STORE_ACCOUNT_NOT_FOUND、-3 NETWORK_ERROR、-2 PLAY_STORE_NOT_FOUND、-1 API_NOT_AVAILABLE）。

**重试 / 冷却**：`i13.n` 1 秒窗口内重铸一次并合并（`i13/n.java:59-111`，`i13/p.java:9` 1s）；`i13.bb.F` 可重试判定（`i13/bb.java:128-151`，需 bl 为 AHEAD_OF_TIME/VERIFY_STEP，z 时需 `fs.BH()` 默认 false）；`i13.bb.G` 重投递（:153-172，`fs.BG()` 默认 true）；冷却 `i13.bb.H`：进行中 30s、已完成 2min（`h83/g.java:5-19`）；`TOO_MANY_REQUESTS` 写 `bb.G.C` → 1 分钟冷却（`single\g89_g.java:678`）+ 置 `j06.cw.F`。等待预算 `h83.s`：DEFAULT 8s、HOLDING_CONTROL 3s、SERVER_MAY_REFUSE 15s、IN_BACKGROUND 1min、FOR_A_LATER_TRY 2min、NO_LIMIT；`i13.bc_`：B=10s、C=5s、D=5s、F=15s、G=10s、H=20s。

**降级**：`i13.x.B()` → CLASSIC / STANDARD_ONLY / NONE（`i13/x.java:15-23`）；失败不阻断，只留 `*_mint_error` 串。购买：`j06.dc` 等待超时回退 `j06.dd.C=(null,"timeout")`，退避 [15min,1h,3h]，`claudeai_play_integrity_credit_purchase_max_mints` clamp 1..3 默认 3（`j06/cd.java:11-20`、`j05/ch.java:60`）；协程异常日志 `PlayIntegrityCreditClaimAttester: the mint threw; this purchase's claims get no new token.`

**hcaptcha**：`hcaptcha_token`/`hcaptcha_mint_error` 仅 `d27/b3.java:5,16-17` 出现，构造器固定 null，全包无 mint/赋值/读取 → 恒 null。

**块 3 UNKNOWN**：`h83.d.C` 成功分支 jadx 坏码（:124-128 两支都 NO_TOKEN），按 `h83.b.C:41-45` 推断应为 `p(str2)`；`i11.bg.invokeSuspend`（1498 units）未逐条读；登录串 `str` 真实语义未追到源头；`q45.c.D/H/K` base64 变体细节未展开；`i13.bp.C`（885 units）仅摘录；`f02.km` 字段语义由调用点推断；其他嵌套 ClientAttestation 的 DTO（c82.h、d39.*、d38.*、d16.m、l61.q 等）未逐个定位赋值点；`i13.bp` 常量 `7470168de58f`/`6494c51b6f2e` 语义未确证；遥测事件行号未逐行复核。

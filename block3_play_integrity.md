# Block 3 · Claude Android 1.261225.19 Play Integrity 链路静态逆向

> 样本：`com.anthropic.claude` 1.261225.19（`claude_apk_20261229/xapk/com.anthropic.claude.apk`，7 个 dex）。方法：`jadx_out2/sources` 全量反编译源码 + androguard 字节码核对（jadx 跳过的 `i13.c2.B`、`i13.bp.C`、`f30.dp8.invokeSuspend`、`i13.b3` 等以字节码指令索引为证；索引为方法内 code-unit 序号）。纯静态分析，未运行 APK。

## 0. 结论先行

| # | 问题 | 结论 |
|---|---|---|
| ① | 铸造流程 | **双通道**：Classic（`h83.b` → Play Integrity `IntegrityTokenRequest`，经 `p27.d`/`p27.b`）与 Standard（`h83.d` → `prepareIntegrityToken` 缓存 provider，再 `StandardIntegrityTokenRequest{requestHash}`）。两路云项目号均为 **90637372055**；都先被 `d63.x.D`（release=true，debug=false）闸门拦截，再受 `i12.fs` 远端开关控制（默认 classic+standard 都发）。Standard 只发 **SHA-256(utf8(preimage)) → Kotlin Base64 变体 K** 作为 requestHash，不发原文；三种 preimage：`verify_magic_link/v1:<C>:<B>:<nonce>`、`gplay-credit/v1:<购买 id>`、登录串 **小写化**。Classic 不发哈希，把 nonce 串原样交给 SDK（登录路径小写化；`i13.bb.B` 路径 base64(utf8(str))）。 |
| ② | 上报字段 | `play_integrity_token/mint_error/standard_token/standard_mint_error` 只在 `d11.h`（ClientAttestation，嵌套进 5 个登录请求体与多处 DTO）与 `d27.b3`（PurchaseAttestation 的 classic 两字段）。顶层 `play_integrity_token` 只在 `d11.bv`(VerifyMagicLinkRequest)、`d11.bp`(VerifyGoogleRequest)、`d11.bn`(VerifyGoogleMobileRequest)、`d27.b3`。`d11.bc_`(SendMagicLinkRequest) 只有 `attestation_issued_at/attestation_nonce/client_attestation`。`hcaptcha_*` 仅 `d27.b3:5` 声明，构造器写死 null，全包无赋值点。 |
| ③ | 失败处理 | 错误映射链：SDK `IntegrityServiceException/StandardIntegrityException` → `f55.b2.B9(code)` → `h83.m`（21 个枚举，带 wire 字符串）→ `h83.n(m, detail)`。永久错误 `B()==false` 不重试并清 provider 缓存；瞬时错误（NETWORK/GOOGLE_SERVER_UNAVAILABLE/CLIENT_TRANSIENT/INTERNAL）允许 `i13.n` 1 秒窗口内重铸一次；`TOO_MANY_REQUESTS` 写冷却（`bb.G.C` 1 分钟）并置 `cw.F` 限流标志。失败**不阻断**登录/购买：降级为 `NONE/STANDARD_ONLY` 或 `play_integrity_mint_error=<枚举串>`，`play_integrity_token` 留空。购买侧 `j06.dc` 有超时等待（`j06.dd.C = (null,'timeout')`）+ 15min/1h/3h 退避 + `claudeai_play_integrity_credit_purchase_max_mints`（clamp 1..3，默认 3）。 |
| ④ | hcaptcha | `hcaptcha_token`/`hcaptcha_mint_error` 仅存在于 `d27/b3.java:5`（wire 名）与 `:16-17`（构造器固定 null）。全源码无 mint/赋值/读取点（唯一另一处 hcaptcha 字样是 `i09/bz.java:31` 的域名集合）→ 疑似服务端兼容保留字段，**UNKNOWN**。 |

## 1. 令牌铸造流程

### 1.1 两个通道的实现类

| 通道 | 入口接口 | 实现 | 底层 SDK | 证据 |
|---|---|---|---|---|
| 统一抽象 | `h83.w`（`B(w,str,s,f)` 静态桥 → `((b)w).D(str, s.CH, f)`） | `h83.b`(Classic) / `h83.d`(Standard) | — | `h83/w.java:4-7`；`h70/c.java:205,226` DI 注册 |
| **Classic** | `h83.b.D(str, timeoutMs, cont)` → `C(j, fn, bVar, cl)` | `h83.b`（字段 `B=p27.b`, `C=d63.x`） | `p27.d.B().C(90637372055L).D(nonce).B()` = `IntegrityManager.requestIntegrityToken(IntegrityTokenRequest{nonce, cloudProjectNumber})` | `h83/b.java:21-67`；`:33` 云项目号；`p27/c5.java` `IntegrityTokenRequest{nonce,cloudProjectNumber}` |
| **Standard** | `h83.d.C(requestHashPreimage, cont)`；`h83.d.B()` 预热 | `h83.d`（字段 `B=q31.p`, `C=d63.x`, `F=volatile o93.m` provider 缓存, `H=q32.r` 最近 5 个 prepare 任务） | `((p27.g)B.getValue()).B(p27.g.b.D().C(90637372055L).B())`（`prepareIntegrityToken(PrepareIntegrityTokenRequest{cloudProjectNumber, webViewRequestMode=0})`）；provider `B(StandardIntegrityTokenRequest{requestHash, verdictOptOut=∅})` | `h83/d.java:28-51`（`:46` 云项目号）；`:60-177`；`p27/g.java`、`p27/c6.java`、`p27/c8.java`、`p27/c9.java`、`p27/cc.java`；`p33/v.java`（verdictOptOut 默认空集） |

SDK 细节：Classic 绑定 Play Store 服务 `com.google.android.play.core.integrityservice.BIND_INTEGRITY_SERVICE` / `setPackage("com.android.vending")`（`p27/b2.java`），Play Store 版本门槛 `82380000`，SDK 版本字串 `1.6.0`（`p27/b1.java`）；Standard 走 Express 通道 `p27/bt.java`（`requestExpressIntegrityToken` / `warmUpIntegrityToken`，bundle 带 `webview.request.mode`、`request.verdict.opt.out`）。错误码文本表 `p28/c.java`。

### 1.2 触发入口与 requestHash 前像

| 场景 | 发起链 | preimage / nonce | 变换 | 证据 |
|---|---|---|---|---|
| **verify_magic_link（Standard）** | `i13.c2.B` 字节码 ins129-142/155-163：`v8=i09.c1.B7(g95.b)`（16 随机字节 base64url）→ `new i08.b0(d11.bt, v8, 16)` → `i13.v.B(lambda)` → `bs` 跑 `f30.dp8 case19` → `i11.bg` → `h83.d.C` | `br`: `"verify_magic_link/v1:"+br.C+":"+br.B+":"+v8`；`bs`: `"verify_magic_link/v1:"+bs.C+":"+bs.B+":"+v8`（`d11.br` B=code,C=email_address；`d11.bs` B=nonce,C=encoded_email_address） | `sha256(utf8)` → `q45.c.D(q45.c.K, digest, 0, 6)` | `i08/b0.java:191-204`；`g40/h.java:12-16`；`h83/d.java:107-111`；`d11/br.java:7-16`；`d11/bs.java:4-12`；字节码 `c2_B.txt` ins129-163 |
| **登录（Standard）** | `i13.b4.D()` `:463` 提交 `dp8(..., lowerCase, 20)` → `f30.dp8` case20（字节码 ins440-495：先写 `h83.d.F` 缓存，再 `g84.c.BZ(i11.bg(this, hash, 4))`） | `this.G.toLowerCase(Locale.ROOT)`（重试分支 `:210` `bqVar.MB()`，`:212` 小写） | 同上 sha256 → base64(K) | `i13/b4.java:421-468`（`:461-463`）；`dp8.txt` ins 467-524 |
| **购买额度 attestation（gplay-credit，Standard）** | `f93.h` 默认分支 `:87` `w.B(wVar, str, h83.s.CN(2min), this)` → `h83.b.D`/`h83.d` 同一 `h83.w.B` 桥 | `"gplay-credit/v1:"+((String)this.CQ)`（购买/claim id） | 同上 | `f93/h.java:83,87` |
| **登录（Classic，状态机路径）** | `i13.bb.K(str,bl,c1)` `:249` 起 `g89.g case7` → `single/g89_g.java:665` `lowerCase2=str.toLowerCase(ROOT)`，`:670` `h83.w.B(wVar, lowerCase2, h83.s.CP=NO_LIMIT, this)` → `h83.b.D(lowerCase2,…)` → `p27…D(nonce)` | 小写化后的串**原样**当 nonce | 无哈希 | `i13/bb.java:234-249`；`single/g89_g.java:657-691`；`h83/b.java:33` |
| **发信校验（Classic 直调 `bb.B`）** | `i12.lj.java:27 case2` → `i13.bb.B(str,lj)` `:36-52`；预算 `h83.s.CL`(SERVER_MAY_REFUSE 15s) | `q45.c.D(q45.c.H, q58.b5.C3(str), 0, 6)` = base64(H, utf8(str)) | 作为 nonce 原样 | `i13/bb.java:40-45` |

### 1.3 闸门：AppBuildConfig 与远端开关

- **构建开关** `d63.x`：`B="com.anthropic.claude"`、`C=true`、`D = !b5.C5("com.anthropic.claude", ".debug", false)`（`d63/x.java:7-9`）。`D==false` 时：
  - `i13.bb.K:216-228`：打日志 `Skipping integrity token request: AppBuildConfig.requestsPlayIntegrity is false.`（`:220`），状态机写入 `c0(str, h83.n(UNSUPPORTED_BUILD), blVar, null)`（`:222`），返回 true（相当于“已完成、无令牌”）。
  - `h83.b.C:30-31` 与 `h83.d.C:99-100`：再各自兜底返回 `h83.n(UNSUPPORTED_BUILD)`。
- **远端开关** `i12.fs`（`g43.r` 子类；`g43.q.B(v, flag)` 取值，`i12/fs.java:56-77`）：

| 字段(行) | key | 默认 | 消费点 |
|---|---|---|---|
| B0 (`fs.java:62`) getter `BK()` `:136/148` | `android_sign_in_send_standard` | true | `i13/b4.java:429` 是否发 Standard |
| B1 (`:63`) `M()` | `android_sign_in_send_classic` | true | `i13/b4.java:434` 是否发 Classic（standard 关时强制 classic） |
| B2 (`:64`) `BL()` | `android_sign_in_standard_over_credential` | true | `i13/b4.java:458`：true 只预热 `h83.d.B()`（`h58/kd` case16），false 立刻铸造（`dp8` case20） |
| B3 (`:65`) `S()` | `android_sign_in_email_standard` | true | `i13/v.java:26` verify_magic_link 的 Standard 门控 |
| B4 (`:66`) `BH()` | `android_sign_in_play_retry_after_other` | false | `i13/bb.java` `F(c0,z)`:128-151 其它错误后是否重铸 |
| B5 (`:67`) `BG()` | `android_sign_in_resubmit_asks_play` | true | `i13/bb.java` `G(str)`:153-172 与 `c2.B` ins112-119 重投递是否重铸 |
| B6 (`:68`) `B6()` | `android_sign_in_email_send_asks_play` | true | `i13.bp.C` ins94-96 |
| B7 (`:69`) `B7()` | `android_sign_in_email_send_longer_wait` | false | `i13.bp.C` ins330 |
| B8 (`:70`) `B8()` | `android_sign_in_email_standard_stands_in` | false | `i13.bp.C` ins244 |
| B9 (`:71`) `B9()`→`BC` | `android_after_sign_in_play_report` | true（映射 `i13.f.class`） | 登录后上报（`i13.f`，wire 名含 `AfterSignInReportConfig`） |
| X (`:60`) | `claudeai_google_sign_in_credential_attestation` | true（String） | Google 凭证 attestation |

- **前台标志**（不是远端开关）：`((i13.g)bb.H).D.CV.getValue()`（`i13/bb.java:232`）来自 `g51.d.CV`：`MutableStateFlow`，初值 false（`g51/d.java:54`），`onPause` 置 false（`:83`），`onResume` 置 true（`:88`）。写入 `bz.KB` 与最终 `bk.G`（is_in_foreground 遥测字段）。

### 1.4 状态机（`i13.bb` / `g89.g` / `i13.b4`）

- `i13.bb` 字段：`B=d63.x, C=h83.w, D=g84.c, F=g43.v, G=bj(冷却), H=i13.g, J=c71.x, K=scope, L=d1(StateFlow), M=Job, N=Long(上次重铸), P=c0`（`i13/bb.java:12-23`）。
- `K(str, bl, c1)`（`:214-251`）：写 `bz(str, bl, jG=now, jB=now, bool=前台, KC=job)`；`G()` 返回本次动作 id；取消上一个 Job（`:245-248`）后启动 `g89.g case7`（`:249`）。
- `g89.g case7`（`single/g89_g.java:657-691`）：取 token → `TOO_MANY_REQUESTS` 则 `bb.G.C=now`（`:678`）→ 组 `bk(j, j82, now-j, bool, 前台, KC)` → `L.P(bz, new c0(str, q, bl, bk, false))`（`:689`）→ `bk.D >= bc_.G(10s)` 时发遥测 `c71.l.J(J, new p2(...))`（`:690`）。
- 超时：`i13.bb.M(str,c1,b8,fn,cb)`:285-369，取 `bc_.B=10s` 截止，超时构造 `b8(c1, bl, b8.F(), TOKEN=TIMEOUT)`。
- 状态类：`i13.c0`(结果, `B33` = 标已用 KB=true)、`i13.bz`(进行中)、`i13.bk`(耗时/是否已发/是否前台/错误细节)、`i13.b8`(等待姿态)；`i13.bl` 枚举 `AHEAD_OF_TIME(0)/VERIFY_STEP(1)/EXTRA_REQUEST(2)/AFTER_FAILURE(3)`（`i13/bl.java:14-21`）。`bc_.H(bl)` 只对 ordinal 0/1 返回 true（`i13/bc_.java:23-26`）。

## 2. 上报字段与请求体

### 2.1 DTO 一览（wire 顺序 == 字段声明顺序；已逐类核对）

| DTO | wire 类型串（节选） | 相关字段 | 证据 |
|---|---|---|---|
| `d11.h` ClientAttestation | `...ClientAttestation\nplay_integrity_token\nplay_integrity_mint_error\nplay_integrity_standard_token\nplay_integrity_standard_mint_error\ncn?Tn?Tn?Tn?T` | `B=play_integrity_token`(classic), `C=play_integrity_mint_error`, `D=play_integrity_standard_token`, `F=play_integrity_standard_mint_error` | `d11/h.java:7-11,13-27` |
| `d11.bv` VerifyMagicLinkRequest | `...\ncredentials\nsource\nplay_integrity_token\nclient_attestation\nattestation_nonce\nkept_accounts\n...` | `B=credentials(d11.bt)`, `D=play_integrity_token`(classic 令牌), `F=client_attestation(d11.h)`, `G=attestation_nonce` | `d11/bv.java:8-23` |
| `d11.bp` VerifyGoogleRequest | `...\ncode\nredirect_uri\nplay_integrity_token\nclient_attestation\nsource\ncode_verifier\nkept_accounts\n...` | `D=play_integrity_token`, `F=client_attestation` | `d11/bp.java:9-26` |
| `d11.bn` VerifyGoogleMobileRequest | `...\ntoken\njoin_token\nlogin_token\nplay_integrity_token\nclient_attestation\nsource\nkept_accounts\n...` | `F=play_integrity_token`, `G=client_attestation` | `d11/bn.java:9-26` |
| `d11.bc_` SendMagicLinkRequest | `...\nemail_address\nutc_offset\nsource\nclient\nlogin_intent\nattestation_issued_at\nattestation_nonce\nclient_attestation\n...` | `H=attestation_issued_at(Long)`, `J=attestation_nonce`, `K=client_attestation(d11.h)`（**无**顶层 play_integrity_token） | `d11/bc_.java:9-28,30-47` |
| `d27.b3` PurchaseAttestation | `...\nplay_integrity_token\nplay_integrity_mint_error\nhcaptcha_token\nhcaptcha_mint_error\ncn?Tn?Tn?Tn?T` | `B=play_integrity_token`, `C=play_integrity_mint_error`, `D/F=hcaptcha_*`（恒 null） | `d27/b3.java:5-18` |

### 2.2 字段如何被填充 / 调用点

| 字段 | 填充逻辑 | 证据 |
|---|---|---|
| ClientAttestation classic `B/C` | `i13.bh.B(h83.q)`：`p`→`new d11.h(token,null,14)`；`n`→`new d11.h(null, err.CH, 13)`。初始值 `bh.B = new d11.h(null,"not_minted",13)` | `i13/bh.java:5-9` |
| ClientAttestation standard `D/F` | `i13.bh.C(h, q)`：`q==null` 原样；`p`→`B33(h, token, null, 11)`（mask 11 = 位4清零、位8保留 → 只写 `D`）；`n`→`B33(h, null, err.CH, 7)`（位4保留、位8清零 → 只写 `F`） | `i13/bh.java:11-16`；`d11/h.java:17-27` |
| `d11.bv`（verify_magic_link） | `i13.c2.B` 末尾 `new i13.x(bw, v4, new i13.w(v8, bv))`（字节码 ins 180-210）→ `i13.x.C(bt)` 组装：`str2`=classic token；`hVarC=bh.C(bh.B(classic_q), standard_q)`；顶层 `play_integrity_token` = classic 成功时的 `this.C`（= `e75.bb.D()` = `verify_attestation_nonce`）否则 standard 存在时 `w.B`（= `i09.c1.B7` 随机 nonce）否则 null；`attestation_nonce` 同值 | `i13/x.java:25-48`；`c2_B.txt` ins168-210 |
| `d11.bp` / `d11.bn` | `i13.b5.B(d11.bq req, f02.km km, h83.q q)`: `hVarC=bh.C(km.CJ, q)`（q==null 沿用旧 attestation），`B33(req, km.CH, hVarC, null, 103/115)` → 顶层 `play_integrity_token = km.CH`（字节码 `d50.d8.M` ins236-239 证明 `km.CH = h83.p.B` classic 令牌），`client_attestation=hVarC`。调用点 `i13.b4.C [25]`、`i13.b4.B [289]`（字节码 xref） | `i13/b5.java:20-42`；xref `Li13/b5;->B(` |
| `d11.bc_`（send_magic_link） | `i13.bp.C` 字节码 ins101-108：`d11.bc_.B33(bc_, Long(now), i09.c1.B7(H), d11.h, mask)`；另一处 `i12/m9.java:46` `B33(bc_, null, null, null, 247)`（保留旧值重发） | `i13/bp.java`（C 字节码 ins101-108）；`i12/m9.java:46` |
| `d27.b3`（购买） | `j06.dd.C = new d27.b3(null, "timeout", 13)` 默认；`l51.h.M` 成功 `new d27.b3(token, null, 14)` / 失败 `new d27.b3(null, err.CH, 13)`；`f93.h` 成功 `new b3(((h83.p)qVar).B, null, 14)`（`:104`），失败 `new b3(null, dd.D(qVar), 13)`（`:...`）；通过 `j06.dc.J.replace(id, cn, result)` 回填 map，`d38.l`/`d38.bf`/`k30.bs:921`/`l51.bw:88,135`/`j05.bl:2370,2380` 消费 | `j06/dd.java`；`l51/h.java`；`f93/h.java:104-128`；`k30/bs.java:921` |
| `hcaptcha_*` | 无任何生产点：`d27.b3` 构造器 `this.D=null; this.F=null` | `d27/b3.java:16-17` |

### 2.3 嵌套 ClientAttestation 的其他 DTO（未逐一验证赋值点）

grep `client_attestation` 命中：`c82.h`(AgeSignalRequest)、`d11.bv/bp/bn/bc_/b3/b`、`d39.v/l/h`、`d38.l/bf`、`d02.g`、`d27.c/b4/b3`、`d16.m`、`d11.bt`、`l61.q`；grep `d11.h` 命中 13 文件 34 处（`d16/m`、`d39/v,l,h`、`k10/d`、`l61/q` 等）。这些类的字段名与 wire 串同源，属其他请求体的嵌套位置，本块未逐个追溯其填充者（见 UNKNOWN）。

## 3. 失败处理与降级

### 3.1 错误分类

- `h83.m`（`h83/m.java:5-25`）：21 个枚举，wire 字符串：`unsupported_build, timeout, no_token, api_not_available, play_store_not_found, network_error, play_store_account_not_found, app_not_installed, play_services_not_found, app_uid_mismatch, too_many_requests, cannot_bind_to_service, nonce_invalid, google_server_unavailable, play_store_version_outdated, play_services_version_outdated, cloud_project_number_invalid, client_transient_error, internal_error, play_store_app_connection_lost, other`。
- `m.B()`（`:33-56`）：**永久=false**（不重试）：UNSUPPORTED_BUILD、API_NOT_AVAILABLE、PLAY_STORE_NOT_FOUND、PLAY_STORE_ACCOUNT_NOT_FOUND、APP_NOT_INSTALLED、PLAY_SERVICES_NOT_FOUND、APP_UID_MISMATCH、NONCE_INVALID、PLAY_STORE_VERSION_OUTDATED、PLAY_SERVICES_VERSION_OUTDATED、CLOUD_PROJECT_NUMBER_INVALID；其余 =true。
- `m.F()`（`:62-65`）：仅 ordinal ∈ {5 NETWORK_ERROR, 13 GOOGLE_SERVER_UNAVAILABLE, 17 CLIENT_TRANSIENT_ERROR, 18 INTERNAL_ERROR} 为 true（`i13.bc_.J` 同集合，`i13/bc_.java:28-31`）。
- SDK 异常 → `h83.m`：`f55/b2.java:663-674` `BM(Throwable)`：`IntegrityServiceException.D()` 或 `StandardIntegrityException.D()` → `B9(code)`（`:429-470` 映射：-100 INTERNAL_ERROR，-18/-17 CLIENT_TRANSIENT，-16 CLOUD_PROJECT_NUMBER_INVALID，-15 PLAY_SERVICES_VERSION_OUTDATED，-14 PLAY_STORE_VERSION_OUTDATED，-13/-11/-10 NONCE_INVALID，-12 GOOGLE_SERVER_UNAVAILABLE，-9 CANNOT_BIND_TO_SERVICE，-8 TOO_MANY_REQUESTS，-7 APP_UID_MISMATCH，-6 PLAY_SERVICES_NOT_FOUND，-5 APP_NOT_INSTALLED，-4 PLAY_STORE_ACCOUNT_NOT_FOUND，-3 NETWORK_ERROR，-2 PLAY_STORE_NOT_FOUND，-1 API_NOT_AVAILABLE）；`RemoteException` → PLAY_STORE_APP_CONNECTION_LOST；其它返回 null。
- 详情附属：`h83.l` 两种实现 `h83.j(int code, boolean remediable)`（SDK 异常，`f55/w.java:756-765`）与 `h83.k(String className)`（非 SDK 异常，`f55/w.java:762`）；`h83.n(m K6, l K7)`（`h83/n.java:4-10`）。`h83.p(String B)` 成功令牌，`PM()` 取串，`toString="Minted"`（`h83/p.java`）。

### 3.2 Classic 路径（`h83.b`）

- `h83.b.C`：`d63.x.D==false` → `n(UNSUPPORTED_BUILD)`（`:30-31`）；空串 → `n(NO_TOKEN)`（`:42-45`）；`CancellationException` → `TimeoutCancellationException` 则 `n(TIMEOUT)` 否则 `n(OTHER, BQ(e))`（`:46-48`）；其它 `Throwable` → 日志 `Play Integrity request failed: <SimpleName>`（`:53`）→ `b2.BM(th)` 映射：null 时先 `function1.invoke(th)`（让调用方记录）并保留 `OTHER`，否则用映射值（`:55-61`）。

### 3.3 Standard 路径（`h83.d`）

- provider 缓存 `F`：`B()` 同步取/建，仅当缓存的 `o93.m` 处于 `T() && !V()` 时复用（`h83/d.java:28-37`），否则新建（最多保留 5 个历史任务，`:38-48`）。
- `C(str, cl)`：`C.D==false` → UNSUPPORTED_BUILD（`:99-100`）；`q45.c.K` 编码 sha256(utf8(str)) 作为 requestHash（`:107-111`）；1 分钟超时（`:112-117`）；失败后缓存清理（`:153-173`）：`n` 且 `!m.B()`（永久）且非 `PLAY_STORE_APP_CONNECTION_LOST` → 清 `F`；或上次 provider 与本次不同 → 清 `F`；每轮记录 `G` 为本次 provider（成功时）：下次若 `G` 变了也清。
- jadx 在 `:124-128` 把成功分支反编译成两个 `n(NO_TOKEN)`（坏码），与同结构 `h83.b.C:41-45` 对照推断为 `str2` 非空 → `p(str2)`，空 → `NO_TOKEN`；标为未还原分支（见 UNKNOWN）。

### 3.4 登录状态机的重试 / 抑制 / 冷却

| 机制 | 规则 | 证据 |
|---|---|---|
| `i13.n` 主重铸（1s 窗口） | 若上次结果是 `h83.n` 且 `m.F()`（瞬时）且 `now + bv.D() < 1s`（`i13.p.B = 1s`，`i13/p.java:9`）且 `!bj.B()`（不在冷却）→ 再用 `i13.m`（case0 `((h83.b)wVar).D(str, j, this)`）重铸一次并**合并**：新 `bv(q, token, D_old + D_new, m)` | `i13/n.java:59-111`；`i13/m.java:40-48`；`i13/p.java`；`i13/bv.java` |
| `i13.bb.F(c0, z)` 可重试判定 | 仅 `c0` 结果为 `n`；`bc_.H(c0.C7())` 要求动作是 AHEAD_OF_TIME/VERIFY_STEP；`!err.B()` 或 z 时 `bc_.J`（瞬时）→ 可重试；z 时还需 `fs.BH()`（`android_sign_in_play_retry_after_other`，默认 false） | `i13/bb.java:128-151`；`i13/bc_.java:23-31` |
| `i13.bb.G(str)` 重投递判定 | 当前状态是 `c0` 且 `c0.RZ(str)`：无重试资格时 `!err.B() && bb.P != c0` 或 `!fs.BG()`(默认 true → 该 `!fs.BG()` 分支为 false) → 决定是否重铸 | `i13/bb.java:153-172` |
| `i13.bb.H(str)` 冷却 | 当前状态 `bz`（进行中）→ `h83.g.B()`=30 秒；`c0`（已完成）→ `h83.g.C()`=2 分钟（`h83.s.CN.CH` FOR_A_LATER_TRY）；`c0` 结果已是 `h83.p` 且未使用时的跳过冷却分支在 jadx `:186-193` 被吞（按字节码摘要，未逐指令复核，标 UNKNOWN）。条件 `c1Var.RZ(str) && now - c1.JV() < 冷却` 才返回，否则 `K(str, bl.CH, null)`。 | `i13/bb.java:174-203`；`h83/g.java:5-19` |
| 冷却(`bj`) | `C`(上次写入时间) 与现在差 < 1 分钟即视为冷却中 | `i13/bj.java:8-20`；`i13/bb.java:232`（`g89.g` `:678` 写 `bb.G.C` 于 TOO_MANY_REQUESTS） |
| `J(str, str2)` 标已用 | `c0.RZ(str)` 且结果等于该 token → `L.P(c0, c0.B33(c0))` | `i13/bb.java:205-212` |

### 3.5 等待预算（`h83.s`，毫秒由 `CH` 存）

`DEFAULT=8s, HOLDING_CONTROL=3s, SERVER_MAY_REFUSE=15s, IN_BACKGROUND=1min, FOR_A_LATER_TRY=2min, NO_LIMIT=Long.MAX_VALUE`（`h83/s.java:24-40`）。`i13.bc_` 常量：`B=10s, C=5s, D=5s, F=15s, G=10s, H=20s`（`i13/bc_.java:12-21`）。实际使用：`bb.K` 的 classic 任务走 `g89.g` 的 `h83.s.CP`(NO_LIMIT)（`single/g89_g.java:667`）；`bb.B` 用 `SERVER_MAY_REFUSE`（`i13/bb.java:41`）；`i13.b4` 总预算 `b5.B=10s`、`b5.C=4.5min`（`i13/b5.java:15-16`）；`i13.bp.B` 用 `bm(str, clock/1000, …)` 与 `h83.f`（`i13/bp.java:22-33`）；`h83.g.B()`=30s、`h83.g.C()`=2min（`h83/g.java:5-19`：`B()→C(30s)`、`C()→B=s.CN.CH`）。

### 3.6 降级表现（对服务端可见）

- **不发 / 无令牌**：`i13.x.B()` 返回 `d11.bf`：classic 成功 → `CLASSIC`；否则 standard 成功 → `STANDARD_ONLY`；否则 `NONE`（`i13/x.java:15-23`）。`d11.bv` 顶层 `play_integrity_token` 为 null，`client_attestation` 仍带 `play_integrity_mint_error` / `play_integrity_standard_mint_error` 字符串（`i13/x.java:25-48`；`i13/bh.java:7-16`）。
- **购买**：`d27.b3` 失败为 `(null, 错误串)`；`dd.D(q)` 把 `h83.q` 映射为遥测串（成功 `"minted"`，失败 `((h83.n)q).K6.CH`，null → `"other"`），`j06.dd.C=(null,"timeout")` 为默认超时体（`j06/dd.java`）。
- **购买限流/退避**（`j06.dc` + `j06.cw`）：`cw.B(now, xVar, z)`：`F`（too_many 标志）→ 直接 false；若 `z && D`（上轮 TOO_MANY 且 `keepsAskingPlay`）→ 可继续；否则 `now - lastTime < 退避` → false；`xVar.get()` false → false；否则 `C++`, `lastTime=now` → true。退避阶梯 `j06.dd.B = [15min, 1h, 3h]`，`C=attempts`。`dc.D(cr)`：`cr.B() && cd.B()>1` 才尝试提前放行；`dc.F(i)`：`i < cd.B()` 则 true。`cd.B()` = `clamp((int)flag, 1, 3)`，默认 3（`j06/cd.java:11-20`；flag = `j05/ch.java:60` `claudeai_play_integrity_credit_purchase_max_mints`，getter `j05/ch.B7()` `:110`，`g43.q.G` 读）。`i42/dh.java:12,16` 暴露 `asksPlayAfterRefusal`→`ch.W`、`keepsAskingPlay`→`ch.X`（均默认 true，`j05/ch.java:61-62`）。
- **购买协程异常兜底**：`f93.h` catch 分支（`:75,:93`）日志 `PlayIntegrityCreditClaimAttester: the mint threw; this purchase's claims get no new token.`；记录结果失败日志 `:153`；遥测 `c73.gv(...)`（`:137-148`）把 TIMEOUT/UNSUPPORTED_BUILD 的 `mint_ms` 置 null，含 `is_live`、`waited` 等；成功且 `CN.CP.get()==0` 时 `((dc)C).H.B.C(Unit)`（`:155`）。`TOO_MANY_REQUESTS` 时 `((dc)C).K.F = true`（`:...`，cw 的 `F`）。
- **购买等待**：`j06.dc.B(cn, z, cont)`：剩余时间 `jB = cn.B() - clock`；`!z && jB<=0` 时查 map，无/无结果 → `cn.F()`（默认 timeout 体）；否则 `cn.D().incrementAndGet()` 后 delay 至超时；超时后 map 查无结果则 `decrementAndGet()` 再 `cn.F()`；`CancellationException` 时回退计数并在为 0 且 map 有 ct 时 `H.B.C(Unit)`（`j06/dc.java:27-68`）。

## 4. hcaptcha 同传点

- `d27/b3.java:5` wire 串含 `hcaptcha_token`、`hcaptcha_mint_error`；构造器 `:16-17` 把 `D`、`F` 写死 `null`，类内无其它赋值方法。
- 全包搜索 `hcaptcha`：仅 `d27/b3.java:5` 与 `i09/bz.java:31`（`recaptcha.net/hcaptcha.com/challenges.cloudflare.com` 域名集合 `N`，与本链路无关）。
- 结论：购买凭证 `PurchaseAttestation` 预留 `hcaptcha_*` 字段，但当前版本客户端**没有** mint、没有赋值、没有读取 → 恒为 null（UNKNOWN 是否有其它生成态经反射/字节码注入写入，静态未见）。

## 5. 证据来源文件

- 全量源码：`claude_apk_20261229/jadx_out2/sources/`（`i13/*`, `h83/*`, `g89/g.java`, `i12/*`, `j05/*`, `j06/*`, `l51/*`, `f93/h.java`, `d11/*`, `d27/b3.java`, `p27/*`, `f55/*`, `f30/dp8.java`, `d63/x.java`, `g51/d.java`）。
- 字节码导出来源：`parts/scratch_blk3/c2_B.txt`（`i13.c2.B` 215 条指令）、`parts/scratch_blk3/bpC.txt`（`i13.bp.C` 450 条）、`parts/scratch_blk3/dp8.txt`（`f30.dp8.invokeSuspend` 1007 条）、`parts/scratch_blk3/d8M.txt`（`d50.d8.M` 247 条）；工具 `dump_cls.py`（androguard 4.1.4）与 `xref.py`（按指令串 xref）。
- `single/g89_g.java`、`single/i13_bb.java`（既有 partial 反编译，只读引用未改）。

## 6. UNKNOWN / 未还原

1. `h83.d.C` 成功分支在 jadx 中坏码（`h83/d.java:124-128` 两个分支都 `n(NO_TOKEN)`）；按 `h83.b.C:41-45` 推断应为 `p(str2)`，未用字节码逐指令确认。
2. `i11.bg.invokeSuspend`（1498 units，含 `f30.dp8` case19/20 之后的 Standard 铸造细节）未逐条读；仅确认 `dp8` ins467-524 写 `h83.d.F` 缓存并 `g84.c.BZ(i11.bg(this, hash, 4/2), cont)`。`i11.bg` 内部确调用 `h83.d` 属推断。
3. 登录串 `str`（`i13.b4.G` / `bb.K` 的 `str`）的具体语义（邮箱、session id…）未追到源头；只确认 Standard 前像为 `toLowerCase(Locale.ROOT)`，`bb.B` 直调前像为 base64(H, utf8(str))。
4. `q45.c.D/H/K`（Kotlin Base64 变体）与 `q58.g.T` 的编码细节（URL-safe 与否、padding、alphabet）未展开反编译验证；只确认输入是 sha256 摘要或 utf8 字节。
5. `i13.bp.C` 885 units 仅按指令索引摘录（ins1-110 的 `d11.bc_.B33`、`d11.bs` 合并、`fs.B6/B7/B8` 门控、`Ld42/fg;->Q(...)` 等待），完整分支与 `d11.bc_.B33` 传入 mask 的确切位未逐条核对。
6. `i13.b4.F(e04.bf)` / `i13.n` / `i13.m` 的 `i11.bg` 桥接细节部分为 jadx skipped；`f02.km` 是 R8 合并类（同名多义），本报告中 `km.CH=classic token 串, km.CJ=d11.h` 系由 `i13/b5.java:23-41` 与 `d50.d8.M` 字节码 ins 205-243 推断。
7. `d11.h` 被嵌套的其余 DTO（`c82.h`, `d39.*`, `d38.*`, `d02.g`, `d27.c/b4`, `d16.m`, `l61.q` 等）未逐个定位其 ClientAttestation 的赋值/构造点。
8. `hcaptcha_*` 无任何生成点（见 §4）。
9. `i13.bp` 字段 `C=d42.fg` 的两种构造参数（`g99.j(...,'7470168de58f',...)` / `'6494c51b6f2e'`）是什么常量（疑似某种开关/配置 id）未确证。
10. 遥测事件名（`c73.p0` 的 `claudeai.login.attestation.reported_after_sign_in`、`c73.p1` 的 `standard_play_error_code`、`c73.p3` 的 `claudeai.login.attestation.standard_late_answer` / `claudeai.iap.play_purchase.attestation.resolved`）来自先前阅读记录，本文件未逐行复核其类行号；`i13.b3` 发 `c73.p3(...)` 已由 `i13/b3.java` 协程体确认（非行号）。

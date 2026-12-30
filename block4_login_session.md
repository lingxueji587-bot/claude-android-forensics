# Block 4 — Claude Android 1.261225.19 登录/会话链路静态逆向

> 样本：`com.anthropic.claude` 1.261225.19（APK `D:/炒股复刻/claude_apk_20261229/xapk/com.anthropic.claude.apk`）  
> 源码基线：全量 jadx 产出 `jadx_out2/sources/`；单类补解产物 `parts/scratch_blk4/`；未改 `single/` 与 `REPORT.md`。全部为静态结论，未联网、未运行 APK。

## 0. 结论先行

1. **d77 包里 30 个被 jadx 跳过的类中，只有 `d77.st`（trusted_devices 列表/注册 POST）落在登录/会话/再认证链路上**；其余 29 个经源码 grep + 单类补解（16 个）确认是 Compose/WebView/协程状态机，不涉及 auth 字符串（关键字 0 命中）。
2. 登录是三步：`auth/send_magic_link` → `auth/verify_magic_link`（或 `auth/verify_google` / `auth/verify_google_mobile`）→（可选）MFA/SMS → `d11.c3` 返回即建会话。**请求体每个 DTO 都带 `client_attestation`（`play_integrity_token` + `play_integrity_mint_error` + `play_integrity_standard_token` + `play_integrity_standard_mint_error`）**，验证请求另带 `play_integrity_token` 顶层字段、`attestation_nonce`、`kept_accounts`。
3. 会话以 Cookie `sessionKey` 落地，由持久化 cookie jar 写入 SharedPreferences 文件 `user_cookies_login` / `user_cookies_<acct>` / `user_cookies___<host>__<acct>` / `user_cookies_login__<host>`；同 jar 另存 `__Host-ant_trusted_device`、`sessionKeyV2/V3/LC/V3LC`。
4. 再认证三条入口：`auth/trusted_devices/{device_id}/rotate_reattest`（j60.cv:37）、`auth/session_reattest/device_key`（j60.cw:1783,1790）+ 其 `/challenge`（j44.f8）与 `auth/session_reattest/webauthn/challenge`（j43.h6:161）、设备检查 `organizations/{organization}/device_check_token`（h47.b4:124）+ `device_check_required`/`device_check_unavailable` 语义串。
5. 最大缺口：`c14.b4.B1`（1504 units，jadx skipped）是登录成功后的统一收尾协程，**其后处理顺序与落盘副作用未逐指令核对**；见 §5 UNKNOWN。

## 1. d77 包清单与登录相关性分类（任务前置步骤）

`jadx_out2/sources/d77/` 共 489 个 `.java`。含 `Method dump skipped` 的 30 个文件 / 63 个方法。

| d77 类 | jadx skipped | 登录/会话/再认证相关？ | 证据 |
|---|---|---|---|
| **st** | 是（单类已解 `single/d77_st.java`） | **是** | `d77/st.java:251` `new i63.q(i63.bk.CJ, "auth/trusted_devices")`；`:75` `"trusted_device_invalid_key"` |
| sv, sx, qd, q8, t, ql, w2 | 是 | 否（语音/麦 WebView UI、轮询回调、artifact 面板、Compose 状态机、ViewModel） | 单类补解 `scratch_blk4/d77_{sv,sx,qd,q8,t,ql,w2}.java`；鉴权关键字 grep 0 命中 |
| s2, s1, ss, sq, sp, sr, sd, pf | 是 | 否（R8 合并的 Compose lambda / Function1 / 协程壳） | 单类补解 `scratch_blk4/d77_*.java`；`s2.D/F` 参数为 `l14.b3`/`d75.bn`/`WebView`，无 `auth/` |
| gp, hs, hw, jv, ml, lx, lw, lp, ln, vh, lr, rb, v0, vf | 是 | 否（仅源码 grep 判定） | grep `reattest|attest|device_check|trusted_device|sign_in|session_key|play_integrity|verify_magic|send_magic|auth/|Login|logout` → 0 命中 |

判定方法：对完整类列表逐个 `tools.grep`（ripgrep）源码；对 scratch 已有单类产物读类头/方法签名。关键词 0 命中只说明源码层无 auth 字面量，未补解的 14 个类未做字节码级检查（记入 UNKNOWN-6）。

## 2. ① 登录请求体字段与 endpoint 列表

### 2.1 登录请求/响应 DTO（JSON 字段名取自各类静态字段 `String a`，用于 b68/b 序列化器）

| DTO（类:行） | 用途 | JSON 字段 / 对应字段 |
|---|---|---|
| `d11.bc_` (`d11/bc_.java:8-9`) | SendMagicLinkRequest | `email_address`(B) `utc_offset`(C,int) `source`(F,默认 `"android"`) `client`(D,默认 `"claude"`) `login_intent`(G) `attestation_issued_at`(H,Long) `attestation_nonce`(J) `client_attestation`(K,`d11.h`) |
| `d11.bd` | SendMagicLinkResponse | `fallback_code_configuration` `sent` `sso_url` `magic_link_intent_available` `verify_attestation_nonce` `verify_attestation_challenge` `link_expires_in_seconds` |
| `d11.bv` (`d11/bv.java:8-9`) | VerifyMagicLinkRequest | `credentials`(B,`d11.bt`) `source`(C,`"claude"`) `play_integrity_token`(D) `client_attestation`(F,`d11.h`) `attestation_nonce`(G) `kept_accounts`(H,List) |
| `d11.bp` (`d11/bp.java:8-9`) | VerifyGoogleRequest | `code` `redirect_uri` `play_integrity_token` `client_attestation` `source` `code_verifier` `kept_accounts` |
| `d11.bn` (`d11/bn.java:8-9`) | VerifyGoogleMobileRequest | `token` `join_token` `login_token` `play_integrity_token` `client_attestation` `source` `kept_accounts` |
| `d11.c3` | VerifyResponse | `success` `account` `sso_url` `sso_state` `sso_return` `state` `created` `account_banned` `sso_required` |
| `d11.bz` | SecondFactorRequired | `second_factor_required` `pending_login_token` `methods` `code_length` `max_sends` `first_time_upgrade` |
| `d11.b3` | MfaChallengeSendRequest | `pending_login_token` `source` `client_attestation` |
| `d11.b` (AfterSignInReport) | 登录后上报 | `client_attestation` `attestation_issued_at`；`a()` 返回 `"claude"` |
| `d11.bt` / `d11.br` / `d11.bs` | Credentials 两型 | `br`=`{code, email_address}`（点链 code 型）；`bs`=`{nonce, encoded_email_address}`；归并证据 `i08/b0.java:197-204` 归一化串 `verify_magic_link/v1:<code>:<email>:<第三段>` |
| `d11.bf` | SentPlayToken | 字段 `e`；`i13.x.B()` 依 `bw.K6` 类型给 `CLASSIC`/`STANDARD_ONLY`/`NONE` |

**client_attestation 组成（`d11.h`，`d11/h.java:7-12`）**

| 字段 | 来源（`i13.bh`） |
|---|---|
| `play_integrity_token` (B) | `bh.B(q)`：q 为 `h83.p` → `new d11.h(p.B, null, 14)` |
| `play_integrity_mint_error` (C) | `bh.B(q)`：q 为 `h83.n` → `new d11.h(null, n.K6.CH, 13)`；静态默认 `new d11.h(null, "not_minted", 13)` |
| `play_integrity_standard_token` (D) | `bh.C(h,q)`：`h83.p` → `B33(h, p.B, null, 11)` |
| `play_integrity_standard_mint_error` (F) | `bh.C(h,q)`：`h83.n` → `B33(h, null, n.K6.CH, 7)` |

**verify_magic_link 请求组装**：`i13/x.C(d11.bt)` → `new d11.bv(bt, "claude", str2, hVarC, str, null)`；`str2 = ((h83.p)bw.K6).B`（或备用 token `w.B`），`hVarC = i13.bh.C(bh.B(bw.K6), w!=null ? (d11.h)w.C.B : null)`，`str = x 构造参 2 = bbVar.D()`（nonce）。序列化走 `b68/b.java:200` `q.K(d11.bv, …)`，调用点 `d42/k5.N` 指令 55-56（`new b68.b(bv,14)` 后 `d11.b2.C("auth/verify_magic_link", fn, cont)`）；google 两型 `b68/b.java:203/206`，调用点 `d42/k5.Q` 指令 59-60（`bn`）、71-72（`bp`）。

**Play Integrity 取 token**：`i13.bb.K(str, bl, c1)`（`single/i13_bb.java:694-732`）：若 `!this.B.D`（`AppBuildConfig.requestsPlayIntegrity`）→ 记日志 `"Skipping integrity token request: AppBuildConfig.requestsPlayIntegrity is false."` 并置状态 `c0(str, h83.n(UNSUPPORTED_BUILD))`；否则 `new bz(str, bl, this.D.G(), this.D.B(), Boolean cfg, Deferred)` 并调度协程 `g89.g`（:715,:730）。`L(...)`（:749-800）处理超时→`h83.n(TIMEOUT)` 与重试；`M(...)`（:809+）另有分支。核验协程 `i13.c2.B(d11.bt,String,boolean,d43.h0)`（单类补解 `scratch_blk4/i13_c2.java`，188 行）：先看缓存 attestation 状态，可重试错误且未限流时 `this.B.K(str, bl.CL, c0)`（:100-136）；然后 `i09.c1.B7(this.D)` 取挑战（:137）并 `this.C.B(fn, cont)`（`i13.v.B`）；最后 `this.B.C(str, null, false, new b12((byte)23), new b9(...))`（:157）发验证并合并 standard token `this.B.J(...)`（:84,:96,:183），结果映射为 `x(bw, bbVar.D(), w(strB7, bvVar))`。Google 两型由 `i13.b5.B(bq, km, q)` 在 :30-45 注入 attestation。

**设备标识**：magic link / google 三类请求 DTO 的字段中**没有** device_id / android_id / Play Integrity 之外的硬件标识字段；`utc_offset`（bc_.C）是 `bc_` 唯一的环境侧字段。设备码等其他标识可能走请求头/其他 DTO，本轮未证实（UNKNOWN-5）。

### 2.2 Endpoint 列表（`i63.bk` 枚举：CH=GET, CJ=POST, CK=PUT, CL=PATCH, CM=DELETE）

| Endpoint | 方法 | 证据（类:行 / 方法） |
|---|---|---|
| `auth/send_magic_link` | POST | `i12/m9.java:45`（`i63.q(i63.bk.CJ, …)`；body `d11.bc_` 默认 `client_attestation` 走 `bc_.B33(…,247)`；响应 `d11.bd`） |
| `auth/verify_magic_link` | POST | `d42/k5.N` 指令 55-56（`d11.bv`，case 14），响应 `d11.c3` → `c14.b4.B2` |
| `auth/verify_google` | POST | `d42/k5.Q` 指令 71-72（`d11.bp`，case 15） |
| `auth/verify_google_mobile` | POST | `d42/k5.Q` 指令 59-60（`d11.bn`，case 16） |
| `auth/verify_phone_code` | — | `d43/c.invokeSuspend` |
| `auth/mfa` | GET | `k09/bc_` |
| `auth/mfa/challenge/send` | POST | `i11/bt` |
| `auth/mfa/challenge/verify` | POST | `e93/g7.java:78` |
| `auth/mfa/challenge/verify_key` | POST | `f48/mr` |
| `auth/mfa/sms/enroll/send` | POST | `k09/bc_.J` |
| `auth/mfa/sms/enroll/verify` | POST | `d43/b6.java:212,226` |
| `auth/mfa/sms/disable` | POST | `j77/d7.java:245` |
| `auth/send_phone_code` | POST | `d39/s.java:16` |
| `auth/account_phone` | GET | `k10/d.java:79` |
| `auth/account_phone/new_number/send` | POST | `k10/d.G` |
| `auth/account_phone/new_number/verify` | POST | `j43/zn` |
| `auth/account_phone/proof/send` | POST | `k10/d.java:182` |
| `auth/account_phone/proof/verify` | POST | `k10/d.java:43` |
| `auth/step_up/webauthn/credentials/challenge` | GET | `j43/lf.java:20` |
| `auth/step_up/webauthn/credentials` | POST | `j43/lf.java:89` |
| `auth/watch_session` / `auth/watch_session/challenge` | — | `l61/r.B` |
| `auth/trusted_devices` | POST | `d77/st.java:251` |
| `auth/trusted_devices/{device_id}/rotate_reattest` | POST | `j60/cv.java:37-39`（`qVar.N("device_id", this.CM)`，body `d37.r`，响应 `d37.s`） |
| `auth/session_reattest/device_key` | POST | `j60/cw.java:1790`（body `d37.q(ckVar.B(), ckVar.C(), c5.G(obj), D.K())`；`B2(...,"POST","api/auth/session_reattest/device_key", qVar)` 于 :1783 生成签名头） |
| `auth/session_reattest/device_key/challenge`（及 `api/` 前缀） | — | `j44/f8.invokeSuspend` |
| `auth/session_reattest/webauthn/challenge` | GET | `j43/h6.java:161`（`qVar.R=true; qVar.P=true`） |
| `auth/session_binding/page_token` | POST | `d21/d.java:20` |
| `auth/logout` | POST | `d12/f.java:27` |
| `enterprise_auth/sso_callback` | — | dex 字符串 |
| `organizations/{organization}/device_check_token` | POST | `h47/b4.java:119-128`（`qVar2.N("organization", this.C)`，body `d11.s(d11.f(qVar.B()))`，响应 `q89.b`/`k23.m.B6()`） |

未列入的候选 `v1/code/sessions/{session_id}/login-requests/*`、`organizations/{organization}/mcp/logout|start-auth/{server}` 与移动端登录无直接调用链证据，仅记存在。

## 3. ② 会话建立后的本地存储

### 3.1 Cookie 持久化（会话票据本体）

| 项 | 内容 | 证据 |
|---|---|---|
| cookie jar 存储 | `i58.f.B(g59.m, String)` → `g6.b0` 包装的 SharedPreferences；文件名 `i58.g.B` | `i58/f.java:22-28`；`i58/g.java:22-27` |
| prefs 文件名规则 | `mVar==g59.j.H` → `user_cookies_<str>` 或 `user_cookies_login`；否则 `user_cookies___<host>__<str>` / `user_cookies_login__<host>`（host 由 `b5.CB(mVar.B(),"/","-",false)`） | `i58/g.java:22-27` |
| cookie 记录模型 | `q99.w`：`B`=name，`C`=domain/路径键，`D`=expires；读回用 `f95.t.R(...)` 反序列化，坏条目记 `"Unreadable persisted cookie(s) skipped at load"`（`cookie-saver-unreadable-entry`） | `i58/q.java:60-100` |
| `sessionKey` 保留策略 | 名等于 `sessionKey` 且 expiry≤0 也单独进 `arrayList`（不过期清除），其余按 `expires < now` 清 | `i58/q.java:144-147` |
| 触发刷新的 key | `sessionKey` 与 `__Host-ant_trusted_device` | `i58/q.java:179-183` |
| 过滤 | 不持久化 `__cf_bm` 及名字含 `sessionBinding` 的 cookie | `i58/q.java:~210` |
| sessionKey 变体 | `sessionKeyV2`、`sessionKeyV3`、`sessionKeyLC`、`sessionKeyV3LC` | `l64/g6.java:16-17` |
| 登出清理 | 清 `sessionKey` + `deviceBindingOffer`；`Set-Cookie: sessionKey=; Path=/…; Max-Age=0` | `i12/ft.java:22`；`l64/g6.java:51` |
| WebView 交接 | `sessionKeyLC`、`lastActiveOrg` 注入 WebView cookie；无 cookie 时抛 `"No sessionKey cookie to hand to a page"` | `l64/bt.java:1010`；`l64/g6.java:398` |
| `/api/` 路径判定 | `i54/bb.java:77 F("/api/","sessionKey",…)` | 同左 |

### 3.2 SharedPreferences（应用层）

| prefs 名 | key / 说明 | 证据 |
|---|---|---|
| `app_prefs` | 主配置；`ClaudeApplication.getSharedPreferences` 对 `"app_prefs"` 走缓存实例 | `ClaudeApplication.java:202-216`；`d63/f.java:116` |
| `app_prefs`（登录/账号相关 key，`g78.b8` 包装） | `has_logged_in_before` `app_last_account_id` `app_known_account_ids` `app_remembered_account` `app_last_account_switch` `app_held_sign_in_account_ids` `app_departed_accounts` `app_magic_link_pending_email` `app_magic_link_pending_at` `api_base_url` 等 | `g78/b8.java`（keys 列表）；`d63/f.java:88-91` |
| `account_prefs<account>` | key `selected_org_id` | `d63/f.java:80` |
| `login_sso_sign_in` | SSO 登录中间态 | `i12/bl.java:40`；`i12/g1.java:146,468` |
| `device_id_prefs` | 设备标识持久化 | `g13/cx.java:83` |
| `app_magic_link_step_*`（同一 prefs） | `app_magic_link_step_sent_at` `…_ended_at` `…_link_expires_in_seconds` `…_code_length` `…_code_charset` `…_masks_email` | `login/f.java` |
| `trusted_device_row_<x>` / `trusted_device_<x>` | trusted device token 行（明文行 + 加密行），key `token`；旧槽 `trusted_device` 采用后清除；登出 `C(boolean)` 清两行 | `j60/cx.java:24-26,56,62,89-127` |
| `bell_prefs` `analytics_state` `app_prefs_widget` `app_stats` | 帐号/统计侧 prefs | `d63/f.java:88-91` |
| `app_prefs_internal_settings` | 内部设置 | `i75/bq.java:76` |
| `webview_profiles` | WebView profile | `l64/k5.java:98,170` |
| `plaid_link_prefs` | Plaid | dex 字符串 |

注：cookie 值在磁盘是否加密（`g6.b0` / `i60` 包装层）未确认，见 UNKNOWN-4。

## 4. ③ 与 device_check / trusted_devices / session_reattest 的衔接点

| 链路 | 衔接位置 | 说明 |
|---|---|---|
| 登录后收尾 | `d42/k5.N/P` → `c14.b4.B2(...)`（`c14/b4.java:289-303`）→ `b4Var.B1(k9Var, c3Var, g3Var, bfVar, …, tVar)`；`B1` 在 `c14/b4.java:416-422` 被跳过（1504 units）；`:301` 构造 `e78.t(b4Var, gVar, (byte)1)` 作尾回调 | `B1` 应是写入会话/账号状态的入口，但方法体未解（UNKNOWN-1） |
| trusted_devices 列表/注册 | `d77/st.java:251` POST `auth/trusted_devices`，body `d37.c`，响应 `d37.d`；`:75` 处理 `trusted_device_invalid_key` 并读 `j60.b9`。`:241-245` 在无 token 时附 `"no_token"` | d77 唯一落在本链路上的类 |
| 轮换再认证 | `j60/cv.java:37-39` POST `auth/trusted_devices/{device_id}/rotate_reattest`；body `d37.r(c5.H(c7.B), CP, c5.H(CQ), CR, cwVar.D.F(), c5.H(c7.C)…`；响应 `d37.s` | 用旧 trusted device 换新 attestation |
| session_reattest 设备密钥 | `j60/cw.java:1781-1795`：`d37.q(ckVar.B(), ckVar.C(), c5.G(obj), D.K())`，先 `B2(ckVar.C(),"POST","api/auth/session_reattest/device_key", qVar)` 生成签名头再逐个 `qVar2.H(k,v)`；被拒分支 `"signing_failed"`（:1778），keystore 无 prompt 时记 `keystore_got_no_prompt_proof`（:1774） | 生物识别/Keystore 证明失败回退 |
| session_reattest webauthn | `j43/h6.java:161` GET `auth/session_reattest/webauthn/challenge`（`qVar.R=true; qVar.P=true`）；log `c55/d.java:129` `"Re-attestation: showing Android's biometric sheet threw …; the person signs in instead"` | 生物识别抛错 → 改用登录 |
| device_key challenge | `j44/f8.invokeSuspend` 引用 `auth/session_reattest/device_key/challenge` 与 `api/auth/session_reattest/device_key/challenge` | 与 cw 配套 |
| device_check 令牌 | `h47/b4.java:119-128`：满足条件时 POST `organizations/{organization}/device_check_token`，body `d11.s(d11.f(qVar.B()))`，`qVar2.P=true` | 仅在组织维度取 device check token |
| device_check 语义串 | `d03/l.java:16` `Set B = {"device_check_unavailable","client_canceled"}`；`m19/g.java:34` 默认 `"device_check_required"`；`e03/br.java:500` 当 `c7Var.LX` 为真时选 `"device_check"`；`j58/b.java:70` `android_device_check_opens_sign_in_sheet` | 服务端下发 device_check 挑战 → 客户端弹出登录 sheet 重新验证 |
| mobile code 再认证旁路 | `c73/g7.java:32` `"mobile_code_session_reattest_result"`；`c73/t.java:38-40` `mobile_code_session_reattest_prompted` / `_skipped` | session_reattest 的 mobile code 变体埋点 |

## 5. ④ UNKNOWN

| # | 未知项 | 缺什么证据 |
|---|---|---|
| 1 | `c14.b4.B1`（1504 instruction units）完整方法体 | jadx skipped；需字节码级 dump 或 `--comments-level debug` 再解；因此**会话建立后写哪些 prefs/cookie、何顺序，无逐指令证据** |
| 2 | Play Integrity mint 请求自身（`bz`、`g89.g`）的 URL、超时/重试次数、配置 key | 未单类补解 `i13.bz`/`g89.g`；仅从 `i13.bb` 见状态机与错误枚举 |
| 3 | `i13.c2` 为 `--show-bad-code` 产物，个别行（如 :100-136 缓存分支细节）置信度中 | 需对照字节码；结论（复用缓存→取挑战→发验证→合并 standard token）有三处交叉证据（:137/:157/:84,:96,:183） |
| 4 | cookie 值落盘是否加密、加密 key 来源 | 仅读到 `g6.b0`/`i60` 包装类；未读 `i60.b`/`i60.c` 加密实现 |
| 5 | 请求是否另有设备标识（Android ID、install id 等）走 header 或 `d11.bc_` 之外的 DTO | 三个登录 DTO 的字段表完整，但请求头构造层未逐一核对 |
| 6 | d77 中未单类补解的 14 个 skipped 类（gp,hs,hw,jv,ml,lx,lw,lp,ln,vh,lr,rb,v0,vf）字节码级内容 | 仅源码 grep 0 命中判定非登录；如需绝对排除需补解 |
| 7 | `d11.c3.sso_required/sso_url/sso_state/sso_return` 的后续跳转落点 | 未追 `c14.b4.B1` 与 SSO 分支 |
| 8 | `trusted_devices` 请求体 `d37.c` 各字段名、响应 `d37.d` 字段 | 未读这两个 DTO 源文件 |

## 6. 复现与证据索引（scratch_blk4）

| 文件 | 内容 |
|---|---|
| `scratch_blk4/strings_auth.txt`、`str_xref.txt` | dex 字符串表 auth 端点命中与 const-string 字节码 xref |
| `scratch_blk4/d42_k5_bc.txt` | `d42.k5` N/P/Q 字节码指令索引（指令 55-56、59-60、71-72） |
| `scratch_blk4/i13_c2.java` | 单类补解 `i13.c2`（verify_magic_link 协程） |
| `scratch_blk4/d77_*.java` | d77 被 skip 类的单类补解产物 |
| `single/d77_st.java`、`single/i13_bb.java` | 既有单类产物（只读引用，未改） |

命令模板：`java -cp <jadx-1.5.7-all.jar> jadx.cli.JadxCLI --show-bad-code --single-class <fqcn> --single-class-output <out.java> <apk>`（rc=3，产物可落盘）。

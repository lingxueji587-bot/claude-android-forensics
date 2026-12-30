# 块 2 · 可信设备再认证（trusted device re-attestation）静态逆向

- 样本：Claude Android **1.261225.19**（`com.anthropic.claude`），APK：`claude_apk_20261229/xapk/com.anthropic.claude.apk`；源码基准：`claude_apk_20261229/jadx_out2/sources/`（jadx 1.5.7 全量）+ 本次单类补解 `parts/_scratch_b2/j43_h6.java`、`parts/_scratch_b2/d77_st.java`。
- 方法：纯静态阅读反编译源码与补解产物；未运行 APK、未联网。凡标 **UNKNOWN** 的为反编译跳过或未取证处。
- 行号格式：`类文件:行号`（相对 `jadx_out2/sources/`，点号转斜杠；如 `j60/cw.java:1783`）。

## 0. 结论速答（五问）

| # | 问题 | 结论 | 核心证据 |
|---|---|---|---|
| ① | 再认证请求顺序 / endpoint / DTO | 5 个端点：① `POST auth/trusted_devices`（首次/重登/自愈注册，返回 device_token/device_id/reattest_kid/device_binding_kid）② `POST api/auth/session_reattest/device_key`（签名验证）③ `POST auth/session_reattest/webauthn/challenge`（绑定 hash 与非绑定两版）④ `POST auth/trusted_devices/{device_id}/rotate_reattest` ⑤ 每个普通 API 请求的 `X-Trusted-Device-*` 头签名。顺序见 §2。 | `d77/st.java:251,276-313`；`j60/cw.java:1781-1798`；`j43/h6.java:47-167,153-207`；`j60/cv.java:34-37`；`j56/s.java:1003-1025` |
| ② | Keystore 别名 / 算法 / StrongBox / TEE 回退 | 每账号两套别名（v1 / v2）各含 reattest + binding 两把钥，另有 TEE binding 别名与无后缀 legacy 别名；钥型 EC P-256/P-521 或 ML-DSA-65（Android 17+ / keystore HAL 500）；优先 StrongBox，失败落 TEE；reattest 钥可带 StrongBox 拒绝标记回退。证据见 §3。 | `j60/c3.java:51-61,481-515,517-578,624-636` |
| ③ | 本地持久化 prefs key | 明文文件 `trusted_device_row_<accountId>`（MODE_PRIVATE）存 `token/device_id/reattest_kid/device_binding_kid/uses_v2_keys/uses_tee_binding_key/device_binding_kid_unavailable_version/heal_enroll_attempts/strongbox_refused_reattest_key`，另有 `uses_legacy_key_aliases`；旧加密文件 `trusted_device_<accountId>` 迁移后删除；cookie `__Host-ant_trusted_device` 为 token 备份来源。表见 §4。 | `j60/cx.java` 各 getter；`i80/h.java:277-304,245-276`；`j56/c.java:175-183`；`i54/bb.java:299-313`；`j60/cw.java:456-484` |
| ④ | 是否上报设备指纹 / 证明 | 上报的是 **Android Key Attestation 证书链哈希 `attestation_blob`**（certificate chain 长度 >1 时 `sha256(拼接全部 encoded)`），外加 `platform="android"`、`attestation_mint_error="no_token"`（flag 开启且无 blob 时）；未观察到 IMEI/MAC/ANDROID_ID 等常规指纹采集；崩溃/统计事件附 `keystore_security_level`。 | `j60/c3.java:314-424`；`j60/c5.java:9-10,15`（`H` 哈希器）；`d77/st.java:286-300`；`j60/cw.java:1754-1777` |
| ⑤ | 触发时机 | ① 登录后 / 重新登录（`mh.POST_RELOGIN`，`cw.B3`）；② 被动反应式（`mh.REACTIVE`，会话被服务端判为 untrusted/stale 后）；③ 自愈（`mh.HEAL_KEYLESS`/`HEAL_KID_BACKFILL`，密钥缺失或 kid 回填，预算 3 次）；④ 应用启动到期（`APP_START_DUE` 枚举存在，调用点未定位）；⑤ 注册失败 400-499 清 token 重来；⑥ 服务端返回 `trusted_device_invalid_key` 时丢弃 v2 钥重注册一次。无“刷新 token 即触发”证据。 | `c73/mh.java:4-18`；`j60/cw.java:248-275,533-623`；`j60/cw.java:436-445`；`d77/st.java:80-90` |

## 1. 组件地图

| 类 | 角色 | 关键行 |
|---|---|---|
| `j60.cw` | 可信设备状态机/协调器：注册（B4/st）、生物识别再认证签名验证（BS）、密钥铸造（B9/BL）、heal（B8）、状态流（B1/B3/B7/B8/B9/Q/R/S…） | `j60/cw.java` |
| `j60.c3` | KeyStore 封装：别名表、keygen、StrongBox/TEE 回退、测签、认证 challenge、公钥/证书链 | `j60/c3.java` |
| `j60.bm` | 别名对（B=reattest alias，C=binding alias）；`K6`=legacy 无后缀别名对 | `j60/bm.java` |
| `j60.b9` | 注册钥包：`B`=device_public_key（binding 公钥）、`C`=reattest_public_key、`D`=uses_v2_keys、`F`=uses_tee_binding_key、`G`=attestation_blob 哈希 | `j60/b9.java` |
| `j60.c5` | 签名 header 构造与两种编码（v1/v2） | `j60/c5.java` |
| `j60.d` | 普通 API 请求的可信设备签名载荷（v1/v2 前缀） | `j60/d.java` |
| `j60.cx` | prefs 持久化（`trusted_device_row_<accountId>` + legacy 迁移） | `j60/cx.java` |
| `j60.ck` / `j60.cj` / `j60.cl` / `j60.b9` | 再认证挑战包 / 结果码 / 协程续体 / 钥包 | `j60/ck.java`、`j60/cj.java` |
| `c73.mh` | 触发原因枚举 `UNSPECIFIED/REACTIVE/HEAL_KEYLESS/HEAL_KID_BACKFILL/CHAT_STEP_UP/CHAT_DEVICE_PICKER/POST_RELOGIN/LEGACY_ADOPT/VOICE_CHAT_AGENT_STEP_UP/APP_START_DUE/SESSION_TOKEN_REFUSED` | `c73/mh.java:4-18` |
| `d37.f` | 再登录要求枚举 `NEEDS_RELOGIN_UNTRUSTED(0)`、`NEEDS_RELOGIN_STALE(1)`、`NEEDS_REENROLL_ATTESTATION(2)` | `d37/f.java:13-18` |
| `d37.c/d/q/r` | 注册请求/响应、验证请求、轮换请求 DTO | `d37/*.java:5` 序列化描述符 |
| `j43.h6` | WebAuthn 重认证（passkey）挑战与验证 | `j43/h6.java`（补解 `_scratch_b2/j43_h6.java`） |
| `j56.s` | 普通 API 的 `X-Trusted-Device-*` 头生成（v2）/ `j60.c5.F`（v1） | `j56/s.java:1003-1025`、`j60/cw.java:230-246` |
| `d77.st` | 注册请求协程（`auth/trusted_devices`），失败重试与 heal 决策 | `d77/st.java:276-313`（补解 `_scratch_b2/d77_st.java:37-93,276-313`） |

## 2. 请求顺序、endpoint 与 DTO

### 2.1 端点表

| # | Method + Path | 调用方 | 请求 DTO（字段顺序取自描述符） | 响应 DTO |
|---|---|---|---|---|
| E1 | `POST auth/trusted_devices` | `d77.st.M` (`d77/st.java:276-313`) | `d37.c`：`display_name, device_public_key, reattest_public_key, platform, attestation_blob, attestation_mint_error`；序列化为 map/custom 即 `qVar.K(cVar, g73.r.B(d37.c.class))` | `d37.d`：`device_id, device_token, reattest_kid, device_binding_kid`（`d37/d.java:5`） |
| E2 | `POST auth/session_reattest/device_key` | `j60.cw.BS` (`j60/cw.java:1781-1798`)；header 由 `cw.B2(ck.C(),"POST","api/auth/session_reattest/device_key",qVar)` 生成 | `d37.q`：`challenge_id, trusted_device_id, signature, kid`；`new d37.q(ck.B(), ck.C(), c5.G(sig), this.D.K())` | `q92.cm.C`（泛型响应，未展开类型） |
| E3 | `POST auth/session_reattest/webauthn/challenge`（两版） | `j43.h6.G`（无 body）与 `j43.h6.B`（`bound_hash=<str>`，`qVar.S("bound_hash", str)`） | `d37.b2` 响应；`qVar.R=true; qVar.P=true`（`j43/h6.java:161-164`；`_scratch_b2/j43_h6.java:64-68`） | `d37.b2`：`B`(boolean 拒绝标志)、`C`(d37.b4 allowCredentials)、`D`/`F`(bound_hash 相关字符串)、`G`(prf 扩展) |
| E4 | `POST auth/trusted_devices/{device_id}/rotate_reattest` | `j60.cv` (`j60/cv.java:34-37`) | `d37.r`：`new_reattest_public_key, device_binding_timestamp(J), device_binding_signature, predecessor_kid, device_binding_kid, platform(常量"android"), attestation_blob`，路径参数 `device_id` | `d37.s`（`g73.r.B(d37.s.class)`） |
| E5 | 每个普通 API 请求（拦截器） | `j56.s.R(bArr,method,path,query)` (`j56/s.java:1003-1025`) | 头 `X-Trusted-Device-Id`、`X-Trusted-Device-Timestamp`、`X-Trusted-Device-Signature`、`X-Trusted-Device-Signature-Format: "2"|"3"` | 无 |

### 2.2 注册（Enroll）时序

1. **入口** `cw.R(boolean z, mh reason, tk tkVar, f03_fr cont)`（`j60/cw.java:1919-1930` 附近，见 `cw.B0` 结果映射 `j60/cw.java:125-210`）：调 `B0(new d45.p(...), new d43.fr(this,f,8))`，在 `this.P` 调度器上跑。调用来源：`c73` 事件的 `REACTIVE` / `POST_RELOGIN`（`j60/w.java:248,394,504`；`i10/cg.java:1320`；`j76/bb.java:346`）。
2. **生成钥包** `st.H(null)`（`_scratch_b2/d77_st.java:50-68`）：`b9==null` 时调 `c3.G(heal, flagBG(), flagL(), cw.B5())` 得到 `b9`（公钥对 + 认证哈希）。`cw.B5()`（`j60/cw.java:504-512`）在 `g43.q.B(gate, j58.b.K())` 为真时返回 `c5.B(accountKey)`（SHA-256），否则 `null`——即 **attestation challenge = SHA-256(设备/账号绑定串)，由 feature gate `j58.b.K()` 控制是否加证**。
3. **发注册 POST** `st.M`（`d77/st.java:276-313`）：`new d37.c(displayName, b9.B, b9.C, b9!=null?"android":null, b9.G, str6)`；`str6 = (flag K && b9.G==null) ? "no_token" : null`；`i63.q(i63.bk.CJ, "auth/trusted_devices")` → `mVar.C(..., d37.d, cont)`。
   - `displayName` 来自 `i07.bp.BS()`（`j60/cw.java:304`）。
   - 若响应错误码为 `trusted_device_invalid_key` 且 `b9.D`(uses_v2_keys) 为真：调 `c3.G(heal, false, flagL(), cw.B5())` 重造钥包并 **重试 M 一次**（`_scratch_b2/d77_st.java:70-92`）。
4. **响应处理** `cw.B4`（`j60/cw.java:317-501`）：
   - 无钥包（`kVar2==null`）：`BR(true)`；日志 `Trusted device enrollment not sent: this device has no signing keys`；`BT(false,"keys_unavailable")`；返回 `cj(4)`（`:318-328`）。
   - 网络/HTTP 错误：`j45.c.W(gVar2)` 分类 -1(异常)/0(成功)/1(HTTP 错误)/2(网络)；错误体 message 识别三值 `session_too_old_for_enrollment` / `trusted_device_attestation_failed` / `session_stepped_up_not_fresh_login` → 均映射 `d37.f.CH`(NEEDS_RELOGIN_UNTRUSTED)（`:348-371`）；400≤code<500 → `BR(true)` 清状态（`:375-377`）；`fVar==d37.f.CH` 发事件 `c73.c0(L, mj.UNTRUSTED_DEVICE, null, 12)`（`:385-393`）。
   - **token 取值**：先 `d37.d.B35()`（=字段 C → `device_token`，`d37/d.java:19-21`）；为空则遍历 cookie jar 找名字 `__Host-ant_trusted_device` 的 cookie 取其值（`:408-423`）；仍空 → `BR(true)`，日志 `Enrollment succeeded but no token in body or __Host-ant_trusted_device cookie`，`BT(false,"missing_token")`，返回 `cj(3)`（`:424-434`）。
   - **heal 校验**：`z6 && BB.contains(mh) && b9!=null && d37.d.B33()==null`（无 `device_binding_kid`）→ `D.P(true)`（写 unavailable 版本），日志 `Heal enroll returned no device_binding_kid; response discarded`，`BT(false,"no_kid_in_response")`，返回 `cj(2)`（`:436-445`）。`BB = {HEAL_KEYLESS, HEAL_KID_BACKFILL}`（`j60/cw.java:34`）。
   - **落盘**：见 §4（`:446-488`）；`b9!=null && B33()!=null` 时 `D.P(false)`（清 unavailable 标记，`:489-491`）；若当前不是 `d37.f.CK` 或返回了 kid → `BQ(null)` 清待再登录原因（`:492-494`）；`BT(true,null,mh,tk)` 上报成功事件（`:495`）；`B0++`，`B1` 原子自增（`:496-500`）；返回 `cj(1,null)`。

### 2.3 生物识别再认证（device_key 验签）时序

1. `cw.BL(p, ln, tk, c)`（`j60/cw.java:1421-1595`）在互斥锁 `q79.d` 内把 `BJ` 丢到单飞 `q69.z` 上跑，产出 `ck`；`BJ` 被 jadx 跳过（632 units，**UNKNOWN**），按调用链推断其由 `c3` 用 reattest 钥对服务端挑战做生物识别签名（`c3.B1()`，`j60/c3.java:145-173`）。
2. `cw.BS(ck, ln, tk, xVar, fr)`（`j60/cw.java:1707-1827`）：
   - 取 `ck.D().getValue()`，`q31.m.B(obj)` 若为异常（签名失败）：若 gate `j58.b.B7()` 且 `c3.X(thB)==-26` 且异常消息不含 `No operation auth token received` 且 `c3.B5(keyAlias)==2`（StrongBox）→ 在 `cx.F` 锁下写 prefs `strongbox_refused_reattest_key=true`（`:1721-1746`）；发事件 `reattest_sign_failed`（附 `keystore_security_level`、`keystore_got_no_prompt_proof`），`BV(this,"signing_failed", ...)`（`:1749-1778`）。
   - 签名成功：`qVar = new d37.q(ck.B()=challenge_id, ck.C()=trusted_device_id, c5.G(sig), cx.K()=reattest_kid)`（`:1781`）；`map = B2(ck.C(), "POST", "api/auth/session_reattest/device_key", qVar)`（`:1783`）——**注意用 trusted_device_id 作为 `X-Trusted-Device-Id`**；`i63.q(i63.bk.CJ, "auth/session_reattest/device_key")`，逐个 `qVar2.H(k,v)` 塞入头，`qVar2.K(qVar, ...)` body，`mVar.C(qVar2.C(), q92.cm.C, fr)`（`:1789-1795`）。
   - 结果：成功 `B1++`，`BV(this,"ok", ...)`；`d32.b` → 日志 `Biometric reattest rejected: <body>`，`BV(this,"signature_rejected", ..., 响应码)`；其它 → `"network"`；`xVar.C0(z)` 回传结果给调用方（`:1800-1826`）。
3. `cw.B2(str id, str method, str path, d37.q qVar)`（`j60/cw.java:230-246`）：
   - v2 钥（`c3.Q() instanceof j60.r`）：`j56.s.R(bodyBytes, method, "/"+path, "")` 用 v2 签名得头 map，再 `fp.T("X-Trusted-Device-Id", id, map)`。body 为 `qVar` 的 JSON（`r12.j.B0(q97.h.B).C(qVar, ...)`）。
   - v1 钥：`c3.B8(c5.C(tsSec, method, path))` 签名 → `c5.F(ts, id, sig)`（三头 `X-Trusted-Device-Id/Timestamp/Signature`）。
   - 都失败 → 空 map `q32.b9.CH`。

### 2.4 WebAuthn 再认证（passkey）

- `j43.h6.G`（`j43/h6.java:153-207`）：`POST auth/session_reattest/webauthn/challenge`（无 body，`qVar.R=true; qVar.P=true`）；429/503 → `mm.CK`（限流/服务不可用）；`d37.b2.B==true` → `ml.CK`；`d37.b4.B` 必须为 `"claude.ai"`，`CH` 列表逐项 base64url 解码 → `new mk(new i92.b1(list))`。
- `j43.h6.B(str boundHash)`（补解 `_scratch_b2/j43_h6.java:47-167`）：同端点但 body `bound_hash=<str>`；校验响应 `b2.F == str`、`b2.B` 拒绝标志、`b2.D` 非空、`b4.D` base64url 解码、`b4.B=="claude.ai"`、`b2.G` 的 prf 扩展取 `id` 解码；返回 `ff(str2, bArr2, allowCredsBytes, prfBytes?)`。
- `j43.h6.F(str, p9, d4, cont)`（`j43/h6.java:95-151`、补解 `:208-264`）：拿 `d4Var.D` 后调 `dv.B0(this.D, hh.C, new f87.l(...), cont)` 发**验证请求**（路径位于 f87.l 的 `hh.C` 常量/分支，未逐字读到字面量，**UNKNOWN**）；`p9.B` 已在 `i42/b8.java:343` 证实为 `request_id`（browser-form-requests 场景）。成功返回 `kk(str3, str5)`（两字符串来自 `b1.B/b1.C`）。
- `j43.h6.C/D`（`j43/h6.java:56-92`）：`C` 通过 `q69.b8.BC(hh.B, new j38.v(this,(byte)5), h5)` 调 `B` 拉设备列表（推断为 `GET` 可信设备列表，**UNKNOWN**），映射 `d37.x.B -> List<d37.w>`，并按 `G.invoke()` 保留 `wVar.H` 标志。
- `j43.h6` 由 `j43.hg`（字段 `B`）持有；`i42/b8.java:359-365` 的协程 `case 14` 调 `h6.F`；`j43.ws.G` 调 `h6.D` 后再 `L(list)` 比对（`j43/ws.java:821-830`）。

### 2.5 轮换（rotate_reattest）

- `j60.cv`（`j60/cv.java:34-37`）：`POST auth/trusted_devices/{device_id}/rotate_reattest`，body `d37.r( new_reattest_public_key=c5.H(newPub), device_binding_timestamp, device_binding_signature=c5.H(sig), predecessor_kid, device_binding_kid=cw.D.F(), platform="android", attestation_blob=c5.H(blob) )`；路径参数 `N("device_id", ...)`。响应 `d37.s`。

### 2.6 普通 API 请求的签名（每请求级）

- `j56.s.R(sigInput, method, path, query)`（`j56/s.java:1003-1025`）：`ts = timeProvider()`（秒）；`sVar = c3.Q()`；`format = (sVar==j60.q.C) ? "2" : "3"`；`sign = c3.B8(j60.d.B(method, path, query, input, ts, sVar))`；非空 → 合并 `X-Trusted-Device-Id`（含 `X-Trusted-Device-Timestamp`/`Signature`）与 `X-Trusted-Device-Signature-Format`。
- `j60.d.B`（`j60/d.java:10-11` 及方法体）：前缀 `anthropic.trusted_device_request.v1`（`B`）或 `.v2`（`C`），当签名钥类型等于 `j60.q.C`（即 `v1 P-256`，`j60/s.java`/`j60/q.java`）用 v1 否则 v2。
- 校验：`j60.d.B` 要求 method/path/query 每字符 0x01..0x7F（否则报 `Can't sign this request: its <name> must be plain ASCII with no zero byte (percent-encode anything else)`）；path 必须以 `/` 开头（否则 `Can't sign this request: its path must start with a slash`）。

## 3. Android Keystore：别名 / 算法 / StrongBox / TEE 回退

### 3.1 别名表（构造参数 `str = accountId`，来自 `j59/pm.java:93` → `new j60.c3(context, accountId, cx)`）

| 别名角色 | 别名（v1 默认） | 别名（v2） | TEE binding 专用 | legacy（旧账号迁移） |
|---|---|---|---|---|
| reattest 钥 | `trusted_device_reattest_<accountId>`（`this.G.B`） | `trusted_device_reattest_v2_<accountId>`（`this.H.B`） | — | `trusted_device_reattest`（`bm.K6.B`） |
| device-binding 钥 | `trusted_device_binding_<accountId>`（`this.G.C`） | `trusted_device_binding_v2_<accountId>`（`this.H.C`） | `trusted_device_binding_tee_<accountId>`（`this.J`，只作 binding 钥，reattest 别名复用 `V().B`） | `trusted_device_binding`（`bm.K6.C`） |
| 临时测签钥 | `trusted_device_tee_trial`（`i80/h.java:245-276`，生成→签 `anthropic.device_binding_test.v1`→无论成败删） | — | — | — |

- 构造：`j60/c3.java:51-61`（`new bm("trusted_device_reattest_"+str, "trusted_device_binding_"+str)`、`"..._v2_"+str`、`this.J="trusted_device_binding_tee_"+str`）。
- `bm.K6 = new bm("trusted_device_reattest", "trusted_device_binding")`（`j60/bm.java`）。
- 选择逻辑（`j60/c3.java:580-636`）：
  - `M()`：`uses_v2_keys` → `this.H`；否则 `uses_tee_binding_key` → `W()`（=`new bm(V().B, this.J)`）；否则 `V()`。
  - `V()`：`uses_legacy_key_aliases` → `bm.K6`；否则 `this.G`。
  - `W()`：`new bm(V().B, this.J)`。
  - `T()`：`SDK>=37 && hasSystemFeature("android.hardware.hardware_keystore", 500)`（ML-DSA 可用性）。
  - `Z()`：`SDK>=28 && hasSystemFeature("android.hardware.strongbox_keystore")`。
  - `N()`：`SDK>=29 && P()!=null && P()==0`（无生物识别）；`P()`=`BiometricManager.canAuthenticate(SDK>=30?15:default)`。
  - `Q()`：`uses_v2_keys ? new j60.r() : j60.q.C`（v2 签名常数 `c2.CH` / v1 `q(new mf(1, g40.h.B, null, "", "ea19fe157a01", 0, 4))`，`j60/q.java`）。

### 3.2 算法与 KeyGen 参数（`j60/c3.java:481-515` `J(str alias, z=true 需用户认证, bArr challenge, z6=强绑定？)`）

| 情形 | KeyAlgorithm | 曲线 / 参数 | 摘要 | 认证 | 证明 |
|---|---|---|---|---|---|
| `B0(alias) && T()`（reattest 走 ML-DSA） | `ML-DSA-65`（KeyPairGenerator `"ML-DSA-65"`） | 无 EC 参数 | — | 若 `z`：`setUserAuthenticationRequired(true)`；SDK≥30 `setUserAuthenticationParameters(0, 2)`（每用必生物识别）否则 `setUserAuthenticationValidityDurationSeconds(-1)`；`setInvalidatedByBiometricEnrollment(true)` | `setAttestationChallenge(bArr)`（当 `bArr != null`） |
| `B0(alias) && !z6`（reattest 走 P-521） | `EC` | `secp521r1` / `ECGenParameterSpec("secp521r1")` | `SHA-512`（sign `SHA512withECDSA`） | 同上 | 同上 |
| 其余（binding / 无生物识别 / `z6=true`） | `EC` | `secp256r1` | `SHA-256`（`SHA256withECDSA`） | 同上 | 同上 |

- `KeyGenParameterSpec.Builder(alias, 4)`（`4` = PURPOSE_SIGN，`j60/c3.java:481-515`）。
- StrongBox 标志：`if (z6 && SDK>=28) setIsStrongBoxBacked(true)`（同处）。
- `B0(str)`：判断该别名是否应为 ML-DSA 的谓词（`j60/c3.java` `B0`，见 `J`/`K` 引用）。
- `B9(PrivateKey)`（`j60/c3.java:83-97`）：`ML-DSA` → `"ML-DSA-65"`；EC 曲线 field size==521 → `"SHA512withECDSA"`；否则 `"SHA256withECDSA"`。
- `B6(str alias, byte[] msg)`（`:192`）：对 `SHA512withECDSA`/`ML-DSA-65` 先 `sha384(msg)` 再签；用证书公钥 verify 防伪（失败抛 `SignatureException("The key store gave a wrong signature")`）；ECDSA 输出经 `p58.j.J(sig, 132)` 规整（132 字节 r||s）。
- `B7`（`:234`）：首次失败且 `keystore_error != 12` 且耗时 < 240000ms → 重试一次，成功后记 `device_binding_signed_on_second_try`；`B8(bArr)`（`:270`）失败记 `device_binding_sign_failed` 并返回 null。
- `G(z, z6, z10, bArr)`（`:428-466`，synchronized）：
  - 先试 v2（若 `z6 && (T() || z10 || !Z())` → `F(this.H, ...)`）；
  - 失败则 `(z10 && F(W(),...))` 用 TEE binding 钥标 `B33(x,23)`；否则 `F(V(),...)` v1；
  - 若 v2 成功但 `B34()==null`（binding 公钥缺）且存在 `M().B` reattest 别名 → 回退 `W/V`；成功 v2 标 `B33(x,27)`。
- `F(bm, z, bArr)`（`:314-424`）：`ensureKeys`：v1/v2 钥不存在则造；`D(false,null,bm.C)` 得 binding 公钥；`D(true,bArr,bm.B)` 得 reattest 公钥（若已存在或需造）；Android 10 上 reattest 钥造失败会退为只 binding 钥并日志 `Enroll: the reattest key could not be made on Android 10; enrolling with the binding key alone`；`bArr!=null` 时取 `getCertificateChain(bm.B)`，长度 > 1 时拼接所有证书 encoded → `c5.H(concat)` 作为 `b9.G`；异常时日志 `ReattestKeyProvider.ensureKeys failed: ` 并降级（`v2_keys_failed` / `tee_binding_key_failed`）删 B/C 别名返回 null。

### 3.3 StrongBox → TEE 回退（`K(str,z,bArr,z6)`，`j60/c3.java:517-578` 与 `i80/h.java:245-276`）

流程：
1. 条件 `(B0(str) && (T() || !z || !Z())) || str==this.J || (z && C.L())` → 直接 `L(..., strongbox=false)`。其中 `C.L()`=`cx.L()`=`strongbox_refused_reattest_key` 持久标记（上次再认证时 StrongBox 无 operation auth token，错误码 -26 → 直接不再试 StrongBox）。
2. `!z`（无需用户认证的 binding 钥）：`L(..., true)` 试 StrongBox → 失败 `L(..., false)` 回退 TEE；随后用 `L=anthropic.device_binding_test.v1` 测签，失败则建临时 `trusted_device_tee_trial` 钥测签验证 TEE 是否可用，成功记 `device_binding_test_sign_failed`→回退；失败记 `device_binding_test_sign_failed_no_tee_key`。
3. `z`（reattest 钥，需生物识别）：先 `L` 普通；`!Z()` 则直接 `L(...,false)`；否则再试 `L(..., true)`（StrongBox）；失败捕获后日志 `StrongBox keygen failed for the <reattest|device-binding> key; falling back to TEE: `，`L(...,false)`，并 `g81.b1.L(..., "StrongBox keygen failed ...; fell back to TEE")`。
4. `L(z, bArr, c3, str, z6, strongbox)`（`:99` 附近）：`z && bArr!=null` 时先尝试带 `setAttestationChallenge` 造钥，抛异常 → 去 challenge 重造并记 `reattest_key_not_attested`（`An attested reattest key could not be made; made a plain one`）。
5. 测签常量：`anthropic.device_binding_test.v1`（`j60/c3.java:40`；`L` 字段）。

### 3.4 签名编码（`j60.c5`、`j60.q/r`）

- `j60.c5.B`=`anthropic.reattest.v1`，`:10` `C`=`anthropic.reattest_rotate.v1`（前缀字节常量）。
- `c5.C(long ts, String method/path?, String str2)` = `str + "\n" + str2 + "\n" + ts` 的 UTF-8（v1 头签名输入）。
- `c5.F(long ts, String id, byte[] sig)` → map `X-Trusted-Device-Id=id`、`X-Trusted-Device-Timestamp=ts`、`X-Trusted-Device-Signature=c5.H(sig)`。
- `c5.G(byte[] sig)`=v1 签名串（`q45.c.D(D, sig, 0, 6)`，base64 类编码）；`c5.H(byte[] b)`=`q45.c.D(q45.c.H, b, 0, 6)`（hex/base64 变体）；`c5.D(str)` 解 hex 为 32 字节 nonce，否则抛 `Expected 32-byte nonce, got `。
- `j60.d.B` v1/v2 前缀见 §2.6；`q32.b1` 拼接 query 去空项 `join("&")`，字段间 `\0` 分隔。

## 4. 本地持久化（prefs / cookie / 内存）

### 4.1 SharedPreferences 文件

| 文件 | 模式 | 用途 | 证据 |
|---|---|---|---|
| `trusted_device_row_<accountId>` | `MODE_PRIVATE`（明文） | 当前主存储：token、device_id、kid 等 | `j60/cx.java` 构造 `J="trusted_device_row_"+str`；`i80/h.java:277-304` `getSharedPreferences(cx.J,0)` |
| `trusted_device_<accountId>` | 旧加密 prefs（`b8.B(context,name)`） | 旧版存储；迁移到 row 后删除，迁移失败保留并下次重试 | `j60/cx.java` `K="trusted_device_"+str`；`i80/h.java:277-304` |

### 4.2 key 表（`trusted_device_row_<accountId>`）

| key | 类型 | 默认 | 写入点 | 读取点 / 语义 |
|---|---|---|---|---|
| `token` | String | null | `j60/cw.java:462`（`nVarB.H("token", strB35)`） | `cx.M()/D()`；device_token，头部签名与勾选 cookie |
| `device_id` | String | null | `j60/cw.java:463` | `cx.H()` |
| `reattest_kid` | String | null | `j60/cw.java:464-466`（仅非 null 写） | `cx.K()`；再认证请求 `kid` 字段 |
| `device_binding_kid` | String | null | `j60/cw.java:467-468`（仅非 null 写） | `cx.F()`；v2 签名/轮换使用 |
| `uses_v2_keys` | boolean | false（`getBoolean("uses_v2_keys",false)`） | `cw.java:469-473`（`nVarB.D("uses_v2_keys", true)` 或 `K("uses_v2_keys")` 删除/清除） | `cx.M()`/`c3.M()` 选 v2 别名 |
| `uses_tee_binding_key` | boolean | false | `cw.java:474-478`（true 写 / 否则删） | `c3.M()` 选 TEE binding 别名 |
| `device_binding_kid_unavailable_version` | String | null（`j60.cx.G()` 与 `"1.261225.19"` 比较） | `cx.P(true/false)`（`cw.B4:437,490`） | 标记本版本 v2 钥缺 binding_kid 回退 |
| `heal_enroll_attempts` | int | 0（`getInt(...,0)`） | `cx.Q(i)` putInt+apply；`cw.B9` 状态机内增减/清零 | `cw.B8:533-623`（`>=3` 预算耗尽跳过 heal）；`cw.K()` `<3`；`cw.BP:1658-1697` 读计数 |
| `strongbox_refused_reattest_key` | boolean | false | `cw.BS:1741`（`nVarB.D("strongbox_refused_reattest_key", true)`） | `cx.L()`；`c3.K` 用于跳过 StrongBox |
| `uses_legacy_key_aliases` | boolean | false | `j5/c.java:175-183`（迁移时 `nVar.D(..., true)`）；`i54/bb.java:299-313` 按 int/bool 类型补齐 | `c3.V()` 决定用无后缀 legacy 别名 |

- 迁移：`j5/c.java:175-183` 旧记录→新记录写 `token, device_id, reattest_kid, device_binding_kid, device_binding_kid_unavailable_version` 并置 `uses_legacy_key_aliases=true`；`i54/bb.java:299-313` 逐 key 复制并补 `heal_enroll_attempts`(int)、`uses_legacy_key_aliases`(bool)。
- `i80/h.java:277-304`：打开时若 legacy 文件存在且 row 中无 `token`，尝试从加密 legacy prefs `((j60.b)cx.B).C(cx.K)` 复制，失败则保留加密文件并在下次启动重试，日志 `TrustedDeviceTokenStorage: could not copy the encrypted trusted-device row to unencrypted storage; this instance stays unusable, and the encrypted file is kept for the next open to retry`；成功后 `b8.D(cx.K, "TrustedDeviceTokenStorage encrypted-row import ...")`。
- 内存态：`cx.G`=内存 token、`cx.H`=是否有有效行（`cw.B4:482-483`）；`cw.B6/B7/B8/B9` 等状态流字段。

### 4.3 其它持久化 / 清理

- Cookie `__Host-ant_trusted_device`：服务端返回后可能作为 token 来源（`cw.B4:410-423`）；登出/清理时 `cw.H.B.M("__Host-ant_trusted_device")` 删除（`d77/js.java:67-70`，`d43/dk.java:870,888` 也引用）。
- 清理：`d77/js.java` case 2：`z=clearToken`、`z6=clearKeys` 组合——删 cookie；`z&&!z6` → `deleteEntry(c3.M().C)`（只删 binding 别名）；`z6&&!z` → `c3.C()`（删 `M().B` reattest 别名）；`!z&&!z6` → `c3.B()`（删 `V()/H()` 的 B、C 与 `this.J` 全部别名）。
- `j60.cx.C(z)`：`sharedPreferences.edit().clear().apply()`；`z=true` 时删文件并置同步标记。

## 5. 是否上报设备指纹 / 证明

| 项目 | 是否上报 | 说明 | 证据 |
|---|---|---|---|
| 硬件密钥证明（Key Attestation） | 是（条件） | `attestation_blob` = `sha256(拼接(getCertificateChain(reattest 别名) 的全部 encoded))`，仅当证书链长度 > 1 时；否则 null。附加于 E1 注册体与 E4 轮换体。是否真正带 challenge 由 gate `j58.b.K()` 控制（`cw.B5()`）。 | `j60/c3.java:314-424`、`j60/cw.java:504-512`、`d77/st.java:286-300` |
| `attestation_mint_error` | 是（条件） | 仅当 gate `j58.b.K()` 为真且 `b9.G==null` 时填字符串 `"no_token"`；否则 null。 | `d77/st.java:293-299` |
| `platform` | 是 | 固定 `"android"`（注册） / `rotated` DTO 类常量 `H="android"`。 | `d77/st.java:288,300`；`d37/r.java:11` |
| 设备名（`display_name`） | 是 | `i07.bp.BS()` 返回的匿名显示名。 | `j60/cw.java:304` |
| 密钥安全级别 / 内部错误码（诊断） | 是（事件） | 签名失败事件 map：`keystore_security_level`（`c3.B5`：KeyInfo.getSecurityLevel，2=StrongBox）、`keystore_got_no_prompt_proof`（异常消息含 `No operation auth token received`）、`c3.H(th)` 给的 `keystore_error` / `keystore_error_is_transient` / `keystore_internal_error`（正则抽 `internal Keystore code: (-?[0-9]+)`）。 | `j60/cw.java:1754-1777`；`j60/c3.java:41,112,468` |
| IMEI / MAC / ANDROID_ID / Build 字段等常规设备指纹 | **未观察到**（本链路内） | `j60.cw/c3/c5/d/cx`、`j43.h6`、`d77.st` 中未出现 Build.* 或设备标识 API 调用。 | 静态检索范围：上述类 |

## 6. 触发时机

| 时机 | 原因枚举 `c73.mh` | 路径 / 证据 |
|---|---|---|
| 重新登录后 | `POST_RELOGIN` | `cw.B3`（`j60/cw.java:248-275`）：`!cl.CL && B7==NEEDS_RELOGIN_UNTRUSTED` 且无 token 行 → 调 `cw.R(true, POST_RELOGIN, null, cl)`；`cw.B3` 由 `j60.w`、`i10/cg.java:1320`、`j76/bb.java:346` 等协程在“token 缺失/被拒”分支调用 |
| 被动反应式 | `REACTIVE` | `cw.R(true, REACTIVE, null, cont)`，来自 `d45/p.java`（`cw.B0` 的 lambda 包装，`d43/fr.java:54`）、`i10/cg.java:1320`、`j60/w.java:248,394,504`；触发条件：服务端把会话判为 untrusted/stale（`d37.f`），或 `cw.I()`/`J()`/`Q()` 状态流要求 |
| 自愈（无钥/缺 kid） | `HEAL_KEYLESS`、`HEAL_KID_BACKFILL` | `cw.B8`（`j60/cw.java:533-623`）：读 `heal_enroll_attempts`，`z && attempts>=3` 跳过并记 `Heal re-enroll skipped: attempt budget exhausted`；`cw.B9` 铸钥（`j38.v(this,z)`，null → 日志 `Heal re-enroll skipped: key material could not be minted`）→ `cw.B4(true, ...)`；`cw.K()` 判 `B7() && D.M()!=null && D.F()==null && !D.G() && attempts<3`；`cw.BB` 集合决定 heal 结果校验（`no_kid_in_response`） |
| 应用启动到期 | `APP_START_DUE` | 枚举存在（`c73/mh.java:16`）；调用点未定位（**UNKNOWN**）。`d43/bk.java:870,888` 的 cookie 检查与 `j60.cw.H.B.M` 相邻，疑与此相关 |
| 登录新鲜度/步进验证 | `CHAT_STEP_UP` / `VOICE_CHAT_AGENT_STEP_UP` / `CHAT_DEVICE_PICKER` | 枚举存在；仅 `e10/bn6.java:153` 用 `VOICE_CHAT_AGENT_STEP_UP` 构造 `d45.k`；其余调用点未定位（**UNKNOWN**） |
| 注册失败 400-499 | — | `cw.B4:375-377` `BR(true)` 清 token；`fVar==NEEDS_RELOGIN_UNTRUSTED` 时发 `c73.c0(L, mj.UNTRUSTED_DEVICE, null, 12)` 并预留 `B8` 重试槽位 |
| 服务端 invalid key | — | `d77.st.H`（补解 `_scratch_b2/d77_st.java:70-92`）：`trusted_device_invalid_key` 且 v2 钥 → 重造钥包（`z6=false`）重发 E1 一次 |
| 生物识别签名失败（StrongBox） | — | `cw.BS:1724-1746`：keystore 错误 -26 且 StrongBox 级别 → 写 `strongbox_refused_reattest_key=true`，下次 keygen 跳过 StrongBox |
| 登出/切换账号 | — | `d77/js.java` case 2 / case 0 / case 1：删 cookie、按标志删钥、重置状态流 |

- 遥测/事件：`mobile_code_session_reattest_result`、`mobile_code_session_reattest_prompted`、`mobile_code_session_reattest_skipped`（`c73/g7.java:32`、`c73/t.java:38-40`）。
- 门控：`j58.b` 的一组布尔 gate（`K`/`BG`/`L`/`AG`/`B7()`/`M()`/`X()`/`BH()`/`CJ`），由 `g43.q.B(g43.l, j58.b…)` 读取；本块未反查其默认值（**UNKNOWN**）。

## 7. 状态码 / 结果语义（cw.B0 与 cj）

- `cw.R(...)` → `B0(lambda, cont)`（`j60/cw.java:125-210`）：加锁 `this.Z`；若 `B0` 状态变化忽略返回；`cj==1` → `j60.bc_`（成功）；`cj.B33()!=null` → `new j60.bb(f)`（需再登录原因：`d37.f` ordinal+1）；`cj==3` → `j60.bf.CK`（`"Refused"`）；其它 → `j60.bd.CK`（`"Failed"`）。
- `cj(int code, d37.f reason)`（`j60/cj.java`）：`code` 1=成功、2=heal 无 kid、3=无 token/4xx(非5xx)、4=网络/无钥/5xx；`B33()`=reason。
- `BR(z)`：写 `B3` StateFlow（是否有可用 token 行）；`BQ(f)`：写 `Q` StateFlow（NEEDS_RELOGIN 原因）；`BT(...)`/`BV(...)`/`BW(...)` 发事件 `c73.mg`/`c73.c0`/`c73.ft`（`cw.java:1829-1836`）。

## 8. UNKNOWN / 待补证据

1. `j60.cw.BJ`（632 units）、`j60.cw.BN`（522 units）：jadx 跳过，未单类补解；推断 `BJ` 为挑战获取 + 生物识别签名，`BN` 为启动/周期检查协程。
2. `d77.st.invokeSuspend`（2016 units）：JadxOverflowException，未单类补解；其骨架可读（`st.H`/`J`/`M`），heal 的最终决策分支（`st.L` 241 units）未解。
3. `j43.h6.F` 的实际验证端点路径（f87.l 的 `(byte)13` 构造分支）未逐字定位；`j43.h6.C/D` 所用列表端点（推断 `GET auth/trusted_devices` 或类似）未取证。
4. 谁调用 `j60.c3.G`/`cw.R` 的 `APP_START_DUE`、`CHAT_STEP_UP`、`CHAT_DEVICE_PICKER` 触发点未定位。
5. `j58.b` 各 gate 的默认值与远端下发方式未查；`cw.B5()` 返回的 `accountKey`（`j60.cw.K`）具体是什么串未查。
6. `j60.cv` 轮换的调用方未定位（`cw.V(str)` 里出现 `g43.q.B(..., j58.b.M()) && str.equals(D.F())` → 发 `k7((byte)24); F()` 疑与轮换有关）。
7. 再认证挑战的来源（`cw.BL/BJ` → `ck` 构造）未逐字解出。

## 9. 证据索引（补解文件与日志）

- `parts/_scratch_b2/j43_h6.java`（jadx 单类补解 rc=0，12,060 bytes）：`h6.B` 完整反编译（bound_hash 版本 challenge）、`h6.F/G/C/D`。
- `parts/_scratch_b2/d77_st.java`（jadx 单类补解 rc=0，16,655 bytes）：`st.H` 重试逻辑、`st.M` 注册体；`invokeSuspend` 仍跳过。
- `parts/_scratch_b2/j43_h6.log`、`d77_st.log`。

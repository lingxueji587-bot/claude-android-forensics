# Block 6 · Sift Science 事件 payload 构造（Claude Android 1.261225.19 静态逆向）

> 样本：`com.anthropic.claude.apk`（1.261225.19）；源码：`jadx_out2\sources\`；`single\k24_p.java`（k24.p 补解）；`parts\scratch_blk6\e93_fq.java`。全部结论为静态阅读，未运行 APK。

## 0. 结论速览

1. **请求体不是 Sift 标准 `$type/$api_key/$sdk_version` 形态**，而是 Claude 自定义模型经 `q93.c`（kotlinx.serialization JSON 门面）序列化：顶层 `{"data":[MobileEvent,…]}`（`k24\j.java:8` 描述串 `com.anthropic.claude.sift.MobileEventsRequest\ndata\nc:[m1`；`:9,:11-13`）。请求中**没有** `$type`/`$api_key`/`$sdk_version` 键：API key 走 HTTP 头 `Authorization: Basic base64(apiKey)`，`sdk_version="1.3.1"` 只是 device_properties / app_state 里的普通字段（`k24\d.java:34`、`k24\b.java:9`）。
2. **事件只有两种**：`x.APP_STATE("app_state")`、`x.DEVICE("device")`（`k24\x.java:5-6`）。该字符串只作本地桶/遥测标识，不进 MobileEvent（`k24\h.java:5` 描述串无 type 字段）。
3. **一次采集产出两条 MobileEvent**：APP_STATE 事件（`android_app_state` 非空、`android_device_properties=null`，mask=8）与 DEVICE 事件（反向，mask=16），见 §2.3。
4. **`installation_id` 都是 `Settings.Secure android_id`；`user_id` 是当前登录账号 id（或 null / 整条不报）**，见 §3。
5. **开关链**：DI `Z = !g78.b8.B9()`（prefs `third_party_analytics_disabled_for_org` 默认 false；`k17\cl.java:150`、`g78\b8.java:235-239`）；运行时 `M.invoke() = (z && c71.cg.W()) || g81.bf.G`（`b84\g.java:323-324`），为真 → WITHDRAWN（Withheld）→ 整条丢弃。
6. **上报时序**：Activity `onCreate` → `collection` 协程 → 采集 → `k24.q.F()` 入桶/去重/阈值/时间窗 → `k24.p` POST `v3/accounts/{account}/mobile_events`（JSON→gzip）；另有「进程前台布尔 true→false（退后台）」时两桶全量 flush（`f06\hd.java:823-863`）。阈值：APP_STATE 8 条 / 1 分钟；DEVICE 指纹 1 小时去重、阈值 0 即收即发（`k24\q.java:94-95,419-446`）。

## 1. 顶层 JSON 结构（请求体）

```json
{
  "data": [
    { "time": 1735, "user_id": "...", "installation_id": "<android_id>",
      "android_device_properties": { /* 见 2.1 */ }, "android_app_state": null },
    { "time": 1735, "user_id": "...", "installation_id": "<android_id>",
      "android_device_properties": null, "android_app_state": { /* 见 2.2 */ } }
  ]
}
```

| 证据 | 位置 |
|---|---|
| 顶层 `MobileEventsRequest{ data: List<MobileEvent> }` | `k24\j.java:8`（`…MobileEventsRequest\ndata\nc:[m1`）、`:9` 字段、`:11-13` 构造 |
| `MobileEvent{ time, user_id, installation_id, android_device_properties, android_app_state }` | `k24\h.java:5`（`…MobileEvent\ntime\nuser_id\ninstallation_id\nandroid_device_properties\nandroid_app_state\nc:Jn?Tn?Tn?Mn?M`）、`:6-10` 字段、`:12-18` 构造、`:20-22` 合成构造 mask（8→d=null，16→b=null） |
| 序列化入口 | `single\k24_p.java:80` `((q93.c)((q31.p)dVar.CH).getValue()).C(new j(list), g73.r.B(j.class))` |
| JSON 配置 | `q93\c.java:12` `new m(false,…,true,"    ",false,"type",false,true,3,true,400)`；`q93\m.java:38-65` toString 标签：encodeDefaults=false、explicitNulls=true、ignoreUnknownKeys=false、classDiscriminator="type"（本模型无多态，无 `type` 键） |
| 描述串→键名 | `g73\q.java:33-97` 按 `\n` 拆行，第 0 行类名、其余元素名，`:73 N(list.get(i+1), cG != ":")` 注册；`g73\r.java:16-27` 缓存 serializer |

> 待核：`encodeDefaults=false` 且 `sdk_version` 有默认值 `"1.3.1"`（`k24\d.java:49-51`、`k24\b.java:25-27` 的 `a()`），`explicitNulls=true`（null 照常输出）；默认值字段是否被省略列为 UNKNOWN（§8）。

## 2. 子模型字段表

### 2.1 `android_device_properties` — `k24.d`（描述串 `k24\d.java:10`，字段 `:11-25`，构造 `:27-47`）

| JSON 键 | Java 字段 | 取值来源 |
|---|---|---|
| app_name | B | `packageManager.getApplicationLabel(getApplicationInfo()).toString()`（`k24\q.java:185`） |
| app_version | C | `getPackageInfo(getPackageName(),0).versionName`（`k24\q.java:186`） |
| sdk_version | D | 常量 `"1.3.1"`（`k24\d.java:34`） |
| mobile_carrier_name | F | `TelephonyManager.getNetworkOperatorName()`，无电话服务则 null（`k24\q.java:179-187`） |
| mobile_iso_country_code | G | `TelephonyManager.getSimCountryIso()`（`k24\q.java:188`） |
| device_manufacturer | H | `Build.MANUFACTURER`（`:189`） |
| device_model | J | `Build.MODEL`（`:190`） |
| device_system_version | K | `Build.VERSION.RELEASE`（`:191`） |
| android_id | L | `Settings.Secure.getString(resolver,"android_id")`（`:192`） |
| build_tags | M | `Build.TAGS`（`:193`） |
| evidence_files_present | N | 遍历 `k24.m.B`（10 条 root 路径 `k24\m.java:9`），`new File(p).exists()` 为真则收集（`k24\q.java:194-200`） |
| evidence_packages_present | P | 仅 `SDK_INT<30` 时遍历 `k24.m.C`（16 个 root 包名 `k24\m.java:10`），`getPackageInfo(pkg,0)` 不抛 `NameNotFoundException` 则收集（`:201-211`）；否则空表 `q32.b8.CH` |
| evidence_properties | Q | `l.C("getprop")`（`k24\l.java:45-73`）→ 逐行匹配 `k24.m.D` 的 `{[ro.debuggable]→[1],[ro.secure]→[0]}`（`k24\m.java:11`）：不含 key 且含 value 则收集该行（`:212-227`） |
| evidence_directories_writable | R | `l.C("mount")` 每行按空格切（≥4 段），列[1]挂载点、列[3]逗号 flags；含 `rw` 且挂载点匹配 `k24.m.F`（`/system,/system/bin,/system/sbin,/system/xbin,/vendor/bin,/sbin,/etc`，`k24\m.java:12`）则收集（`:228-248`；jadx 显示为 `!b5.C6(...)`，疑取反失真） |
| installed_apps | S | **恒空**：`this.S = q32.b8.CH`（`k24\d.java:46`，空 List 单例 `q32\b8.java:13`） |

### 2.2 `android_app_state` — `k24.b`（描述串 `k24\b.java:7`，字段 `:8-14`，构造 `:16-23`）

| JSON 键 | Java 字段 | 取值来源 |
|---|---|---|
| activity_class_name | B | 触发采集的 Activity 的 `getSimpleName()`（`k24\n.java:26` → `e93\fq` → `q.B(str,cont)`），`new b(str,…)` `k24\q.java:316` |
| sdk_version | C | 常量 `"1.3.1"`（`k24\b.java:9`） |
| battery_level | D | sticky `ACTION_BATTERY_CHANGED` 的 `level/scale`；广播 null 或 level==-1 或 scale<=0 → `-1.0`（`k24\q.java:256-262`） |
| battery_state | F | 同广播 `status`，缺省 `-1L`（`:263`） |
| battery_health | G | 同广播 `health`，缺省 `-1L`（`:264`） |
| plug_state | H | 同广播 `plugged`，缺省 `-1L`（`:265`） |
| network_addresses | J | `NetworkInterface.getNetworkInterfaces()` → 各接口 `getInetAddresses()` → 去 loopback → `getHostAddress().toLowerCase(Locale.ROOT)` 去 `%`（`k24\q.java:267-315`）；`SocketException` → 空列表 |

### 2.3 `MobileEvent` 两条事件的装配

| 事件 | 构造点 | time | user_id | installation_id | device_properties | app_state |
|---|---|---|---|---|---|---|
| APP_STATE | `c75\l.java:709-731` case19（`k24\q.java:324` `new c75.l(this, string, bVar, null, 19)` 经 `b7.B0(P,…)`） | `q.H.D()`（`:715`） | `str21`（`k24.v` 解析） | `(String)this.CK` = android_id（`k24\q.java:317`） | null（mask=8） | `(k24.b)this.CL` |
| DEVICE | `e65\df.java:635-654` case21（`k24\q.java:249-254` `new df(this,d,null,21)` 经 `b7.B0(P,…)`） | `q.H.D()` | `str` | `dVar6.L` = `d.android_id` | `d` | null（mask=16） |

- 两事件 `time` 均取 `q.H.D()`（`g84.c` 接口 `g84\c.java:12` 的 `long D()`）；桶窗口用同一值比较。单位/实现未定位（UNKNOWN）。
- `k24\h.java:20-22`：(i&8)!=0→d=null，(i&16)!=0→b=null。

## 3. user_id 解析与隐私闸门（`k24.v` 三态）

- `k24.t.CK` = `Withheld`（`k24\t.java:5-9`）→ **整条不发出**（`c75\l.java:716-720`、`e65\df.java:635-654` 的 `G(vVar, t.CK)` 门）；
- `k24.s.CK` = `Unnamed`（`k24\s.java:5-9`）→ `user_id=null`（`c75\l.java:721-722`）；
- `k24.r(userId)`（`k24\r.java:5-9`）→ `user_id=CH`；
- `k24.w` 枚举：`CollectNothing(t.CK)` / `NameNobody(s.CK)`（`k24\w.java:4-14`）；DI 绑定 `d53\b1.java:266` → `d53\cd.java:48-49` case10 → `NameNobody`。

**解析器 `i1.bc_` case9（`i1\bc_.java:302-316`）**：
1. `strQ = b8Var.Q()` = prefs `app_last_account_id`（`g78\b8.java:899-905`）；null → `k24.s.CK`。
2. `strG = ((g78.b9)dVar2).B(strQ).G()`：`g78\b9.java:13-15` 取 per-account prefs 包装；`g78\c.java:82-88` `G()` 返回 `dk.B`（账号 id）；null → `k24.w.CH`。
3. `boolG = cgVar.G(strG)`：`c71\cg.java:265-271` 若在 per-key override（`b8Var.B4(str)`）内则 `b8Var.BB(str)`（`:241-245` 否则回落 B9），不在则 **null**。
4. `boolG!=null ? boolG : true` 为 **false** → `new k24.r(strQ)`；否则 `k24.w.CH`（默认 NameNobody→Unnamed，user_id=null；仅 per-key override 显式 false 才报账号 id）。

**闸门 `M.invoke()`**（`k24.q.M`，`k17\cl.java:151` `new b84.g(z, cgVar, bfVar, (byte)20)`）：
- `b84\g.java:323-324` case20：`return Boolean.valueOf((this.CJ && ((cg)this.CK).W()) || ((g81.bf)this.CL).G);`
- `CJ = z` = `last_subscription_level != null`（`k17\cl.java:137`）；`cg.W()`（`c71\cg.java:539-541`）= `!this.M.equals(c4.CK)`；`bf.G` = `g81\bf.java:18` `public volatile boolean G`（置位点未追）。
- 为真时 `c75\l.java:716-719` 把 vVar 置 `k24.t.CK` → 不调 `F()`。`q.C(str)`（`k24\q.java:404-413`）：`!Z → true`；否则 `M.invoke()` 真则 `B0=str` 并返回 true；`n.onActivityCreated`（`k24\n.java:27`）与 `k24\q.java:255` 的 `!C(str)` 以此判定跳过。
- `Z = !b8Var.B9()`（`k17\cl.java:150`、`g78\b8.java:235-239`，key `third_party_analytics_disabled_for_org` 默认 false）→ `:96 this.Z = z`；`F()` 首行 `if(this.Z)`（`:420`）；`p` 重试前 `if(!this.CP.Z) return unit`（`single\k24_p.java:126,150,180`）。
- `N` 门控：`k17\cl.java:152` `new b96(z, f0Var, null)`；`k24\q.java:156 this.N.invoke(bdVar)`；`e10\b96.java:61-65`：`if(CJ||!z) return; ((d43.f0)obj2).B(this)`；`d43\f0.java:8-13` 等 `q69.b7.C()` 的 deferred（完成时机 UNKNOWN）。

## 4. 端点、鉴权、账号/密钥派生

| 项 | 结论 | 证据 |
|---|---|---|
| Base URL | `https://api3.siftscience.com/` | `i80\h.java:340` |
| 路径 | `v3/accounts/{account}/mobile_events` | `single\k24_p.java:76` |
| account | query 参数 `account = ((i67.b)dVar.CJ).B`（= `k24.l.G/H` 的 B 段） | `single\k24_p.java:77`；`k24\l.java:22-23` `G=i67.b("64e6742e35ba4d3981f27c05","99dfa2e716")`、`H=i67.b("64e6742e35ba4d3981f27c08","88af42bf8a")`；`i67\b.java` 字段 B,C |
| 环境选择 | `l04.b.ordinal()==0`（PRODUCTION）→ `l.G`，其余→ `l.H` | `k17\cl.java:140` |
| Authorization | `"Basic " + base64(UTF8(apiKey.C))`：`m90.d` `CM="Basic ".concat(q45.c.D(q45.c.H, b5.C3(bVar.C), 0, 6))`；`q58\b5.java:65 C3`→UTF-8；`q45\c.java:11 H` base64 变体，`:322-327 D` 编码 | `m90\d.java:3023-3030`；`single\k24_p.java:78` |
| 其它头 | `Accept: application/json`；body `Content-Type: application/json` + `Content-Encoding: gzip`；`qVar.B1=true` | `single\k24_p.java:79,104-105` |
| 压缩 | `p85.h.F(str)`（`p85\h.java:513-517` UTF-8 bytes）→ `r18.p`/`bh` gzip | `single\k24_p.java:80-104` |
| 请求体 | `q93.c.C(new j(list), g73.r.B(j.class))` → `{"data":[…]}` | `single\k24_p.java:80` |
| 重试表 | `q.B2 = [0s, 3s, 12s]`（`q59.j`） | `k24\q.java:66-70` |
| 状态处理 | `200→status=1`；`400→status=2`，日志 `"Sift rejected a batch of N <type> event(s) as malformed (HTTP 400)"`（tag `sift`/`rejected`）；其它非 200→按 B2 重试，耗尽→`status=3` + `"Sift answered a batch of N <type> event(s) with a status other than 200 on all 3 tries (last: HTTP X); the batch was dropped"`（tag `sift`/`refused`）；`null→status=4` | `single\k24_p.java:107-208`（163-168、194-205、207） |
| 遥测 | `new z(status, httpStatus, type, batchSize, attempts)` → `CP.L.invoke(z)`（`L = c74.b`）；`k24.z.B32()` → `[status, httpStatus, type.ordinal()+1, batchSize, attempts]` | `k24\z.java:13-27`；`k24\q.java:81` |

## 5. 上报时序

### 5.1 入口与触发

| 步骤 | 结论 | 证据 |
|---|---|---|
| 注册 | App 启动 `k24.l.D(this, q.K())`：`cg.T = new i54.l(…byte21)`；`registerActivityLifecycleCallbacks(n)` | `ClaudeApplication.java:652`；`k24\l.java:75-79` |
| Activity 触发 | `n.onActivityCreated`：`activity instanceof g81.bd` 或 `bf.F` → return；取 `getSimpleName()`；`q.C(simpleName)` 真 → return；否则 `q.D(q.Q,"collection",new fq(qVar,simpleName,null))` | `k24\n.java:20-31` |
| 串行化 | `e93\fq` 先取信号量 `q.R`（`q79.f.B()`），再调 `q.B(simpleName,…)` | `e93\fq.java` byte2 分支；`k24\q.java:87` |
| 采集 | `q.B(str,cont)`（`k24\q.java:131-402`）：`N.invoke` → 电池/网络 → `new b`（`:316`）→ `android_id`（`:317`）→ await B1 `queue memory`（`:318-323`）→ `withLock(P)` `c75.l` case19 发 APP_STATE（`:324-329`）→ 包名/版本/运营商/SIM/Build/android_id/root 证据 → `new d`（`:249`）→ `withLock(P)` `e65.df` case21 发 DEVICE | `k24\q.java:156,177-254,255-398`；`c75\l.java:709-731`；`e65\df.java:635-654` |
| 全量 flush 触发 | `q` 构造 `:98` 启 `j56.b4` case4 → `new q49.b2(); new hd(b2Var, q, …, 11)`，收集 `g51.d.CR`（`g51\d.java:50`）的前台布尔 `g51.b.B`（`e82\b3.java:130-142` B7 发 `((g51.b)obj).B`；`g51\d.java:91-119` onStart→true，`:121-134` onStop→false）。`f06\hd.java:823-863` case22：`if(b2Var3.CH && !zBooleanValue2)` 时对 `W`、`X` 两桶：`H=f.B33(H,null,0L,jD,3)`、clone+clear → `q.D(B7(K.C(),T),"upload",new k24.p(q,list,xType,null))`，有上传则调 `G()`；然后 `b2Var3.CH = zBooleanValue2` | `k24\q.java:98`；`j56\b4.java:212-221`；`f06\hd.java:823-863` |

### 5.2 入桶/去重/阈值 `k24.q.F(g,h,z)`（`k24\q.java:419-446`）

| 桶 | 构造（`:94-95`） | 去重窗 C | 批量阈值 D | 定时窗 F | 去重键 |
|---|---|---|---|---|---|
| `W` = APP_STATE | `new g(x.APP_STATE, 0L, 8, 1min)` | 0 ms | 8（`size>8` 第 9 条） | 1 分钟（`time > H.D + 60000`） | 无（z=false→strB=null） |
| `X` = DEVICE | `new g(x.DEVICE, 1h, 0, 1min)` | 1 小时 | 0（`size>0` 即收即冲） | 1 分钟 | `g40.h.B(json(time=0))` SHA-256 hex |

- 流程：`strB=null`；z==true 时 `strB = g40.h.B(q93.c.C(new h(0L, C, D, F, G), g73.r.B(h.class)))` —— 把 time 置 0 序列化整条 MobileEvent 再 SHA-256 hex（`g40\h.java:12-16`；`g40\b.java` case0 `MessageDigest.getInstance("SHA-256")`；`q58\g.java:412-414 T(byte[])` 按 `:87` 字符表转 hex）。
- 接收条件（`:427`）：`strB==null || !strB.equals(g.H.B) || h.time >= g.H.C + g.C`；DEVICE 同指纹且未满 1h → 丢弃。
- 接收（`:428-429`）：`list.add(h)`；`g.H=f.B33(g.H, strB, h.time, 0L, 4)` → `H.B=strB`、`H.C=h.time`。
- 冲刷（`:430-435`）：`list.size()>g.D || h.time > g.H.D + g.F` → `g.H=f.B33(g.H,null,0L,h.time,3)` → `H.D=h.time`；`listDZ=DZ(g.G)` 并 `clear()`。
- 发送（`:437-443`）：`D(p85.h.B7(this.K.C(), this.T), "upload", new p(this, listDZ, xVar, null))`；末尾总调 `G()`（`:444`）。
- `f` 字段（`k24\f.java:4-10`）：`B`=指纹、`C`=最后接收事件时间、`D`=最后冲刷时间；`B33`（`:13-24`）mask 1/2/4 保留旧值；初始 `H=new f(7,0,0,null)`（`k24\g.java:12`）。

### 5.3 调度与持久化

- `q.D(ctx,name,fn)`（`k24\q.java:415-417`）= `b7.Q(this.J, ctx, 0, new f54.n(fn,this,name,null,29), 2)`；`J = g34.c` scope；`T = new cz(((g34.d)cVar3).CH.CH.C6(b3.CJ))`（`:89`）；`p85.h.B7(ctx,cz)` 合并 CoroutineContext（`p85\h.java:170-172`）。
- 互斥 `P`（采集/发射 withLock）、`Q`（collection 串行）、`S`（queue memory）均 `kVar.C().GT(1,null)`（`:84-88`）；`G()` = `D(this.S,"queue memory", new bg(this,new k(this.W.H.D,this.X.H),null,14))`（`:448-450`）→ `c65\bg.java:257-260` → `k24.l.F` → `e65\df.java:621-634` case20 写 DataStore。
- DataStore 名 `"sift_queue"`：`q.V = q31.j.F(new c65.r(h02.d, byte9))`，`c65\r.java:36-37` → `dVar.B("sift_queue")`（`h02\d.java:12` 返回 `t5.h`）。
- 键（`k24\l.java:18-20`）：`B="app_state_last_upload_ms"`、`C="device_event_time_ms"`、`D="device_fingerprint"`；接口 `k24.l`（abstract class，静态方法）。
- 读恢复 `k24.l.B`（`:25-43`）→ `new k(app_state_last_upload_ms或0, new f(4, device_event_time_ms或0, 0L, fingerprint))`。
- 冷启动恢复 `c70\m.java:299-314` case19（`i80\h.java:336-338` case18 启动 `c70.m` byte19；经 `B1.getValue()` 在 `k24\q.java:318-323` 被 await）：`q.W.H = new f(3,0L,k.B,null)` → W: B=null,C=0,D=app_state_last_upload_ms；`q.X.H = k.C`（B=fingerprint,C=device_event_time_ms,D=0）。
- **队列内容不落盘**（只持久化 3 个标量）。

### 5.4 文字时序

```
App 启动 ─► k24.l.D 注册 n(ActivityLifecycleCallbacks)                  (k24.l:75-79)
        └─► q 构造: W{APP_STATE,0,8,1min}; X{DEVICE,1h,0,1min}; 启 hd 收集前台布尔流; queue memory 恢复 (k24.q:91-98)
Activity onCreate ─► n.onActivityCreated → q.D(Q,"collection",fq)      (k24.n:20-31)
   └─► fq: 取 R → q.B(simpleName)                                       (e93.fq)
         ├─ N.invoke (b96: z 时等 f0 deferred)                           (k24.q:156)
         ├─ 采 app_state: 电池/网络 → new b → android_id → await B1 → withLock(P) c75.l#19 → F(W, h, false)
         │      └─ M.invoke()==true → Withheld 丢弃；否则 入桶           (c75.l:709-731)
         └─ 采 device: 包名/版本/运营商/SIM/Build/android_id/root 证据 → new d → withLock(P) e65.df#21 → F(X, h, true)
                └─ M.invoke()==true → Withheld 丢弃；否则 入桶           (e65.df:635-654)
F(g,h,z): if(!Z) return; [X 算指纹]; 去重判定; 入队; 更新 f; size>D 或 time>H.D+F → 清空 → launch k24.p; G() 落盘
前台布尔 true→false(退后台) → hd#22: 两桶非空则全量 clone/clear 各自 launch k24.p  (f06.hd:823-863)
k24.p: POST https://api3.siftscience.com/v3/accounts/{account}/mobile_events?account=…
       Authorization: Basic b64(apiKey); Accept: application/json; body gzip({"data":[…]})
       200→z(1); 400→z(2) 放弃; 其它→重试 [0s,3s,12s]; 耗尽→z(3); null→z(4)
```

## 6. k24 包职责全表（20 类）

| 类 | 职责 | 证据 |
|---|---|---|
| `q` | 核心：采集 B、入桶 F、闸门 C、launch D、落盘 G、重试表 B2 | `k24\q.java` |
| `p` | 上传协程：构 POST、gzip、状态码、重试、遥测 z | `single\k24_p.java:60-209` |
| `l` | 常量（prefs 键、环境密钥 G/H）、B 读恢复、C 执行 getprop/mount、D 注册回调、F 写 prefs | `k24\l.java:18-95` |
| `d` | 模型 AndroidDeviceProperties（15 字段，installed_apps 恒空） | `k24\d.java:9-52` |
| `b` | 模型 AndroidAppState（7 字段） | `k24\b.java:6-28` |
| `h` | 模型 MobileEvent（5 字段，mask 合成构造） | `k24\h.java:4-23` |
| `j` | 模型 MobileEventsRequest{data} | `k24\j.java:6-14` |
| `x` | 枚举 app_state/device | `k24\x.java:4-13` |
| `g` | 桶：type B、去重窗 C、阈值 D、定时窗 F、队列 G、状态 H | `k24\g.java:6-21` |
| `f` | 桶状态：指纹 B、最后接收时间 C、最后冲刷时间 D；B33 copy-with-mask | `k24\f.java:4-31` |
| `k` | 落盘载体 (long app_state_last_upload_ms, f) | `k24\k.java:4-12` |
| `z` | 上传遥测事件 | `k24\z.java:6-28` |
| `m` | root 检测常量：B 10 条 su 路径、C 16 个包名、D 2 条 getprop 键值、F 7 个挂载目录 | `k24\m.java:8-13` |
| `n` | ActivityLifecycleCallbacks.onActivityCreated → collection | `k24\n.java:11-56` |
| `c` | DI 工厂（Context 注入），B() 构造 o22.m，无周期逻辑 | `k24\c.java:12-38` |
| `v`/`r`/`s`/`t`/`w` | user_id 三态：v 接口；r(userId)；s=Unnamed；t=Withheld；w 枚举 CollectNothing→Withheld / NameNobody→Unnamed | `k24\v.java:4`、`r.java:4-21`、`s.java:4-11`、`t.java:4-11`、`w.java:4-14` |

## 7. 关键外部依赖

- `m90\d.java:3023-3030`：Sift 客户端字段 `CH`(JSON provider)、`CJ`(i67.b)、`CM`(Basic 头)、`CK`、`CL`、`CN`；`:1445-1511` `C5(resp,cont)` 取 Integer 状态码（bad code 未读）。
- `q93\c.java:11-70` + `q93\m.java:38-65`；`g73\q.java:33-97`、`g73\r.java:16-27`、`g73\c.java:7-90`。
- `i1\bc_.java:302-316`、`g78\b8.java`、`g78\b9.java`、`g78\c.java:82-88`、`c71\cg.java`、`b84\g.java:323-324`、`g81\bf.java`、`e10\b96.java`、`d43\f0.java`、`k17\cl.java:137-158`。
- `i80\h.java:340`；`g40\h.java:12-16`、`q58\g.java:412-414`。

## 8. UNKNOWN / 未核实项

1. `g84.c.D()` 时间单位/实现（仅接口 `g84\c.java:12`，实现类未定位）。
2. `encodeDefaults=false` + `explicitNulls=true` 下 `sdk_version`（有默认值 `"1.3.1"`）是否被线上省略；描述串 `k0` 类型标记未经字节码核对。
3. `m90.d.C5` 取状态码细节（jadx 坏码未补解）。
4. `c71.cg.W()` 的 `this.M` 与 `c4.CK` 语义；`g81.bf.G` 的置位点与含义；`k17\cl.java:137` 的 `z`（last_subscription_level != null）语义。
5. `e10.b96`/`d43.f0` 等待的 deferred 由谁何时完成。
6. `q.B` 内 APP_STATE 与 DEVICE 两条事件的精确先后（`k24\q.java:149-400` jadx 重复块；按 label 推断 APP_STATE 先、DEVICE 后）。
7. `k24\q.java:237` mount 匹配 `!b5.C6(...)` 取反是否 jadx 失真（按「挂载点含 m.F 之一」叙述）。
8. `l.C("getprop")`/`l.C("mount")` 权限受限时的实际字段值（静态仅确认 `IOException → b8.CH`，`k24\l.java:70-72`）。
9. `f06.hd` 其余 case 与 `q49.b2` 除前台布尔外的用途未全读。
10. `c65.bg` byte8 写入完成后的后续动作未读。

---
*子代理 blk6-sift · 只读静态分析。*
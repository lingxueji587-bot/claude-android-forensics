# Block 5 — Claude Android 1.261225.19 设备信号注册表（静态逆向）

范围：`h44.l(i)` 0..28 全表、`f47.dp3.B4(Context)` → `f12.bh` 全部 44 个注册 key、`f12.bh` 的 CB/BJ/CF/BL 语义、`h47.z.B` 求值链、`f47.dp3` 其余静态方法一览。
证据根：`claude_apk_20261229/jadx_out2/sources/<pkg>/<cls>.java`（行号=该文件行号），字节码=androguard 对 `extracted_v2/classes3.dex` 的 `Lh44/l;->invoke()` 逐指令解析（iN=指令序号，uN=code unit 偏移）。

## 结论先行

1. **`h44.l` 实际是 29 个 case（0..28）+ default**：packed-switch payload `size=29, first_key=0`（字节码 u610..u611、keymap 见 §1 表）。Java 源码里看似「case 29」的 `Build.HARDWARE` 其实是 **default 分支**（字节码 i6/u10，即 switch 后的第一条指令）。
2. **`h44.l` 的 case 18/19 不是常量 false**：jadx 的「z 恒 false」是反编译失真；字节码是标准 `for p in list: if File(p).exists(): return true; return false`（i133-159、i160-188，分支解析见 §6）。
3. **`B4` 注册 44 个 key**，每个值都是 `q48.b` lambda，最终输出统一是 kotlinx.serialization 的 JsonElement（`q93.q` 标量 / `q93.f` 数组）或 null；`f12.bh.CH`=注册表（LinkedHashMap key→lambda），`f12.bh.CJ`=求值缓存（ConcurrentHashMap key→`q31.m`(值或`q31.l`异常)）。
4. **信号来源分五类**：Build 静态字段（21 项）、Settings/系统服务（adb_enabled、boot_count、android_id、SIM 状态、VPN、代理、锁屏、内存、传感器、显示）、`/proc/cpuinfo`、`/sys/.../cpufreq`、EGL/GLES、MediaCodecList、File.exists 探针（su、qemu-props）。
5. **谁调 `B4`**：全 7 dex 只有 1 处调用——`h47.z.B`（classes2.dex，`Lh47/z;->B`，instr 30）。这是唯一端口。

---

## 1. `h44.l(byte CH)` 全表（`jadx_out2/h44/l.java:36-219`；字节码 keymap 一一对上）

| i | 分支 | 来源 / 计算 | 返回类型 | jadx 行 | 字节码 case 目标 |
|---|---|---|---|---|---|
| 0 | null | — | null | L37-38 | i317 u608 `return-object v3`(v3=0) |
| 1 | `new h46.w(false)` | 常量对象 | h46.w | L39-40 | i314 u602 new-instance |
| 2,3 | null | — | null | L41-43 | i313/i312 u601/600 |
| 4 | `Unit.B` | kotlin.Unit | Unit | L44-45 | i311 u598 sget-object |
| 5 | null | — | null | L46-47 | i310 u597 |
| 6 | `Build.PRODUCT` | Build | String | L48-49 | i308 u594 |
| 7 | `Build.BOARD` | Build | String | L50-51 | i306 u591 |
| 8 | `Build.BOOTLOADER` | Build | String | L52-53 | i304 u588 |
| 9 | `Build.ID` | Build | String | L54-55 | i302 u585 |
| 10 | `Build.VERSION.RELEASE` | Build | String | L56-57 | i300 u582 |
| 11 | `Build.VERSION.SECURITY_PATCH` | Build | String | L58-59 | i298 u579 |
| 12 | `q32.t.S(Build.FINGERPRINT)` | singletonList | List<String> | L60-61 | i294 u572 |
| 13 | `Build.getRadioVersion()` | Build | String | L62-63 | i291 u567 |
| 14 | API>=29：`Build.getFingerprintedPartitions()`；每个分区 → `name(白名单 h47.m.F else "other") + ":" + h47.m.D(substringBeforeFirst('/', q58.x.FG(':', fp))) + "/" + h47.m.C(substringAfterFirst('/', …))`；`DG`(去重)后 `DM(...,12)` 截断 12 条；API<29 → null | Build.Partition | List<String> | L64-88 | i232 u448 |
| 15 | `Build.SUPPORTED_ABIS` 过滤到 `{arm64-v8a, armeabi-v7a, armeabi, x86, x86_64, riscv64}` | Build | List<String> | L89-102 | i205 u394 |
| 16 | API>=31 `Build.SOC_MANUFACTURER` else null | Build | String/null | L103-107 | i200 u385 |
| 17 | `android.system.Os.uname().release` 用 `h47.m.D`(正则 `^\d+\.\d+(\.\d+)?(-android\d+)?`) `C(0, rel)` 取匹配，无匹配 → null | 系统 API | String/null | L108-115 | i189 u363 |
| 18 | 若 `/system/bin/su`、`/system/xbin/su`、`/sbin/su`、`/su/bin/su` 任一 `File.exists()` → true，否则 false（**见 §6 字节码订正**） | 文件系统探针 | Boolean | L116-128（反编译失真） | i160 u307 |
| 19 | 若 `/vendor/bin/qemu-props`、`/system/bin/qemu-props` 任一 `File.exists()` → true，否则 false | 文件系统探针 | Boolean | L129-141（反编译失真） | i133 u255 |
| 20 | `Debug.isDebuggerConnected()` | 系统 API | Boolean | L142-143 | i128 u246 |
| 21 | API>=31 `Build.SOC_MODEL` else null | Build | String/null | L144-148 | i123 u237 |
| 22 | `new h47.l(q44.n.N(new File("/proc/cpuinfo")))` CPU 信息对象（见 §1.1） | 文件 | h47.l | L149-150 | i115 u220 |
| 23 | `Build.MODEL` | Build | String | L151-152 | i113 u217 |
| 24 | `new MediaCodecList(1).getCodecInfos()` 逐个 `getName()` 收集 | 系统 API | ArrayList<String> | L153-162 | i96 u183 |
| 25 | 缓存 `dp3.M`（q31.k）：`EGL14.eglGetDisplay(0)`→initialize→chooseConfig→createContext→createPbufferSurface→makeCurrent 成功则 `new q31.k(GLES20.glGetString(7936), glGetString(7937))`，失败/异常 → null；非 null 写回 `dp3.M` | EGL/GLES | q31.k(null 可) | L163-210 | i14 u22 |
| 26 | `Build.DEVICE` | Build | String | L211-212 | i12 u19 |
| 27 | `Build.MANUFACTURER` | Build | String | L213-214 | i10 u16 |
| 28 | `Build.BRAND` | Build | String | L215-216 | i8 u13 |
| default（含 29 及任意其他值） | `Build.HARDWARE` | Build | String | L217-218 | i6 u10（switch 后首指令） |

### 1.1 `h47.l`（/proc/cpuinfo 解析对象）

- 字段 `B`：全部 key:value 行（`q31.k(CH=键, CJ=值小写)`）列表。
- 字段 `C`：CPU implementer:part 列表——按 `h47.m.B`(正则 `0x[0-9a-f]{1,8}:0x[0-9a-f]{1,8}`, `h47/m.java:7`) 过滤、distinct、take 16、空→null。
- 字段 `D`：Features/flags 列表——按 `h47.m.C`(正则 `[a-z0-9_]{1,24}`, `h47/m.java:8`) 过滤、distinct、take 160、空→null。

### 1.2 `h47.m` 清洗/白名单（`h47/m.java`）

| 方法 | 语义 | 行 |
|---|---|---|
| `B(String)` | null→null；`q58.x.FQ(128, s)` 截断 128；空→null；任一 char <32 或 >=127→null；否则原串 | L12- |
| `C(String)` | 仅 `release-keys`/`test-keys`/`dev-keys` 保留，否则 `"other"` | L29- |
| `D(String)` | 仅 `user`/`userdebug`/`eng` 保留，否则 `"other"` | L39- |
| `F` 集合 | `{system, system_ext, system_dlkm, product, vendor, vendor_dlkm, odm, odm_dlkm, bootimage}` | L10 |
| 正则 `B/C/D` | `0x[0-9a-f]{1,8}:0x[0-9a-f]{1,8}` / `[a-z0-9_]{1,24}` / `^\d+\.\d+(\.\d+)?(-android\d+)?` | L7-9 |

### 1.3 其它 lambda 容器（不在 h44.l，但进入同一张表）

| 类 | 结构 | 说明 |
|---|---|---|
| `h47.p(byte)` | `h47/p.java:18-25` | 0→`Build.TYPE` 经 `m.D`；1→`Build.TAGS` 经 `m.C`；2→`Build.VERSION.SDK_INT` (Integer)。其它 case 是无关合并代码 |
| `h47.q(Context, byte)` | `h47/q.java:30-` | 0→`pm.hasSystemFeature("android.hardware.type.pc")`；1→`hasSystemFeature("org.chromium.arc")`（extends q49.n，合并类） |
| `d42.fm(Context, byte)` | `d42/fm.java:196-248` | 11 adb_enabled；12 isDeviceSecure；13 TRANSPORT_VPN；14 defaultProxy!=null；15 getSimState；16 boot_count；17 android_id；18 totalMem/MAX_EVENT_SIZE_BYTES；19 选 Display（条件见 §4 表）；20 SensorManager.getSensorList(-1)→`name|vendor` 列表 |
| `d71.l(int, byte)` | `d71/l.java:51-79` | 6→`Integer.valueOf(核数)`；7→对 cpu0..`min(cpus,32)` 读 `/sys/devices/system/cpu/cpu{i}/cpufreq/cpuinfo_max_freq` 解析为整数列表，非空且含非 0 才返回，否则 null；8 为单核版本 |
| `h34.cr(Object, byte)` | `h34/cr.java:160-183` | 19→取 `fm(17)` 值→trim→非空则 `sha256hex("app-report-id/v1:android_id:" + s)`；20→把 List<Number> 转 q93 数组(Long) |
| `h47.n(q31.h, byte)` | `h47/n.java:29-61` | 0→`dr6.BB(h)` 解包成 `h47.l` 取 `.C`；1→`.D`；2→API>=31 且 Display/DeviceProductInfo 非空→`manufacturerPnpId + "|" + (name?: "")`；3→`getSupportedModes()` 每项 `WxH@refresh(q51.c.D)`，DG 去重、DM 32；4→`q31.k.CH`（GL_VENDOR）；5→`q31.k.CJ`（GL_RENDERER） |

---

## 2. `h47.cp`（值包装/类型转换）与 `h34.cr`

`h47/cp.java:24-85`：`cp(q48.b CJ, byte CH).invoke()` 先调内层 lambda，再按 case 包装成 JSON 值：

| case | 输入 | 处理 | 输出（`q93.*`） |
|---|---|---|---|
| 0 | List | null→null；`DG(list)`(去重) → `C9("\n")` join → `g40.h.B(str)` = SHA-256 小写 hex | `q93.q.D` String |
| 1 | Number | null→null；`Long.valueOf(longValue())` | `q93.q.C` Long |
| 2 | String | null→null；`m.B` 清洗，null（被拒）→null | `q93.q.D` |
| 3 | Boolean | null→null | `q93.q.B` |
| 4 | List | null→null；逐个 `m.B` 过滤掉 null，再逐个 `q93.q.D` | `q93.f`（JsonArray） |
| 5 | 任意 | try invoke；catch Exception/LinkageError → `new q31.l(e)`；返回 `new q31.m(结果)`（Result 包装，供 `dr6.BB` 解包：成功返回值，失败 throw） | `q31.m`（中间态） |

`g40.h.B(String)` = `MessageDigest("SHA-256")` over UTF-8 → `q58.g.T` hex，小写 64 字符（`g40/b.java` case 0；`q58/g.java:412`）。

`h34/cr` case 19（`h34/cr.java:160-170`）：`str==null→null`；`q58.x.FW(str)` trim 后长度 0→null；否则 `q93.q.D(g40.h.B("app-report-id/v1:android_id:".concat(trimmed)))`。**注意有带前缀域的盐前缀，不是裸 SHA(android_id)**。

---

## 3. `f12.bh` 字段/方法语义（`jadx_out2/f12/bh.java`，classes4.dex，混淆合并类）

| 成员 | 行 | 语义 |
|---|---|---|
| `Object CH` | — | B4 内置为 `LinkedHashMap<String, q48.b>`：注册表（key → lambda 定义），保持注册顺序 |
| `Object CJ` | — | B4 内置为 `ConcurrentHashMap<String, q31.m>`：求值缓存（key → `q31.m(值)` 或 `q31.m(q31.l 异常)`） |
| `BJ(String, q48.b)` | L343-345 | `((LinkedHashMap)CH).put(key, lambda)` 原样注册 |
| `CF(String, q48.b)` | L1292-1294 | `BJ(key, new h47.cp(lambda, 2))` → String 型 |
| `BL(String, q48.b)` | L383-385 | `BJ(key, new h47.cp(lambda, 3))` → Boolean 型 |
| `CB(Set set)` | L1185-1238 | 取 `CH.keySet ∩ set`；对每个 key 查 `CJ.get(key)`：成功（`m.CH` 非 `q31.l`）→ `q93.p` 值包装成 `q31.k(key, p)` 收集，`q32.bj.BN` 转 **Map<String, q93.p>**；`CJ` 中缺失或失败（`m==null` 或 `q31.l`）→ 进 **失败 key 列表** `q32.b1.DZ(...)`；返回 `new h47.r(map, failedList, null)` |

`h47.r`（`h47/r.java:7-27`）：字段 `B`=Map、`C`=List、`D`=c7；**方法名与字段错位**：`B()`→List（失败 key），`C()`→c7，`D()`→Map。`h47.z.B` 返回 `new h47.r(r.D(), r.B(), c7状态)`，即 `h47.r.B`=结果 Map、`h47.r.C`=失败 key 列表。

### 3.1 求值链（`single/h47_z.java:40-105`，`jadx_out2/h47/z.java` 是 skipped 坏码）

1. `h47.z.B(d11.p pVar, q48.b bVar, d57.b8 cont)` 在 instr 30 调 `dp3.B4(context)` 拿到新的 `f12.bh`（CH/CJ 都是新实例）。
2. 协程体 `h03.m(bh, pVar, (byte)2)`（`jadx_out2/h03/m.java` case 2）：`Set set = ((d11.p)this.CN).C`；遍历 `bh.CH.entrySet()`，遇到 `set.contains(key)` 且协程活跃（`q69.b7.N`）时：`v = lambda.invoke()`（catch Exception/LinkageError→`q31.l`），`bh.CJ.put(key, new q31.m(v))`；**每轮只算一个 key 就 break**，由外层循环重复驱动（惰性、可中断）。
3. `h47.z.B` 调 `bh.CB(pVar.F())` 汇总已算出的结果与失败 key。`d11.p`（`d11/p.java:10-31`，classes5.dex）：`B`=id 串，`C`=key 集合（Set），`D=F=G=null`；`F()` 返回 `C`，`C()` 返回 `B`。
4. 同一方法还起了 `Thread h47.x` 读 assets `tables.bin` 做证书/远端校验，只影响 `c7` 状态（结果不混入设备信号值），不展开。

---

## 4. `f47.dp3.B4(Context)` → `f12.bh` 全部 44 个 key（`jadx_out2/f47/dp3.java:253-320`）

说明：`BJ`=注册已包装的 lambda；`CF(x)`=`BJ(new cp(x,2))` → String；`BL(x)`=`BJ(new cp(x,3))` → Boolean。局部 byte 变量只在 `B4` 内部作选择器：`b=1, b49=16, b61=0, b83=6, b93=7, b100=11, b101=12, b102=13, b103=4, b104=17, b105=18, b106=19, b107=20, b108=5`（L257-301）。表中「最终类型」指 lambda 返回的 JsonElement。

| # | key (hex) | 行 | 注册 | lambda | 来源 | 最终类型 | 备注 |
|---|---|---|---|---|---|---|---|
| 1 | 65d0ab | L258 | BJ cp(p(2),1) | SDK_INT | Build.VERSION.SDK_INT | q93.q.C(Long) | 永 non-null |
| 2 | 202b06 | L260 | CF l(16) | SOC_MANUFACTURER | Build | q93.q.D | API<31→null |
| 3 | b15a9a | L261 | CF l(21) | SOC_MODEL | Build | q93.q.D | API<31→null |
| 4 | a0ac3e | L262 | CF l(23) | MODEL | Build | q93.q.D | |
| 5 | 48c782 | L263 | CF l(26) | DEVICE | Build | q93.q.D | |
| 6 | 3f76ec | L264 | CF l(27) | MANUFACTURER | Build | q93.q.D | |
| 7 | c70412 | L265 | CF l(28) | BRAND | Build | q93.q.D | |
| 8 | 4f0a13 | L266 | CF l(29) | HARDWARE（default 分支） | Build | q93.q.D | |
| 9 | 827252 | L268 | CF p(0) | m.D(Build.TYPE) | Build | q93.q.D | 三值白名单→other |
| 10 | 813462 | L269 | CF p(1) | m.C(Build.TAGS) | Build | q93.q.D | 三值白名单→other |
| 11 | 71d698 | L271 | CF l(6) | PRODUCT | Build | q93.q.D | |
| 12 | 84cfa5 | L273 | CF l(7) | BOARD | Build | q93.q.D | |
| 13 | 5a859c | L274 | CF l(8) | BOOTLOADER | Build | q93.q.D | |
| 14 | d4cb5e | L275 | CF l(9) | ID | Build | q93.q.D | |
| 15 | 7ff26c | L276 | CF l(10) | VERSION.RELEASE | Build | q93.q.D | |
| 16 | 0132bd | L278 | CF l(11) | VERSION.SECURITY_PATCH | Build | q93.q.D | |
| 17 | 0944b8 | L280 | BJ cp(l(12),0) | FINGERPRINT → 列表去重 join "\n" → SHA-256 hex | Build | q93.q.D | 见 §2 case0 |
| 18 | 87ce82 | L282 | CF l(13) | getRadioVersion() | Build | q93.q.D | |
| 19 | 2b9c60 | L284 | BJ cp(l(14),4) | getFingerprintedPartitions() → 条目列表 | Build | q93.f(List<String>) | API<29→null；最多 12 |
| 20 | 626436 | L285 | BJ cp(l(15),4) | SUPPORTED_ABIS 白名单过滤 | Build | q93.f | |
| 21 | e739cc | L287 | CF l(17) | Os.uname().release 正则截取 | 系统 API | q93.q.D | 无匹配→null |
| 22 | 97dfbc | L289 | BL l(18) | su 路径任一存在 | 文件系统 | q93.q.B | 字节码订正见 §6 |
| 23 | 419372 | L291 | BL l(19) | qemu-props 存在 | 文件系统 | q93.q.B | 同上 |
| 24 | 06f0da | L292 | BL fm(ctx,11) | Settings.Global adb_enabled != 0 | Settings | q93.q.B | |
| 25 | 855209 | L294 | BL l(20) | Debug.isDebuggerConnected() | 系统 API | q93.q.B | |
| 26 | c8c9be | L295 | BL fm(ctx,12) | KeyguardManager.isDeviceSecure() | 系统服务 | q93.q.B | |
| 27 | 586166 | L296 | BL fm(ctx,13) | NetworkCapabilities.hasTransport(4=VPN) | 系统服务 | q93.q.B | activeNetwork 可空 |
| 28 | 57934d | L297 | BL fm(ctx,14) | ConnectivityManager.getDefaultProxy()!=null | 系统服务 | q93.q.B | |
| 29 | d2d346 | L298 | BJ cp(fm(ctx,15),1) | TelephonyManager.getSimState() | 系统服务 | q93.q.C(Long) | |
| 30 | efcaf5 | L299 | BJ cp(fm(ctx,16),1) | Settings.Global `boot_count` → Long | Settings | q93.q.C(Long) | 缺失→null |
| 31 | de321d | L300 | BJ cr(fm(ctx,17),19) | Secure `android_id`→lower→加前缀→SHA-256 hex | Settings | q93.q.D | 见 §2 |
| 32 | dbc937 | L304 | BJ cp(n(hVarC,0),4) | /proc/cpuinfo 的 implementer:part 列表 | 文件 | q93.f | hVarC 懒加载 h44.l(22) |
| 33 | 7aeca4 | L305 | BJ cp(n(hVarC,1),4) | /proc/cpuinfo Features/flags | 文件 | q93.f | 同上 |
| 34 | fd51ca | L306 | BJ cp(d71.l(cpus,6),1) | availableProcessors() | 系统 API | q93.q.C(Long) | |
| 35 | 7b45d9 | L307 | BJ cr(d71.l(cpus,7),20) | 每核 cpufreq/cpuinfo_max_freq (kHz) | 文件 | q93.f(List<Long>) | 至多 min(cpus,32) 项；全 0/无→null |
| 36 | 2fe5ed | L308 | BJ cp(fm(ctx,18),1) | ActivityManager.MemoryInfo.totalMem / SentryOptions.MAX_EVENT_SIZE_BYTES | 系统服务 | q93.q.C(Long) | |
| 37 | f84887 | L309 | BL q(ctx,0) | hasSystemFeature("android.hardware.type.pc") | PackageManager | q93.q.B | |
| 38 | 9ffb94 | L310 | BL q(ctx,1) | hasSystemFeature("org.chromium.arc") | PackageManager | q93.q.B | |
| 39 | 4d8a17 | L312 | CF n(hVarC2,2) | `manufacturerPnpId|name` | Display/DeviceProductInfo | q93.q.D | hVarC2 懒加载 fm(ctx,19)；API<31→null |
| 40 | a39071 | L313 | BJ cp(n(hVarC2,3),4) | 显示模式 `WxH@refresh` 去重截 32 | Display | q93.f | |
| 41 | 001cd7 | L314 | BJ cp(fm(ctx,20),0) | 传感器 `name|vendor` 列表 SHA-256 hex | SensorManager | q93.q.D | 列表为空/哈希前判空 |
| 42 | 2ad373 | L315 | BJ cp(l(24),0) | MediaCodec 名称列表 SHA-256 hex | MediaCodecList | q93.q.D | |
| 43 | 052b31 | L317 | CF n(hVarC3,4) | GL_VENDOR = glGetString(7936) | EGL/GLES | q93.q.D | hVarC3 懒加载 h44.l(25) |
| 44 | 7b3c8b | L318 | CF n(hVarC3,5) | GL_RENDERER = glGetString(7937) | EGL/GLES | q93.q.D | |

懒加载中间层（L302/L311/L316）：`hVarC/hVarC2/hVarC3 = q31.j.C(3, new h47.cp(源, 5))` → `q31.p`(synchronized LazyImpl)，首次 `getValue()` 调内层 cp case 5（try/catch 包成 `q31.m`），`dr6.BB(q31.h)` 再 `((q31.m)h.getValue()).CH` 解包、遇 `q31.l` 抛异常（`dr6/dr6.java:426-430`）。这样 EGL/Display 只在对应 key 真被请求时才初始化。

`q31.k` 字段顺序由字节码确认：`new q31.k(GLES20.glGetString(7936), GLES20.glGetString(7937))`（h44.l i180）→ `CH`=GL_VENDOR、`CJ`=GL_RENDERER（n.java:50-60 case 4/5）。

---

## 5. 文件/产物清单

| 路径 | 内容 |
|---|---|
| `parts/scratch_blk5/scan_b4.py` | 全 dex 扫 `dp3.B4` 调用者（结果：唯一 `h47.z.B` instr 30） |
| `parts/scratch_blk5/dump_h44l.py` → `h44_l_dump.txt` | h44.l.invoke() 指令列表（320 条） |
| `parts/scratch_blk5/sym2_h44l.py` → `h44_l_symbols2.txt` | 解析 packed-switch payload，key 0..28 → 目标指令 |
| `parts/scratch_blk5/br_h44l.py` | case 18/19 分支目标解析（订正 jadx 失真） |
| `parts/scratch_blk5/resolve_h44l.py` → `h44_l_resolve.txt` | 原始 code units（672 units） |
| `parts/scratch_blk5/digest_dp3.py` → `dp3_digest.txt` / `heads_dp3.py` → `dp3_heads.txt` | dp3 58 个方法的常量/调用面/开头语句摘要 |

---

## 6. 字节码核对记录（h44.l）

- **switch 形态**：`packed-switch v13, +0x25b`（i5/u7），payload 位于 u610：`ident=0x0100, size=29, first_key=0` → 只有 0..28 的 case 表，**没有 case 29**；`switch` 指令下一条 i6/u10 `sget-object Build.HARDWARE` 即 **default 目标**（javac 对 `case 29` 与 default 会合并，jadx 源码写 `default:` 是对的，`h44.l(b=29)` 落在 default）。
- **key→目标**：0→u608, 1→u602, 2/3→u601, 4→u598, 5→u597, 6→u594, 7→u591, 8→u588, 9→u585, 10→u582, 11→u579, 12→u572, 13→u567, 14→u448, 15→u394, 16→u385, 17→u363, 18→u307, 19→u255, 20→u246, 21→u237, 22→u220, 23→u217, 24→u183, 25→u22, 26→u19, 27→u16, 28→u13（与 `h44_l_symbols2.txt` 的 CASE 标注一致）。
- **case 18（su 探针）实为动态判定**：i160-i167 构造 `q32.t.T("/sbin/su", "/su/bin/su", "/system/bin/su", "/system/xbin/su")`；i168 `isEmpty()`；i170 `if-eqz → i173`（非空进循环）；i171-172 空表→`v1=v2(=0)`→`goto i186`；i175 `hasNext` 为假（i177 分支 → u329 = i171）→ v1=0 → 返回 `Boolean.valueOf(0)`；i177 为真进循环；i181-184 `new File(path).exists()`；i185 为假回循环，为真落到 i186 `Boolean.valueOf(v1=1)` → **返回 true**。
- **case 19（qemu-props 探针）同构**：i133-i159，路径 `{/vendor/bin/qemu-props, /system/bin/qemu-props}`；exists→i157 `Boolean.valueOf(1)`=true；循环耗尽/空表→i142 `v1=v2=0`→i157 `Boolean.valueOf(0)`=false。
- **结论订正**：`jadx_out2/h44/l.java:116-141` 把「if(exists){ }」的空体 + 末尾 `z=false` 呈现出来，看起来恒 false；实际字节码两处都存在真实 exists→true 的返回路径。

---

## 7. `f47.dp3` 其余静态方法用途一览（除 B4/Q 外 56 个；与设备信号无关，源自混淆合并类）

判定依据：方法签名 + 开头语句 + 字符串常量 + 调用面（`parts/scratch_blk5/dp3_digest.txt`/`dp3_heads.txt`）。字面量含 `<redacted>` 的是 jadx 对注释/脱敏代码的输出。

| 方法（行） | 用途（据签名/调用面） |
|---|---|
| B (L48) | Compose `@Composable` 渲染函数：`bjVar.CH(-1847009195)` 为 compose 组键，调 `g73.d.GD(...)` |
| B0 (L76) | 协程/挂起流（flow）相关组合函数，涉及 `f73.f`、`q69.b7`、`q58.b5` |
| B1 (L157) | suspend 函数（`Object` 返回 + `r11.CK/CM` 状态机），调 `f30.cq7`/`f69.b7` |
| B2 (L232) | 解析字符串 → `j35.l`（含 `PushOperationEnvelope` 字面量，疑似服务端命令/操作信封解析） |
| B3 (L245) | 从 `j35.l` 映射到模型对象（`q49.q.G` 键匹配 + `lVar.D`） |
| **B4 (L253)** | **设备信号注册表工厂（本报告 §4）** |
| B5 (L322) | 向 `ArrayList` 追加 g12 UI 节点（str=“xxx|answer”） |
| B6 (L330) | 构造 `g12.bs` UI 节点（`|failure`、`|line|` 字面量） |
| B7 (L344) | 从 `m72.ct` 的 HashMap 发布/读取流式文本状态（`+ str +` 字符串拼接） |
| B8 (L380) | 缓存查询 `ServedChat.CorbelChatActivity`（`f18.bg.G` 序列化缓存，键 272） |
| B9 (L384) | 从 `k68.b4.B(pVar).DC` 取 chat/session 状态字段（long） |
| BB/BC (L389/L393) | 单例 getter：`g00.b6` 的两个静态实例（`g00.b6.J` / `.D`） |
| BD (L397) | 缓存查询 `ServedChat.CorbelThreadSummary`（键 864），带 `F` 相等校验 |
| BF (L411) | 由 `i1.p` 构造 `n6.bv` 视图模型（大量默认参数，数据来自 `k68.b4`） |
| BG (L416) | 列表 `indexOf(str)` 包装为 Integer（找不到返回 -1/替代值） |
| BH (L447) | 在 `vVar.P()` 列表中按 str 查找 `e8.p` |
| BJ (L460) | 遍历 `e93.bk.D` 收集 HashSet |
| BK (L475) | 从 chat 模型 `hfVar` 生成含 `chan` 的字符串（`q58.x` 处理） |
| BL (L526) | 三值枚举：z? (z6?3:2) : 1 |
| BM (L533) | `B3` 的 `j35.c` 特化版本（带反射/组状态 `g73.r`） |
| BN (L537) | `g12.c3` 合并/归一（null→新建） |
| BQ (L545) | 日志脱敏：`sb.delete(i+1, len)` 后 append `<redacted>` |
| BR (L554) | 敏感 JSON/文本脱敏（`{`/`[` 开头走解析 + redact，调 `d3.fm`） |
| BS (L719) | 脱敏：append `<redacted: 剩余字符数>` |
| BT (L724) | `Map` 转 `LinkedHashMap` 并把内容脱敏（`json_parse_failed_content` 兜底） |
| BV (L755) | Compose 状态读取：`i1.p` 上组装 `q48.h` 回调（`h58.c8.Q`/`g39.b.B`） |
| BW (L800) | 聊天列表 Compose `LazyColumn` 项构建（字面量 `pinned`/`recents`，`dkVar`=LazyListState） |
| BX (L1883) | 报错日志：`SectionKConfig: …, served text unusable (…)`（`g81.b1.L` + `IllegalStateException`） |
| BZ (L1887) | 日志：`BX("optional line hidden", str)` |
| C (L1891) | Compose `@Composable`：组键 495698135，`g73.d.GD(bjVar, bVar, …)`（渲染 lambda 参数） |
| C0 (L1909) | 日志：`BX("section hidden", str)` |
| C1 (L1913) | `g73.r.B(f78.p.class)`：取 Compose 类实例 |
| C2 (L1917) | 从 `hfVar` 模型查字符串 `C3(...)` 与 `B8(...)`，再做匹配 |
| C3 (L1938) | 由 `hfVar` 查 `f92.l.C`/`BD` 派生字符串 |
| C4 (L1952) | suspend 取 `q59.g`/`g84.f` 状态后构造 `c75.bf` |
| C5 (L1966) | 由 `d05.br`/`i1.p` 计算 `n6.bv`（字体/文本样式字面量：footnote、bodySmall、heading…） |
| C6 (L2184) | 对 chat 模型做 `ultracode`/`xhigh` 等能力/模式判断（`c64.hx`/`c64.j0`） |
| C7 (L2295) | 文本截断：`c7` 字符串长度>1 且需截断时以 `…` 收尾（`e76.c7.B33`） |
| D (L2302) | Compose `@Composable`：组键 -387549052，渲染 `d05.br` 相关 UI |
| F (L2334) | Compose `@Composable`：组键 -1889075272，取 View 引用（`m6.bc_.H`） |
| G (L2360) | Compose `@Composable`：组键 555108517，渲染 `bVar` lambda |
| H (L2389) | Compose `@Composable`：聊天/`r18.bf` 相关长函数（含 `html` 字面量，富文本渲染） |
| J (L2581) | Compose `@Composable`：组键 -177610709，绘制数值/进度（`g73.d.C5`） |
| K (L2624) | Compose `@Composable`：组键 -1842670025，`f50.b91` 相关 UI |
| L (L2638) | `BH(vVar,str)!=null` 的布尔封装 |
| M (L2670) | `g12.br` 类型归一（`bl`/`bn` 子类处理，`e66.bd`） |
| N (L2709) | 组装 `c64.d04` 模型并 `g40.h.B(str5 + …)` 做哈希/指纹（含 `ultracode`/`xhigh`） |
| P (L2788) | suspend 状态机：`e8.bb`/`d77.m` 流处理（`q69.b7`、`d96.x`） |
| **Q (L2852)** | `q69.b7.J(q37.f, new g10.r(function2, function1, (byte)2))`：挂起等待一个 Compose/协程作用域（被外层用作并发任务的包装） |
| R (L2856) | Compose 字符串资源/`g52.d` 处理（`i1.bj` 缓存读取） |
| S (L2877) | 通知：向 `p6.w` 写入带 `extra.SESSION_KEY`/`extra.PUSH_SENT_AT`/`LATEST_PUSH_SENT_AT` 的 Notification |
| T (L2924) | 字符串规范化（长度 1..2000 且不以 `/` 开头，否则 null；`l08.f`/`l08.j`） |
| V (L2946) | `W(listOf("code", list))`：拼 claude.ai URL |
| W (L2950) | `g87.k.J("claude.ai", list, q32.b8.CH)`：URL 构造 |
| X (L2954) | `j35.l` → `h71.n` 映射（`q49.q.G` 键匹配） |
| Z (L2972) | Compose 渲染：`d13.cv` 空则回退 `k84.ch` 分支（`f73.f.G`，默认参数 224） |
| BP (L3177) | 推送通知载荷解析/构造：字面量 `notification_feature_category`、`ccr_notif_type`、`ccr_notif_shown_title`、`artifact_opens_share`… → `h71.b0` |

---

## 8. UNKNOWN / 未验证

- `dp3` 其余方法的「用途」是**据签名/常量/调用面**的归类，非逐方法混淆还原；其中 Compose 相关方法与业务语义只写到类级（不影响设备信号链路）。
- `d11.p` 的 `B`（id 串）由谁生成、哪一层决定请求哪些 key 集合（`C`/`F()`），本次未追（不在本块范围）。
- `h47.x` 证书/远端 `tables.bin` 校验协议与 `c7` 状态码（1/2/4/5 全语义）只确认「不写入设备信号值」，未展开。
- `f12.bh` 是混淆合并类，类内其它方法与 `CH`/`CJ` 字段在别的路径的复用未检查（只核查了本链路用到的 `BJ/CF/BL/CB`）。
- 所有 `dp3.B4` 的 key 语义来自注册 lambda 的静态类型与 javadoc 级 API 语义，未动态运行 APK 验证实际输出值。

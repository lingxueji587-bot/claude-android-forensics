# Claude for Android 1.261225.19 — Static Reverse Engineering Report

**Device identifiers · Sift telemetry · Play Integrity · Trusted devices**

Languages: [简体中文](README.md) | [English](README.en.md) | [日本語](README.ja.md) | [한국어](README.ko.md)

🌐 Online version (multilingual, GitHub Pages): [lingxueji587-bot.github.io/claude-android-forensics](https://lingxueji587-bot.github.io/claude-android-forensics/)

A static analysis of Claude for Android (`com.anthropic.claude`) **1.261225.19**: what device and system settings it reads, what it reports to a third party (Sift Science) and to Anthropic's own endpoints, and how device integrity and trusted-device flows work.

> **Static analysis only**: the APK was not run, no traffic was captured, no account was used. Findings apply to sample 1.261225.19 only.

## Sample

- Package `com.anthropic.claude`, versionName `1.261225.19`, versionCode `26122519`, minSdk 32, targetSdk 37, 7 dex files.
- Base APK `com.anthropic.claude.apk`: 74,580,226 B, SHA-256 `93dc21c5c5c0d602cb066989fc3d101b722c794286a9c0a7a090f50bde80202e`.
- From XAPK: 40,383,675 B, SHA-256 `026844e3ed4c4eb844d271b688b34f72d07d12db8c3ddbf3ae59401fae9db2b2`; also contains `config.armeabi_v7a.apk` (6,525,892 B) and `config.xhdpi.apk` (49,015 B).

## Key findings

| Area | Finding | Key location |
|---|---|---|
| Third-party risk SDK | **Sift Science** (`com.anthropic.claude.sift`, `sdk_version="1.3.1"`): device properties + app state reported to `https://api3.siftscience.com/` → `v3/accounts/{account}/mobile_events` (JSON → gzip) | `i80\h.java:340`, `k24\q.java:131`, `k24\d.java` |
| Device integrity | **Play Integrity** tokens: sent on sign-in (MagicLink / Google / Google Mobile), purchases, credit claims and session re-attestation as `play_integrity_token` | `i13\bb.java:214-251`, `f93\h.java:83`, `d11\h.java:7`, `d27\b3.java:5` |
| Device binding / trusted devices | Android Keystore (StrongBox → TEE fallback) key attestation; `auth/trusted_devices`, `auth/session_reattest/device_key`, `rotate_reattest`; cookie `__Host-ant_trusted_device` | `d77\st.java:251`, `j60\cw.java:1783,1790,417,431`, `j60\cv.java:37`, `j60\c3.java` |
| System settings reads | `android_id`, `adb_enabled`, `boot_count`, `navigation_mode`, `power_button_long_press`, `claude_api_server`, and 15+ more | `d42\fm.java:66-236`, `d63\f.java:136` (see `REPORT.md` §6) |
| Telemetry | Hard-coded Sentry DSN; Datadog RUM infrastructure present | `j56\c4.java:191`, `d43\bk.java:741` |
| Not observed | No direct calls to OAID / AdvertisingId / IMEI / MAC / location / getInstalledPackages (source-level grep) | `REPORT.md` §8 |

## Report layout

| File | Content |
|---|---|
| [`REPORT.md`](REPORT.md) | Main report (531 lines, Chinese): findings, sample verification, manifest highlights, Sift, trusted devices / Play Integrity, Sentry / Datadog, settings-read inventory, UNKNOWNs, reproduction |
| [`block2_trusted_device.md`](block2_trusted_device.md) | Block 2 · Trusted-device re-attestation: endpoint order, Keystore aliases / algorithms / StrongBox fallback, local persistence |
| [`block3_play_integrity.md`](block3_play_integrity.md) | Block 3 · Play Integrity: Classic / Standard channels, requestHash, cloud project number 90637372055, remote flags, failure degradation, hcaptcha fields |
| [`block4_login_session.md`](block4_login_session.md) | Block 4 · Login / session: send_magic_link → verify_magic_link flow, DTOs, cookie storage, re-attestation entry points |
| [`block5_signals.md`](block5_signals.md) | Block 5 · Device signal registry: 29 cases in `h44.l`, 44 registered keys in `f47.dp3.B4`, the single caller `h47.z.B` |
| [`block6_sift_payload.md`](block6_sift_payload.md) | Block 6 · Sift event payload: two event types, data model, android_id / user_id sources, opt-out chain, upload timing |

## Method

- jadx 1.5.7 full decompilation (69,967 `.java` files, rc=3, 1,419 errors) + single-class `--show-bad-code` re-decompilation + androguard 4.1.4 bytecode verification (branches, switches, instruction indices).
- Every claim cites `class:line` or a bytecode instruction index; where jadx type annotations are wrong, bytecode wins.
- Reproducibility: see `REPORT.md` §9. The published content is Markdown only — no APK, no decompiled sources.

## Scope and unknowns

- Static only: no network-side or runtime evidence. "Not observed" means not found in static source, not proof of absence at runtime.
- UNKNOWN lists from each block are kept as-is.
- The Google API key and Sentry DSN quoted in reports are strings embedded in the public APK, kept for evidence traceability.

## Related public research

Independent third-party work on sample **1.261218.19** (7 builds earlier, different splits); cited for cross-corroboration only, not applied item by item.

- [LiteLoaderCC/LiteloaderCC · android/REPORT-1.261218.19.md](https://github.com/LiteLoaderCC/LiteloaderCC/blob/main/android/REPORT-1.261218.19.md) — account restrictions, device reporting and privacy review of Claude Android 1.261218.19; desktop/CLI/Android comparison, permission inventory, native-library review.
- [LiteLoaderCC/claude-risk-control-report](https://github.com/LiteLoaderCC/claude-risk-control-report) — risk-control reporting disclosure: Play Integrity as its own chain (`h83.d.C`, cloud project 90637372055, requests still sent when minting fails).

Points we verified against this report: cloud project 90637372055, `h83.d.C`, mint failure never blocks the request (server decides), `device_check_token` is separate from Sift and Play Integrity, Sift batching at 8 events / ~1 min with 1 h dedupe for device properties.


## License

Apache License 2.0 — see [`LICENSE`](LICENSE).
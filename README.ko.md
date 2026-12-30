# Claude for Android 1.261225.19 정적 리버스 엔지니어링 보고서

**기기 식별자 · Sift 텔레메트리 · Play Integrity · 신뢰 기기(Trusted Device)**

언어: [简体中文](README.md) ｜ [English](README.en.md) ｜ [日本語](README.ja.md) ｜ [한국어](README.ko.md)

🌐 온라인 보기(다국어, GitHub Pages): [lingxueji587-bot.github.io/claude-android-forensics](https://lingxueji587-bot.github.io/claude-android-forensics/)

Claude for Android(`com.anthropic.claude`) **1.261225.19** 정적 분석 보고서입니다. 앱이 어떤 기기 정보와 시스템 설정을 읽는지, 제3자(Sift Science)와 자체 엔드포인트로 무엇을 보고하는지, 기기 무결성과 신뢰 기기 흐름이 어떻게 동작하는지 정리했습니다.

> **정적 분석만 수행**: APK를 실행하지 않았고, 트래픽 캡처도 하지 않았으며, 계정 로그인도 하지 않았습니다. 결론은 샘플 1.261225.19에만 적용됩니다.

## 샘플

- 패키지 `com.anthropic.claude`, versionName `1.261225.19`, versionCode `26122519`, minSdk 32, targetSdk 37, dex 7개.
- base APK `com.anthropic.claude.apk`: 74,580,226 B, SHA-256 `93dc21c5c5c0d602cb066989fc3d101b722c794286a9c0a7a090f50bde80202e`.
- 원본 XAPK: 40,383,675 B, SHA-256 `026844e3ed4c4eb844d271b688b34f72d07d12db8c3ddbf3ae59401fae9db2b2`; `config.armeabi_v7a.apk`(6,525,892 B), `config.xhdpi.apk`(49,015 B) 포함.

## 핵심 발견

| 영역 | 내용 | 주요 코드 위치 |
|---|---|---|
| 제3자 리스크 SDK | **Sift Science**(`com.anthropic.claude.sift`, `sdk_version="1.3.1"`): 기기 속성과 앱 상태를 `https://api3.siftscience.com/` → `v3/accounts/{account}/mobile_events`로 전송(JSON → gzip) | `i80\h.java:340`, `k24\q.java:131` |
| 기기 무결성 | **Play Integrity** 토큰: 로그인(MagicLink / Google / Google Mobile), 구매, 크레딧 수령, 세션 재인증 시 `play_integrity_token` 첨부 | `i13\bb.java:214-251`, `f93\h.java:83`, `d11\h.java:7`, `d27\b3.java:5` |
| 기기 바인딩 / 신뢰 기기 | Android Keystore(StrongBox → TEE 폴백) 키 증명, `auth/trusted_devices` 등록, `auth/session_reattest/device_key`, `rotate_reattest`, 쿠키 `__Host-ant_trusted_device` | `d77\st.java:251`, `j60\cw.java:1783,1790,417,431` |
| 시스템 설정 읽기 | `android_id`, `adb_enabled`, `boot_count`, `navigation_mode`, `power_button_long_press`, `claude_api_server` 등 15개 이상 | `d42\fm.java:66-236`, `d63\f.java:136` |
| 텔레메트리 | Sentry DSN 하드코딩, Datadog RUM 인프라 존재 | `j56\c4.java:191`, `d43\bk.java:741` |
| 미관측 | OAID / AdvertisingId / IMEI / MAC / 위치 / getInstalledPackages 직접 호출은 소스상 없음 | `REPORT.md` §8 |

## 보고서 구성

| 파일 | 내용 |
|---|---|
| [`REPORT.md`](REPORT.md) | 본보고서(531줄, 중국어) |
| [`block2_trusted_device.md`](block2_trusted_device.md) | 블록 2 · 신뢰 기기 재인증 |
| [`block3_play_integrity.md`](block3_play_integrity.md) | 블록 3 · Play Integrity(Classic / Standard, requestHash, 클라우드 프로젝트 번호 90637372055, 실패 시 폴백) |
| [`block4_login_session.md`](block4_login_session.md) | 블록 4 · 로그인 / 세션 |
| [`block5_signals.md`](block5_signals.md) | 블록 5 · 기기 신호 레지스트리 |
| [`block6_sift_payload.md`](block6_sift_payload.md) | 블록 6 · Sift 이벤트 payload |

## 방법

jadx 1.5.7 전체 디컴파일(69,967개 파일, rc=3, 오류 1,419건) + 단일 클래스 `--show-bad-code` 재디컴파일 + androguard 4.1.4 바이트코드 검증. 모든 결론에 `클래스:줄번호` 또는 명령 인덱스를 표기합니다.

## 범위와 미해결 항목

- 정적 분석만 수행했으며 네트워크 측 증거나 런타임 증거는 없습니다.
- 각 블록의 UNKNOWN 목록은 그대로 유지합니다.
- 보고서에 인용된 Google API 키와 Sentry DSN은 공개 APK에 내장된 문자열로, 증거 추적용입니다.

## 관련 공개 연구

제3자의 독립 조사이며 샘플은 **1.261218.19**(본 보고서보다 7 build 이전, split 도 다름)입니다. 상호 검증 참고용으로만 인용하며 결론을 항목별로 그대로 적용하지 않습니다.

- [LiteLoaderCC/LiteloaderCC · android/REPORT-1.261218.19.md](https://github.com/LiteLoaderCC/LiteloaderCC/blob/main/android/REPORT-1.261218.19.md) — Claude Android 1.261218.19 계정 제한·기기 보고·프라이버시 조사(데스크톱/CLI/Android 비교, 권한 목록, 네이티브 라이브러리 검토).
- [LiteLoaderCC/claude-risk-control-report](https://github.com/LiteLoaderCC/claude-risk-control-report) — 리스크 관리 보고 공개: Play Integrity 는 별도 경로(`h83.d.C`, 클라우드 프로젝트 번호 90637372055, 토큰 발급 실패에도 요청 전송).

본 보고서에서 확인한 일치점: 클라우드 프로젝트 번호 90637372055, `h83.d.C`, 발급 실패는 요청을 막지 않고 서버가 판단, `device_check_token` 은 Sift·Play Integrity 와 별개의 세 경로, Sift 는 8건 / 약 1분 배치 전송 및 기기 정보 1시간 중복 제거.


## 라이선스

Apache License 2.0 — [`LICENSE`](LICENSE) 참조.
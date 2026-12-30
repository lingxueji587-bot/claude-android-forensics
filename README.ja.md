# Claude for Android 1.261225.19 静的リバースエンジニアリング報告

**端末識別子 · Sift テレメトリ · Play Integrity · トラステッドデバイス**

言語：[简体中文](README.md) ｜ [English](README.en.md) ｜ [日本語](README.ja.md) ｜ [한국어](README.ko.md)

🌐 オンライン版（多言語、GitHub Pages）：[lingxueji587-bot.github.io/claude-android-forensics](https://lingxueji587-bot.github.io/claude-android-forensics/)

Claude for Android（`com.anthropic.claude`）**1.261225.19** の静的解析レポート：どの端末情報・システム設定を読み取り、第三者の Sift Science や Anthropic のエンドポイントへ何を送信し、デバイス整合性とトラステッドデバイスの仕組みがどう動くかを整理したものです。

> **静的解析のみ**：APK は実行せず、通信のキャプチャも行わず、アカウントにもログインしていません。結論はサンプル 1.261225.19 にのみ適用されます。

## サンプル

- パッケージ `com.anthropic.claude`、versionName `1.261225.19`、versionCode `26122519`、minSdk 32、targetSdk 37、dex 7 個。
- base APK `com.anthropic.claude.apk`：74,580,226 B、SHA-256 `93dc21c5c5c0d602cb066989fc3d101b722c794286a9c0a7a090f50bde80202e`。
- 元の XAPK：40,383,675 B、SHA-256 `026844e3ed4c4eb844d271b688b34f72d07d12db8c3ddbf3ae59401fae9db2b2`。`config.armeabi_v7a.apk`（6,525,892 B）と `config.xhdpi.apk`（49,015 B）も同梱。

## 主要な発見

| 分野 | 内容 | 主なコード位置 |
|---|---|---|
| 第三者リスク SDK | **Sift Science**（`com.anthropic.claude.sift`、`sdk_version="1.3.1"`）：端末属性とアプリ状態を `https://api3.siftscience.com/` → `v3/accounts/{account}/mobile_events` へ送信（JSON → gzip） | `i80\h.java:340`、`k24\q.java:131` |
| デバイス整合性 | **Play Integrity** トークン：ログイン（MagicLink / Google / Google Mobile）、購入、クレジット受取、セッション再認証で `play_integrity_token` を付与 | `i13\bb.java:214-251`、`f93\h.java:83`、`d11\h.java:7`、`d27\b3.java:5` |
| デバイス紐付け / トラステッドデバイス | Android Keystore（StrongBox → TEE フォールバック）の鍵証明、`auth/trusted_devices` 登録、`auth/session_reattest/device_key`、`rotate_reattest`、Cookie `__Host-ant_trusted_device` | `d77\st.java:251`、`j60\cw.java:1783,1790,417,431` |
| システム設定の読み取り | `android_id`、`adb_enabled`、`boot_count`、`navigation_mode`、`power_button_long_press`、`claude_api_server` など 15 項目以上 | `d42\fm.java:66-236`、`d63\f.java:136` |
| テレメトリ | Sentry DSN がハードコード、Datadog RUM の基盤あり | `j56\c4.java:191`、`d43\bk.java:741` |
| 未観測 | OAID / AdvertisingId / IMEI / MAC / 位置情報 / getInstalledPackages の直接呼び出しはソース上なし | `REPORT.md` §8 |

## レポート構成

| ファイル | 内容 |
|---|---|
| [`REPORT.md`](REPORT.md) | 主報告（531 行、中国語） |
| [`block2_trusted_device.md`](block2_trusted_device.md) | ブロック 2 · トラステッドデバイス再認証 |
| [`block3_play_integrity.md`](block3_play_integrity.md) | ブロック 3 · Play Integrity（Classic / Standard、requestHash、クラウドプロジェクト番号 90637372055、失敗時の縮退） |
| [`block4_login_session.md`](block4_login_session.md) | ブロック 4 · ログイン / セッション |
| [`block5_signals.md`](block5_signals.md) | ブロック 5 · 端末シグナル登録表 |
| [`block6_sift_payload.md`](block6_sift_payload.md) | ブロック 6 · Sift イベント payload |

## 方法

jadx 1.5.7 による全量デコンパイル（69,967 ファイル、rc=3、エラー 1,419 件）＋単一クラスの `--show-bad-code` 再デコンパイル＋ androguard 4.1.4 によるバイトコード照合。各結論には `クラス:行番号` または命令インデックスを付記しています。

## 範囲と未解決項目

- 静的解析のみで、通信キャプチャや実行時の証拠はありません。
- 各ブロックの UNKNOWN はそのまま残しています。
- 本レポートに引用された Google API キーと Sentry DSN は公開 APK に埋め込まれた文字列で、証拠の追跡用です。

## 関連する公開研究

第三者の独立した調査です。サンプルは **1.261218.19**（本報告より 7 build 前、split も異なる）で、相互裏付けの参照のみに用い、結論を項目ごとには適用しません。

- [LiteLoaderCC/LiteloaderCC · android/REPORT-1.261218.19.md](https://github.com/LiteLoaderCC/LiteloaderCC/blob/main/android/REPORT-1.261218.19.md) — Claude Android 1.261218.19 のアカウント制限・端末報告・プライバシー調査（デスクトップ/CLI/Android 比較、権限一覧、ネイティブライブラリ確認）。
- [LiteLoaderCC/claude-risk-control-report](https://github.com/LiteLoaderCC/claude-risk-control-report) — リスク管理報告の開示：Play Integrity は独立した経路（`h83.d.C`、クラウドプロジェクト番号 90637372055、トークン取得失敗でもリクエスト送信）。

本報告で確認した一致点：クラウドプロジェクト番号 90637372055、`h83.d.C`、取得失敗でもリクエストは止まらずサーバーが判定、`device_check_token` は Sift / Play Integrity と別の 3 経路、Sift は 8 件 / 約 1 分でバッチ送信し端末情報は 1 時間重複排除。


## ライセンス

Apache License 2.0。[`LICENSE`](LICENSE) を参照。
# Airplay-Lab

iPhone / iPad / Mac の画面ミラーリングと音声を、Windows・Mac・Android で受信するためのセットです。
自作の Go 製 AirPlay 受信機「GoAirPlay」を土台に、映像ミラーリング（AirPlay Mirroring）の受信まで広げた実験プロジェクトです。
受信機とプレイヤーの名前は MirrorLab です。

English version: [README.md](README.md)

## 含まれるもの

| 対象 | 内容 |
|---|---|
| Windows (x64) | 受信機 `airplay.exe` + 一体型プレイヤー `MirrorLab-Player.exe` |
| macOS (Apple Silicon) | 受信機 `MirrorLab-Mac` + 一体型プレイヤー `MirrorLab-Player` |
| Android（受信） | GoAirPlay アプリ v1.1.25（日本語/英語 UI） |
| Android（送信） | AirPlay Cast v0.2.2（日本語/英語 UI） |

## 使い方

### Windows

1. `Airplay-x64-windows.zip` を展開し、同じフォルダで `airplay.exe` を起動します。
2. iPhone / iPad / Mac の画面ミラーリング先に受信機の名前が出ます。ミラーリングを始めると `MirrorLab-Player.exe` が自動で開き、映像と音声を再生します。
3. 新しい exe は Windows ファイアウォールに受信を止められることがあります。その場合は管理者として一度実行してください。

### macOS (Apple Silicon)

1. `Airplay-Apple-Silicon-Mac.zip` を展開し、`Airplay-Apple-Silicon-M1` フォルダの中で受信機を実行します。

   `./MirrorLab-Mac -name MacGo -port 7002`

2. ポート 7000 は Mac 純正の AirPlay 受信、7001 は Shairport-Sync と競合するため、7002 を使います。
3. `MirrorLab-Player` は受信機と同じフォルダに置いてください。ミラーリング開始時に自動で起動します。

### Android

APK をインストールします。受信用が GoAirPlay、送信用が AirPlay Cast です。

## 動作確認

- 送信側: iPhone 8 Plus (iOS 16.7.10)、Mac (Apple Silicon)
- 映像: H.264 ミラーリング / 音声: AAC-ELD

## 送信の試作について

受信機バイナリには `send` サブコマンド（GoAirPlay Sender）の試作も含まれます。
対応する AirPlay 受信機へ音声を送る実験実装で、UCRT への AirPlay 送信移植（Kotlin 版）と、Android 送信アプリ「AirPlay Cast」の土台になりました。

## ライセンス

- 受信機・プレイヤー本体: MIT License（GoAirPlay と同じ）
- Windows 版プレイヤーには Fraunhofer FDK AAC Codec Library（AAC-ELD デコード用、無改造でリンク）が含まれます。ライセンス全文は同梱の `FDK-AAC-LICENSE.txt` を参照してください。ソースコードは https://github.com/mstorsjo/fdk-aac から入手できます。
- プロトコルの調査では UxPlay / doubletake の公開ソースを資料として参照しましたが、コードの流用はしていません。

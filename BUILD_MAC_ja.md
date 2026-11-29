# Mac 版ビルド手順 (MirrorLab for Mac)

本命は一体型プレイヤー方式です (Windows と同じ方式)。
受信機 (Go) が映像を生のまま一体型プレイヤーへ渡し、プレイヤーが VideoToolbox で映像を、CoreAudio で音声を、1つのプロセスと1つのウィンドウで再生します。
一体型プレイヤーが受信機の隣に無い場合だけ、従来の分割方式 (映像は mpv、音声は MirrorLab-Audio) にフォールバックします。

## ビルド

1. 受信機 (receiver フォルダで):
   go build -o MirrorLab-Mac .
2. 一体型プレイヤー (このフォルダで):
   swiftc -O MirrorLab-Player.swift -o MirrorLab-Player
3. 音声コンパニオン (任意・フォールバック用):
   swiftc -O MirrorLab-Audio.swift -o MirrorLab-Audio
   swiftc が無い場合は xcode-select --install を先に実行してください。
4. MirrorLab-Mac と MirrorLab-Player (と MirrorLab-Audio) を同じフォルダに置きます。

## 起動

./MirrorLab-Mac -name MacGo -port 7002

ポート 7000 は Mac 純正の AirPlay 受信、7001 は Shairport-Sync が使っているため、7002 を使います。
初回起動時に macOS のファイアウォール許可ダイアログが出たら「許可」を選んでください。

## 動作とログの見方

iPhone から画面ミラーリング、または Android の AirPlay Cast から送信します。
受信機のコンソールに [mirror] integrated player started と出れば一体型で動いています。
プレイヤー側のログも同じコンソールに出ます:
- video: decoder ready: 608x1080 (映像のデコーダ準備完了)
- audio converter ready (flags=39, cookie=false) (音声のデコーダ準備完了)
- audio playback started (音声の再生開始)
映像が120秒途絶えるか、ミラーリングが終わると、プレイヤーは自動で終了します。

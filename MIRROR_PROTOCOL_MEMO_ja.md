# AirPlay ミラーリング プロトコルメモ (2026-11-29)

UxPlay (FDH2/UxPlay) の受信コードを読んで抽出した事実のみ。
コードの転用はせず、プロトコル定数と形式だけを記録する (音声のときと同じ方針)。
出典: lib/raop_handlers.h (SETUP)、lib/mirror_buffer.c (鍵と復号)、
lib/raop_rtp_mirror.c (ストリーム形式)、lib/byteutils.c (バイト順)。

## 全体像

ミラーリングは音声と同じ RTSP セッションの中で流れる。
SETUP 1 (ekey/eiv) で音声側の鍵素材が決まり、その後に streams の type 110 で映像が開く。
映像データは UDP ではなく、受信側が返した dataPort への TCP 接続で届く。

## SETUP (type 110)

要求の stream dict は {type: 110, streamConnectionID: <uint64>}。
streamConnectionID は送信側が決める 64bit 値で、映像の鍵導出に使う。
応答の stream dict は {dataPort: <ミラー用 TCP ポート>, type: 110}。
受信側はそのポートで TCP リスンを始める。

## 映像の鍵導出 (mirror_buffer.c)

土台は SETUP 1 で決まる音声ストリーム鍵 (16 バイト、aeskey_audio)。
key = SHA-512("AirPlayStreamKey" + streamConnectionID の10進文字列 ‖ aeskey_audio) の先頭 16 バイト。
iv  = SHA-512("AirPlayStreamIV"  + streamConnectionID の10進文字列 ‖ aeskey_audio) の先頭 16 バイト。
暗号は AES-128-CTR で、パケットをまたぐ連続ストリームとして復号する。
16 バイト境界に合わない読み取りでは、余ったキーストリームを次回分に保持する実装になっている。

## パケット形式 (raop_rtp_mirror.c)

各パケットは 128 バイトのヘッダ + payload で構成される。
[0:4] payload サイズ (リトルエンディアン uint32)。
[4] 種別メインバイト、[5] サブバイト。
[6:8] オプション。
[8:16] タイムスタンプ (リトルエンディアン uint64、NTP 形式)。
[16:128] SPS/PPS パケットでは画像サイズ情報が入る。

種別:
・0x00 0x00 = 暗号化された非 IDR (NAL type 1) フレーム。
・0x00 0x10 = 暗号化された IDR (NAL type 5) フレーム。
・0x01 0x00 = 非暗号の SPS/PPS パケット (開始時と形式変更時に届く)。
・0x02 0x00 = 旧式の無 payload パケット (1 秒ごと)。
・0x05 0x00 = 非暗号の streaming report (1 秒ごと、タイムスタンプなし)。

SPS/PPS パケットの直後には、同じタイムスタンプで IDR フレームが続く。
復号後の payload は [4 バイト ビッグエンディアン長][NAL ユニット] の繰り返し。
受信側は長さを Annex-B のスタートコードに置き換えてデコーダへ渡す。

## テスト台 (V1) の最小スコープ

GoAirPlay の受信基盤に type 110 を足す形にする (公開済み 1.0.1 には入れず実験用に分ける)。
SETUP 110 を受けて TCP リスンを開き、鍵導出と CTR 復号を通す。
NAL の種別・サイズ・タイムスタンプをログに出し、Annex-B 形式で .h264 にも書き出す。
ffprobe や ffplay で開ければ、送信側が正しい映像を送れたことの判定になる。
実再生 (画面表示) は V1 の範囲外。

## 未確認・後回し

/info の displays 情報などは、自作同士の疎通では最小限でよい。
iPhone 実機のミラーリングを受けるには features ビットや追加項目が要る可能性があり、V3 で扱う。

## 送信側の事実 (2026-11-29 doubletake 調査で追加)

送信側の公開実装 doubletake (Go 製、omarroth/doubletake、LGPL) の mirror.go / client.go を読んで抽出した。
鍵導出の式は受信側メモと完全一致し、土台の鍵は SETUP 1 で決まるセッション鍵 (shk) であることも一致した。
つまり MirrorLab の導出 (GoAirPlay の st.aesKey を土台にする) は送信側から見ても正しい。

### SETUP の組み立て

セッション SETUP の root には deviceID、macAddress、sessionUUID、sourceVersion、
isScreenMirroringSession: true、timingProtocol、timingPort (NTP の場合) が入る。
映像の接続は別 SETUP で {streams: [stream]} だけを送る形と、root と streams を1回にまとめる旧形の両方がある。
映像 stream の streamConnectionID は送信側が決める値で、RTSP の URI パスにも同じ値を使う。
新しめの受信機向けの stream には shk (暗号鍵そのもの) と shiv を直接入れる形もあるが、
古典形では鍵は SETUP 1 の ekey から受信側が導出する (MirrorLab はこちら)。

### コーデックパケット (type 0x01) の中身

payload は長さ前置き NAL の列ではなく、avcC レコード + 4 バイトトレーラ (02 00 00 00)。
avcC の並びは [0]=0x01、[1..3]=SPS の profile/互換/level、[4]=0xFF、[5]=0xE1、
[6:8]=SPS 長 (BE)、SPS 本体、0x01、PPS 長 (BE 2 バイト)、PPS 本体。
ヘッダ側の画像サイズは float32 リトルエンディアンで、[16:20] 幅、[20:24] 高さ、
[40:44] 幅、[44:48] 高さ、[48:52] x オフセット、[52:56] y オフセット、[56:60] 幅、[60:64] 高さ。
option は H.264 で 0x16 0x01、HEVC で 0x1e 0x01。
option の 0x56 / 0x5e は「映像停止中」を示す。

### フレームパケット (type 0x00)

payload は AVCC 形式 (4 バイト BE 長 + NAL の繰り返し) を連続 AES-CTR で暗号化したもの。
暗号化はフレーム単位ではなくセッションを通して連続するストリームとしてかける。
ヘッダ [40:48] には timeline ID が入り、NTP 運用では 0。
送信側はデータ接続に 1 秒ごとのハートビート (type 0x02、option 0x1e 0x00、payload なし) も送る。
RTSP 側では POST /feedback を 2 秒ごとに送ってセッションを保つ。

### 新しめの受信機向けの変種

AirPlay 2 世代の受信機では映像も ChaCha20-Poly1305 で暗号化する形がある。
その場合の鍵は HKDF-SHA512 (salt は "DataStream-Salt" + streamConnectionID、
info は "DataStream-Output-Encryption-Key") で ECDH 秘密から導出し、
128 バイトヘッダを AAD にしてフレームごとに nonce を進める。
自作同士と UxPlay 級の受信機が相手なら AES-CTR の古典形で足りる。

## 付記: デスクトップ版への音声結合の調査 (2026-11-29、MirrorLab 0.17 候補)

ELD フレームを LATM (LOAS) 化して MPEG-TS の音声トラック (stream type 0x11) に載せる方式を検証した。
LATM の StreamMuxConfig 自体は正しく作れることを確認した。
ASC は iPhone の f8e85000 を 30 ビットだけ使うのが正解だった。
内訳は AOT/周波数/チャンネルで 19 ビット、ELD 固有部が 11 ビット (frame_length_short 1、res_flags 3、ldSbrPresentFlag 1、eldExt 終端 4、epConfig 2) である。
ffmpeg 8.1 のデコーダはこの設定を正しく読み、ELD・ステレオと認識した。
しかし ffmpeg の ER 系デコード経路 (aac_decode_er_frame) は avctx->sample_rate を設定しない実装になっており、出力フレームが全て「sample_rate 0 の不正フレーム」として捨てられる。
そのため ffplay でも mpv でも、ffmpeg 経由では iPhone の AAC-ELD を再生できない (上流の実装不足と判断)。
Android アプリが鳴るのは MediaCodec が正規の ELD デコーダだからである。
残る現実的な経路は2つある。
1つ目は Mac の CoreAudio (afconvert 等) で ELD をデコードする方式で、Mac だけなら中規模の作業で済む。
2つ目は FDK-AAC を使った小さなデコーダ exe を同梱し、PCM 化して既存の再生経路 (Windows は winmm、Mac はパイプ再生) に流す方式で、両 OS を1つの実装でカバーできる。
同日、本人の提案で「映像と音声を分けて配信」する形に決め、Windows 専用の音声コンパニオン MirrorLab-Audio.exe を実装した。
デコーダには FDK-AAC を使い、受信機が UDP 6022 へ転送する ELD フレームをデコードして winmm で再生する。
FDK のライセンスは、ライセンス文の同梱を条件にソース・バイナリとも再配布が可能 (GPL 互換ではないため、GPL な ffmpeg への組み込み配布はできないが、独立 exe なら問題ない)。
実フレームでの検証では、FDK が 11 フレーム全てを 44100Hz・2ch・480 サンプルでデコードし、実際の音声波形が得られた。
受信機 (MirrorLab 0.17) は ELD ストリームの開始時に、自分の隣にある MirrorLab-Audio.exe を自動起動する。
コンパニオンは音声が 10 秒途切れると自動で終了する。
Mac 版は未着手で、必要なら同じ FDK 方式か CoreAudio 方式で別途作る。

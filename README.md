# Airplay-Lab

A set of tools for receiving AirPlay screen mirroring and audio from an iPhone / iPad / Mac on Windows, macOS, and Android.
This is an experimental project that extends GoAirPlay — my own AirPlay receiver written in Go — from audio-only reception to screen mirroring (AirPlay Mirroring).
The receiver and player are called MirrorLab.

Japanese version: [README_ja.md](README_ja.md)

## What's included

| Platform | Contents |
|---|---|
| Windows (x64) | Receiver `airplay.exe` + integrated player `MirrorLab-Player.exe` |
| macOS (Apple Silicon) | Receiver `MirrorLab-Mac` + integrated player `MirrorLab-Player` |
| Android (receiver) | GoAirPlay app v1.1.25 (Japanese/English UI) |
| Android (sender) | AirPlay Cast v0.2.2 (Japanese/English UI) |

## Usage

### Windows

1. Extract `Airplay-x64-windows.zip` and run `airplay.exe` in the same folder.
2. The receiver's name appears as a Screen Mirroring / AirPlay destination on your iPhone / iPad / Mac. When mirroring starts, `MirrorLab-Player.exe` opens automatically and plays the video and audio.
3. A brand-new exe may have its inbound traffic blocked by Windows Firewall. If the receiver does not show up, run it once as administrator.

### macOS (Apple Silicon)

1. Extract `Airplay-Apple-Silicon-Mac.zip` and run the receiver inside the `Airplay-Apple-Silicon-M1` folder.

   `./MirrorLab-Mac -name MacGo -port 7002`

2. Port 7000 is used by the Mac's built-in AirPlay receiver and 7001 conflicts with Shairport-Sync, so use 7002.
3. Keep `MirrorLab-Player` in the same folder as the receiver. It starts automatically when mirroring begins.

### Android

Install the APKs: GoAirPlay is the receiver app, AirPlay Cast is the sender app.

## Verified

- Senders: iPhone 8 Plus (iOS 16.7.10), Mac (Apple Silicon)
- Video: H.264 mirroring / Audio: AAC-ELD

## About the sender prototype

The receiver binary also includes a prototype `send` subcommand (GoAirPlay Sender), an experimental implementation that sends audio to AirPlay receivers. It became the basis for the AirPlay sending port in UCRT (Kotlin) and for the Android sender app "AirPlay Cast".

## License

- Receiver and players: MIT License (same as GoAirPlay)
- The Windows player links the Fraunhofer FDK AAC Codec Library (for AAC-ELD decoding, linked unmodified). See the bundled `FDK-AAC-LICENSE.txt` for the full license text. The source code is available at https://github.com/mstorsjo/fdk-aac
- The public sources of UxPlay / doubletake were consulted as references for protocol research; no code was reused.

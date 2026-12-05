# lg-webos-remote

A small, security-hardened **Android remote control for LG webOS TVs** that talks to the TV directly over your Wi-Fi. There's no LG ThinQ account, no cloud, and no computer in between. It also comes with a zero-dependency **Node.js CLI** for scripting the TV.

The app UI is in Portuguese (pt-BR).

## Features

- D-pad, OK, Back, Home, volume, mute, channels, number pad, color buttons
- Type text straight into the TV's search box
- One-tap shortcuts: YouTube, Netflix, Prime Video, Globoplay, Spotify, browser
- HDMI inputs and the list of installed apps
- **Wake-on-LAN** to turn the TV on (UDP magic packet), power off over the network

## How it talks to the TV

LG webOS exposes **SSAP** (Simple Service Access Protocol) over a WebSocket on port `3001` (TLS, self-signed certificate). The app:

1. pairs once (the TV shows an "allow" prompt) and receives a `client-key`;
2. sends `ssap://` requests on the main socket (volume, apps, inputs, text);
3. opens the TV's secondary **pointer input socket** for button presses (arrows, OK, Back, Home, colors, numbers), which have no direct `ssap://` URI.

## Security

| Measure | Detail |
|---|---|
| **No key in the APK** | The `client-key` is created on pairing and stored encrypted with AES-256-GCM using a hardware-backed key from the Android Keystore |
| **Certificate pinning** | On first pairing the TV certificate must be `CN=LGE TV SSG`, signed by LG's intermediate CA; its SHA-256 is then pinned (trust on first use). A different certificate later is rejected |
| **Private networks only** | The TV address must be a private IPv4 (192.168.x.x, 10.x.x.x, 172.16–31.x.x) |
| **Least privilege** | The pairing manifest asks the TV for only the 11 permissions the remote needs |
| **Locked-down WebView** | `Content-Security-Policy: default-src 'none'`, debugging off, anti-tapjacking (`filterTouchesWhenObscured`), anti task hijacking |
| **Release hardening** | R8/ProGuard minify + resource shrinking, signed with your own release key |
| **Idle timeout** | Sockets close after 5 minutes in the background |

## Build the APK

Requirements: JDK 17, Android SDK 34, Gradle 8.5.

```bash
# Option A: point the script at your SDK folder (expects jdk17/, android-sdk/, gradle-8.5/ inside)
LGTV_SDK_BASE=/path/to/sdk node scripts/build_apk.js

# Option B: plain Gradle
cd android && gradle assembleRelease
```

`build_apk.js` creates a private release keystore in `~/.lgtv-remote/` on first run (never inside the repo) and writes `lg-webos-remote.apk` to the project folder.

## First use

1. Phone and TV on the same Wi-Fi.
2. On the TV: **Settings → General → Devices → External Devices → TV On With Mobile** (needed for Wake-on-LAN).
3. Open the app → settings → enter the TV's **IP** and **MAC address** (both are in the TV's network settings) → **Salvar e Conectar**.
4. Accept the pairing prompt on the TV.

## CLI

```bash
LG_TV_IP=192.168.1.100 node scripts/tv_cli.js toast "Hello"
LG_TV_IP=192.168.1.100 node scripts/tv_cli.js volup
LG_TV_IP=192.168.1.100 node scripts/tv_cli.js btn HOME
LG_TV_IP=192.168.1.100 node scripts/tv_cli.js off
```

Node 22+ (uses the built-in WebSocket). The pairing key is saved in `~/.lgtv-remote/lgtv-key.json`.

## License

[MIT](LICENSE)

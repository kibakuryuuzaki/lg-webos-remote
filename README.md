# lg-webos-remote

A small, security-hardened **Android remote control for LG webOS TVs** that talks to the TV directly over your Wi-Fi. There's no LG ThinQ account, no cloud, and no computer in between. It also comes with a zero-dependency **Node.js CLI** for scripting the TV.

The app UI is in Portuguese (pt-BR).

## Features

- D-pad, OK, Back, Home, volume, mute, channels, number pad, color buttons
- Type text straight into the TV's search box
- One-tap shortcuts: YouTube, Netflix, Prime Video, Globoplay, Spotify, browser
- HDMI inputs and the list of installed apps
- **Wake-on-LAN** to turn the TV on (UDP magic packet), power off over the network
- **Finds the TV by itself** (SSDP): no IP to type, and if the router gives the TV a new IP the app searches again and reconnects

## How it talks to the TV

LG webOS exposes **SSAP** (Simple Service Access Protocol) over a WebSocket on port `3001` (TLS, self-signed certificate). The app:

1. pairs once (the TV shows an "allow" prompt) and receives a `client-key`;
2. sends `ssap://` requests on the main socket (volume, apps, inputs, text);
3. opens the TV's secondary **pointer input socket** for button presses (arrows, OK, Back, Home, colors, numbers), which have no direct `ssap://` URI.

**Finding the TV.** The app sends an SSDP `M-SEARCH` for `urn:lge-com:service:webos-second-screen:1` to `239.255.255.250:1900` on the Wi-Fi, the same search LG's own apps use. Each webOS TV answers with its IP, a stable `uuid` and its name. One TV is used directly; with several, the app lists them to pick. The `uuid` of the paired TV is saved, so when a connection fails the app searches once and follows the TV to its new IP. After pairing, the TV's MAC address (for Wake-on-LAN) is read with `ssap://com.webos.service.connectionmanager/getinfo`, choosing the interface that has the connected IP. A TV in standby doesn't answer the search; Wake-on-LAN wakes it.

## Security

| Measure | Detail |
|---|---|
| **No key in the APK** | The `client-key` is created on pairing and stored encrypted with AES-256-GCM using a key from the Android Keystore (hardware-backed where the phone supports it). If that key becomes unreadable, the stored copy is discarded and the app asks to pair again |
| **Certificate checks** | The TV certificate must be exactly `CN=LGE TV SSG`, signed by LG's intermediate CA; its SHA-256 is pinned once pairing completes, and a different certificate later is rejected (the app shows why) |
| **Pairing on the TV screen** | Pairing needs **Allow** on the TV itself. A refused or revoked pairing clears the saved key and says so; no answer in 60 s ends the attempt |
| **Private networks only** | The TV address must be a private IPv4 (192.168.x.x, 10.x.x.x, 172.16–31.x.x). The SSDP search accepts only answers from private IPs that announce the webOS service, and the list shown to pick from is the only source the app connects to |
| **Least privilege** | The pairing manifest asks the TV for only the 12 permissions the remote needs (`READ_NETWORK_STATE` is only for reading the MAC) |
| **Locked-down WebView** | `Content-Security-Policy: default-src 'none'`, debugging off, anti-tapjacking (`filterTouchesWhenObscured`), anti task hijacking |
| **Release hardening** | R8/ProGuard minify + resource shrinking, signed with your own release key. Without one the release APK is left **unsigned** (never signed with the debug key) |
| **Idle timeout** | Sockets close after 5 minutes in the background |

### Limits worth knowing

- **TLS encrypts, but it can't prove which TV you reached.** LG uses the same certificate on many webOS models, so anyone with that firmware certificate on your network could present it. The checks above stop random certificates; the real proof that you paired with *your* TV is the prompt on its screen.
- **Wake-on-LAN** is sent several times to `255.255.255.255` and to the `/24` broadcast, ports 9 and 7, over Wi-Fi.

## Build the APK

Requirements: JDK 17, Android SDK 34, Gradle 8.5.

```bash
# Option A: point the script at your SDK folder (expects jdk17/, android-sdk/, gradle-8.5/ inside)
LGTV_SDK_BASE=/path/to/sdk node scripts/build_apk.js

# Option B: plain Gradle
cd android && gradle assembleRelease
```

`build_apk.js` creates a private release keystore in `~/.lgtv-remote/` on first run (never inside the repo) and writes `lg-webos-remote.apk` to the project folder. The keystore password is kept next to it in `lgtv-keystore.json` (file mode 600 on Linux/macOS) and is passed to `keytool` through an environment variable, never on the command line. With option B, set `LGTV_JKS_PATH`, `LGTV_JKS_PASS` and `LGTV_JKS_ALIAS`, or the APK comes out unsigned.

## First use

1. Phone and TV on the same Wi-Fi.
2. On the TV: **Settings → General → Devices → External Devices → TV On With Mobile** (needed for Wake-on-LAN).
3. Open the app with the TV on. It finds the TV by itself (or tap **⚙️ TV → Procurar TV na rede** and pick it).
4. Accept the pairing prompt on the TV. The MAC for Wake-on-LAN is read from the TV after pairing.

If the search finds nothing (some routers block multicast), type the TV's IP in ⚙️ TV → **Salvar e Conectar**. It's in the TV's network settings.

## CLI

```bash
LG_TV_IP=192.168.1.100 node scripts/tv_cli.js toast "Hello"
LG_TV_IP=192.168.1.100 node scripts/tv_cli.js volup
LG_TV_IP=192.168.1.100 node scripts/tv_cli.js btn HOME
LG_TV_IP=192.168.1.100 node scripts/tv_cli.js off
```

Node 18+, no dependencies. It only talks WSS on port 3001 to a private IP, checks the LG certificate before sending anything, asks for the same permissions as the app (plus on-screen toasts), and gives up after 60 s. The pairing key is saved in `~/.lgtv-remote/lgtv-key.json`, readable only by you.

Thanks to Grok (xAI) for the security review behind the 2026-12-06 fixes.

## License

[MIT](LICENSE)

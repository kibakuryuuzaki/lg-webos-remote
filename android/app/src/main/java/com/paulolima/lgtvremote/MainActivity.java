package com.paulolima.lgtvremote;

import android.annotation.SuppressLint;
import android.app.Activity;
import android.content.Context;
import android.content.SharedPreferences;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.http.SslCertificate;
import android.net.wifi.WifiManager;
import android.graphics.Color;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.Base64;
import android.view.HapticFeedbackConstants;
import android.view.Window;
import android.view.WindowManager;
import android.webkit.JavascriptInterface;
import android.webkit.WebResourceRequest;
import android.webkit.WebResourceResponse;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;

import org.json.JSONArray;
import org.json.JSONObject;

import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.SocketTimeoutException;
import java.net.URLDecoder;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.regex.Pattern;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;

import okhttp3.OkHttpClient;
import okhttp3.Request;
import okhttp3.Response;
import okhttp3.WebSocket;
import okhttp3.WebSocketListener;

public class MainActivity extends Activity {

    private static final String ASSET_URL = "file:///android_asset/index.html";
    private static final String KEYSTORE_ALIAS = "lgtv_client_key_aes";

    // No default pin: the TV certificate is pinned when the first pairing completes (TOFU), after
    // checking CN=LGE TV SSG and the LG intermediate CA below. Note: LG ships the same certificate
    // on many webOS models, so this blocks random certificates but cannot prove WHICH TV answered.
    // The real proof of the TV is the pairing prompt on its screen.
    private static final String DEFAULT_LEAF_SHA256 = "";
    private static final String LG_INTERMEDIATE_SHA256 = "E2BD6464D3F51C1B95B7697D9D6773C33D9412EBA0299C568C34937D3FE68AA0";

    private static final Pattern BUTTON_PATTERN = Pattern.compile("^[A-Z0-9_]{1,18}$");
    private static final Pattern MAC_PATTERN = Pattern.compile("^([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})$");
    private static final Pattern POINTER_PATH_PATTERN = Pattern.compile("^/resources/[A-Za-z0-9._/-]+/netinput\\.pointer\\.sock$");
    private static final Pattern APP_ID_PATTERN = Pattern.compile("^[A-Za-z0-9._-]{1,80}$");
    private static final Pattern HDMI_PATTERN = Pattern.compile("^HDMI_[1-4]$");
    private static final Pattern UUID_PATTERN = Pattern.compile("^[A-Za-z0-9-]{1,64}$");
    private static final String SSDP_ST = "urn:lge-com:service:webos-second-screen:1";

    private static final Set<String> ALLOWED_SSAP_URIS = new HashSet<>(Arrays.asList(
        "ssap://system/turnOff",
        "ssap://com.webos.service.tvpower/power/turnOffScreen",
        "ssap://com.webos.service.tvpower/power/turnOnScreen",
        "ssap://audio/volumeUp",
        "ssap://audio/volumeDown",
        "ssap://audio/setMute",
        "ssap://tv/channelUp",
        "ssap://tv/channelDown",
        "ssap://media.controls/play",
        "ssap://media.controls/pause",
        "ssap://media.controls/stop",
        "ssap://media.controls/rewind",
        "ssap://media.controls/fastForward",
        "ssap://system.launcher/launch",
        "ssap://tv/switchInput",
        "ssap://ime/insertText",
        "ssap://ime/sendEnterKey",
        "ssap://ime/deleteCharacters"
    ));

    private WebView webView;
    private OkHttpClient okHttpClient;
    private WebSocket mainWs;
    private WebSocket pointerWs;
    private SharedPreferences prefs;
    private boolean pageLoaded = false;
    private boolean isConnected = false;
    private final Handler bgHandler = new Handler(Looper.getMainLooper());
    private final Runnable bgDisconnectTask = this::disconnectSockets;

    private String currentIp = "";           // empty until the TV is found on the network or typed in
    private final String currentPort = "3001"; // Fixado em WSS TLS 3001
    private String currentMac = "";          // read from the TV after pairing (or typed in)
    private String tvUuid = "";              // SSDP id of the paired TV: finds it again if its IP changes
    private volatile boolean discovering = false;
    private volatile boolean autoRescanDone = false; // one automatic search per failed-connection streak
    private final List<FoundTv> lastFound = new ArrayList<>();

    /** A TV that answered the SSDP search. */
    private static final class FoundTv {
        final String ip, name, uuid;
        FoundTv(String ip, String name, String uuid) { this.ip = ip; this.name = name; this.uuid = uuid; }
    }
    private String currentClientKey = "";
    private String pinnedLeafSha256 = DEFAULT_LEAF_SHA256;
    private int reqId = 1;
    private int connGen = 0;                 // only callbacks of the current connection are handled
    private String pendingPinSha256 = "";    // leaf seen during TOFU; saved only after pairing completes
    private String pendingButton = null;     // button pressed while the pointer socket was opening
    private final Map<String, String> pendingReqs = new HashMap<>(); // request id -> ssap uri
    private final Runnable registerTimeout = () -> {
        if (mainWs != null && !isConnected) {
            sendStatus("error", "A TV não confirmou o pareamento em 60 s. Tente de novo.");
            disconnectSockets();
        }
    };

    @SuppressLint("SetJavaScriptEnabled")
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        Window window = getWindow();
        window.addFlags(WindowManager.LayoutParams.FLAG_DRAWS_SYSTEM_BAR_BACKGROUNDS);
        window.setStatusBarColor(Color.parseColor("#0B0D12"));
        window.setNavigationBarColor(Color.parseColor("#11141C"));

        prefs = getSharedPreferences("lgtv_sec_prefs", Context.MODE_PRIVATE);
        String savedIp = prefs.getString("ip", "");
        currentIp = isValidPrivateIpv4(savedIp) ? savedIp : "";
        String savedMac = prefs.getString("mac", "");
        currentMac = isValidMac(savedMac) ? savedMac : "";
        tvUuid = prefs.getString("tv_uuid", "");
        pinnedLeafSha256 = prefs.getString("cert_pin_sha256", DEFAULT_LEAF_SHA256);
        currentClientKey = loadEncryptedClientKey();

        initPinnedOkHttp();

        WebView.setWebContentsDebuggingEnabled(false);
        webView = new WebView(this);
        webView.setBackgroundColor(Color.parseColor("#0B0D12"));
        webView.setFilterTouchesWhenObscured(true); // Anti-Tapjacking (bloqueia toque com overlay na tela)
        WebSettings settings = webView.getSettings();
        settings.setJavaScriptEnabled(true);
        settings.setDomStorageEnabled(false);
        settings.setAllowFileAccess(false);
        settings.setAllowContentAccess(false);
        settings.setAllowFileAccessFromFileURLs(false);
        settings.setAllowUniversalAccessFromFileURLs(false);
        settings.setMixedContentMode(WebSettings.MIXED_CONTENT_NEVER_ALLOW);

        webView.addJavascriptInterface(new LgNativeBridge(), "LgNative");
        webView.setWebViewClient(new WebViewClient() {
            @Override
            public boolean shouldOverrideUrlLoading(WebView view, WebResourceRequest request) {
                return true; // Bloqueia qualquer navegação externa
            }

            @Override
            public WebResourceResponse shouldInterceptRequest(WebView view, WebResourceRequest request) {
                String url = request.getUrl().toString();
                if (!ASSET_URL.equals(url)) {
                    return new WebResourceResponse("text/plain", "UTF-8", null);
                }
                return super.shouldInterceptRequest(view, request);
            }

            @Override
            public void onPageFinished(WebView view, String url) {
                pageLoaded = true;
                pushConfigToUi();
                connectOrDiscover();
            }
        });

        setContentView(webView);
        webView.loadUrl(ASSET_URL);
    }

    @Override
    protected void onStart() {
        super.onStart();
        bgHandler.removeCallbacks(bgDisconnectTask);
        if (pageLoaded && !isConnected) {
            connectOrDiscover();
        }
    }

    @Override
    protected void onStop() {
        // Mantém conectado por 5 min ao alternar de tela/app no celular; desconecta se ficar inativo
        bgHandler.removeCallbacks(bgDisconnectTask);
        bgHandler.postDelayed(bgDisconnectTask, 5 * 60 * 1000L);
        super.onStop();
    }

    // Validação estrita de IPv4 privado RFC1918 (192.168.x.x, 10.x.x.x, 172.16-31.x.x)
    private boolean isValidPrivateIpv4(String ip) {
        if (ip == null) return false;
        String[] parts = ip.trim().split("\\.");
        if (parts.length != 4) return false;
        int[] o = new int[4];
        try {
            for (int i = 0; i < 4; i++) {
                o[i] = Integer.parseInt(parts[i]);
                if (o[i] < 0 || o[i] > 255) return false;
            }
        } catch (NumberFormatException e) {
            return false;
        }
        if (o[0] == 10) return true;
        if (o[0] == 192 && o[1] == 168) return true;
        return o[0] == 172 && o[1] >= 16 && o[1] <= 31;
    }

    private boolean isValidMac(String mac) {
        return mac != null && MAC_PATTERN.matcher(mac.trim()).matches();
    }

    private static String sha256Hex(byte[] data) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        byte[] digest = md.digest(data);
        StringBuilder sb = new StringBuilder(digest.length * 2);
        for (byte b : digest) {
            sb.append(String.format("%02X", b));
        }
        return sb.toString();
    }

    // Android Keystore AES-256-GCM para criptografar a client-key no hardware do celular
    private SecretKey getOrCreateAesKey() throws Exception {
        KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
        ks.load(null);
        if (ks.containsAlias(KEYSTORE_ALIAS)) {
            KeyStore.Entry entry = ks.getEntry(KEYSTORE_ALIAS, null);
            if (entry instanceof KeyStore.SecretKeyEntry) return ((KeyStore.SecretKeyEntry) entry).getSecretKey();
            ks.deleteEntry(KEYSTORE_ALIAS); // unusable entry: start over with a new key
        }
        KeyGenerator kg = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
        KeyGenParameterSpec spec = new KeyGenParameterSpec.Builder(
            KEYSTORE_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .build();
        kg.init(spec);
        return kg.generateKey();
    }

    /** Deletes the stored client-key and the Keystore key (used when either is unreadable). */
    private void resetKeyStorage() {
        prefs.edit().remove("enc_client_key").remove("enc_iv").apply();
        try {
            KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
            ks.load(null);
            if (ks.containsAlias(KEYSTORE_ALIAS)) ks.deleteEntry(KEYSTORE_ALIAS);
        } catch (Exception ignored) {}
    }

    /** Returns false if the key could not be saved (the TV will ask to pair again next time). */
    private boolean saveEncryptedClientKey(String plainKey) {
        if (plainKey == null || plainKey.isEmpty()) {
            prefs.edit().remove("enc_client_key").remove("enc_iv").apply();
            return true;
        }
        for (int attempt = 0; attempt < 2; attempt++) {
            try {
                Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
                cipher.init(Cipher.ENCRYPT_MODE, getOrCreateAesKey()); // Keystore picks a fresh random IV
                byte[] iv = cipher.getIV();
                byte[] cipherText = cipher.doFinal(plainKey.getBytes(StandardCharsets.UTF_8));
                prefs.edit()
                    .putString("enc_client_key", Base64.encodeToString(cipherText, Base64.NO_WRAP))
                    .putString("enc_iv", Base64.encodeToString(iv, Base64.NO_WRAP))
                    .apply();
                return true;
            } catch (Exception e) {
                resetKeyStorage(); // broken or invalidated key: retry once with a new one
            }
        }
        return false;
    }

    private String loadEncryptedClientKey() {
        try {
            String encB64 = prefs.getString("enc_client_key", null);
            String ivB64 = prefs.getString("enc_iv", null);
            if (encB64 == null || ivB64 == null) return "";
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            GCMParameterSpec spec = new GCMParameterSpec(128, Base64.decode(ivB64, Base64.NO_WRAP));
            cipher.init(Cipher.DECRYPT_MODE, getOrCreateAesKey(), spec);
            byte[] plain = cipher.doFinal(Base64.decode(encB64, Base64.NO_WRAP));
            return new String(plain, StandardCharsets.UTF_8);
        } catch (Exception e) {
            resetKeyStorage(); // unreadable: drop it so the next pairing saves a clean copy
            return "";
        }
    }

    // Certificate Pinning SHA-256 + TOFU restrito a certificado assinado pela CA da LG webOS
    private void initPinnedOkHttp() {
        try {
            final X509TrustManager pinnedManager = new X509TrustManager() {
                @Override
                public void checkClientTrusted(X509Certificate[] chain, String authType) throws CertificateException {
                    throw new CertificateException("Client certificates not supported");
                }

                @Override
                public void checkServerTrusted(X509Certificate[] chain, String authType) throws CertificateException {
                    if (chain == null || chain.length == 0) {
                        throw new CertificateException("Cadeia TLS vazia");
                    }
                    try {
                        X509Certificate leaf = chain[0];
                        leaf.checkValidity();
                        String leafHash = sha256Hex(leaf.getEncoded());

                        // Se já temos pin salvo, exige correspondência exata do SHA-256
                        if (pinnedLeafSha256 != null && !pinnedLeafSha256.isEmpty()) {
                            if (!pinnedLeafSha256.equalsIgnoreCase(leafHash)) {
                                throw new CertificateException("Certificado da TV não bate com o Pin SHA-256 salvo!");
                            }
                            return;
                        }

                        // TOFU (após reset explícito): exige cadeia completa (>= 2) com CN=LGE TV SSG assinado pela LGE SSG Intermediate CA
                        if (chain.length < 2) {
                            throw new CertificateException("Cadeia TLS incompleta: ausente CA intermediária da LG");
                        }
                        String cn = new SslCertificate(leaf).getIssuedTo().getCName();
                        if (!"LGE TV SSG".equals(cn)) {
                            throw new CertificateException("Certificado não pertence a uma TV LG webOS");
                        }
                        X509Certificate issuer = chain[1];
                        issuer.checkValidity();
                        String issuerHash = sha256Hex(issuer.getEncoded());
                        if (!LG_INTERMEDIATE_SHA256.equalsIgnoreCase(issuerHash)) {
                            throw new CertificateException("CA intermediária da TV LG inválida");
                        }
                        leaf.verify(issuer.getPublicKey());
                        pendingPinSha256 = leafHash; // saved only when the TV completes pairing
                    } catch (CertificateException ce) {
                        throw ce;
                    } catch (Exception e) {
                        throw new CertificateException("Falha na verificação do certificado da TV", e);
                    }
                }

                @Override
                public X509Certificate[] getAcceptedIssuers() {
                    return new X509Certificate[]{};
                }
            };

            SSLContext sslContext = SSLContext.getInstance("TLSv1.2");
            sslContext.init(null, new TrustManager[]{pinnedManager}, new SecureRandom());

            okHttpClient = new OkHttpClient.Builder()
                .connectTimeout(5, TimeUnit.SECONDS)
                .readTimeout(0, TimeUnit.MILLISECONDS)
                .pingInterval(15, TimeUnit.SECONDS)
                .sslSocketFactory(sslContext.getSocketFactory(), pinnedManager)
                .hostnameVerifier((hostname, session) -> hostname != null && hostname.equals(currentIp) && isValidPrivateIpv4(hostname))
                .build();
        } catch (Exception e) {
            okHttpClient = null; // Fail-closed: nunca faz fallback para cliente sem Pinning
        }
    }

    private void emitToUi(final String type, final JSONObject data) {
        runOnUiThread(() -> {
            try {
                JSONObject wrapper = new JSONObject();
                wrapper.put("type", type);
                wrapper.put("data", data);
                String b64 = Base64.encodeToString(
                    wrapper.toString().getBytes(StandardCharsets.UTF_8),
                    Base64.NO_WRAP
                );
                String js = "window.onNativeEventB64 && window.onNativeEventB64('" + b64 + "');";
                webView.evaluateJavascript(js, null);
            } catch (Exception ignored) {}
        });
    }

    private void sendStatus(String status, String message) {
        isConnected = "connected".equals(status);
        try {
            JSONObject obj = new JSONObject();
            obj.put("status", status);
            obj.put("message", message);
            obj.put("ip", currentIp);
            obj.put("port", currentPort);
            obj.put("mac", currentMac);
            obj.put("hasKey", currentClientKey != null && !currentClientKey.isEmpty());
            emitToUi("status", obj);
        } catch (Exception ignored) {}
    }

    private void pushConfigToUi() {
        sendStatus("disconnected", "Pronto para conectar");
    }

    private synchronized void disconnectSockets() {
        connGen++;
        bgHandler.removeCallbacks(registerTimeout);
        pendingReqs.clear();
        pendingButton = null;
        pendingPinSha256 = "";
        if (pointerWs != null) {
            try { pointerWs.close(1000, "bye"); } catch (Exception ignored) {}
            pointerWs = null;
        }
        if (mainWs != null) {
            try { mainWs.close(1000, "bye"); } catch (Exception ignored) {}
            mainWs = null;
        }
    }

    private void connectTv(String ip, String key) {
        disconnectSockets();
        if (okHttpClient == null) {
            sendStatus("error", "Falha ao inicializar TLS Pinning");
            return;
        }
        if (!isValidPrivateIpv4(ip)) {
            sendStatus("error", "IP inválido: use apenas IP local (192.168.x.x)");
            return;
        }
        currentIp = ip.trim();
        currentClientKey = key != null ? key.trim() : "";

        String url = "wss://" + currentIp + ":" + currentPort;
        sendStatus("connecting", "Conectando via WSS (Pin SHA-256)...");

        final int gen = connGen;
        Request request = new Request.Builder().url(url).build();
        mainWs = okHttpClient.newWebSocket(request, new WebSocketListener() {
            @Override
            public void onOpen(WebSocket webSocket, Response response) {
                if (gen != connGen) { webSocket.close(1000, "stale"); return; }
                sendStatus("pairing", "Autenticando na TV LG...");
                bgHandler.removeCallbacks(registerTimeout);
                bgHandler.postDelayed(registerTimeout, 60_000L);
                sendRegisterPacket(webSocket);
            }

            @Override
            public void onMessage(WebSocket webSocket, String text) {
                if (gen != connGen) return;
                handleSsapMessage(webSocket, text);
            }

            @Override
            public void onFailure(WebSocket webSocket, Throwable t, Response response) {
                if (gen != connGen) return;
                bgHandler.removeCallbacks(registerTimeout);
                String why = describeFailure(t);
                sendStatus("error", "Sem conexão (" + currentIp + ":" + currentPort + ")" + why);
                // The TV may have a new IP (DHCP): look for it once, unless the certificate was the problem
                if (!autoRescanDone && !why.startsWith(": certificado")) {
                    autoRescanDone = true;
                    discoverTv(true);
                }
            }

            @Override
            public void onClosed(WebSocket webSocket, int code, String reason) {
                if (gen != connGen) return;
                bgHandler.removeCallbacks(registerTimeout);
                sendStatus("disconnected", "Desconectado");
            }
        });
    }

    // Manifesto SSAP enxuto: mínimo privilégio (12 permissões; READ_NETWORK_STATE lê o MAC para o Wake-on-LAN)
    private void sendRegisterPacket(WebSocket ws) {
        try {
            String[] perms = new String[]{
                "CONTROL_AUDIO",
                "CONTROL_INPUT_JOYSTICK",
                "CONTROL_INPUT_MEDIA_PLAYBACK",
                "CONTROL_INPUT_TEXT",
                "CONTROL_INPUT_TV",
                "CONTROL_MOUSE_AND_KEYBOARD",
                "CONTROL_POWER",
                "CONTROL_TV_SCREEN",
                "LAUNCH",
                "READ_CURRENT_CHANNEL",
                "READ_INSTALLED_APPS",
                "READ_NETWORK_STATE"
            };
            JSONArray permArr = new JSONArray();
            for (String p : perms) permArr.put(p);

            JSONObject manifest = new JSONObject();
            manifest.put("manifestVersion", 1);
            manifest.put("appVersion", "1.1");
            manifest.put("permissions", permArr);

            JSONObject payload = new JSONObject();
            payload.put("forcePairing", false);
            payload.put("pairingType", "PROMPT");
            payload.put("manifest", manifest);
            if (currentClientKey != null && !currentClientKey.isEmpty()) {
                payload.put("client-key", currentClientKey);
            }

            JSONObject pkt = new JSONObject();
            pkt.put("id", "register_0");
            pkt.put("type", "register");
            pkt.put("payload", payload);

            ws.send(pkt.toString());
        } catch (Exception ignored) {}
    }

    /** Short reason for a failed connection (certificate problems are named as such). */
    private static String describeFailure(Throwable t) {
        for (Throwable c = t; c != null; c = c.getCause()) {
            if (c instanceof CertificateException) return ": certificado recusado (" + c.getMessage() + ")";
        }
        String m = t != null ? t.getMessage() : null;
        return m == null ? "" : ": " + (m.length() > 120 ? m.substring(0, 120) : m);
    }

    private void handleSsapMessage(WebSocket ws, String raw) {
        try {
            JSONObject msg = new JSONObject(raw);
            String type = msg.optString("type");
            String id = msg.optString("id");
            JSONObject payload = msg.optJSONObject("payload");

            if ("register_0".equals(id) && "error".equals(type)) {
                // Pairing refused on the TV, or the saved key was revoked: forget it and say why
                currentClientKey = "";
                saveEncryptedClientKey("");
                String err = msg.optString("error", "pareamento recusado");
                disconnectSockets();
                sendStatus("error", "A TV recusou o pareamento: " + err);
                return;
            }

            if ("registered".equals(type) && "register_0".equals(id)) {
                String key = payload != null ? payload.optString("client-key", "") : "";
                if (key.isEmpty()) {
                    disconnectSockets();
                    sendStatus("error", "A TV respondeu sem client-key. Tente parear de novo.");
                    return;
                }
                bgHandler.removeCallbacks(registerTimeout);
                if (!pendingPinSha256.isEmpty()) {
                    pinnedLeafSha256 = pendingPinSha256;
                    prefs.edit().putString("cert_pin_sha256", pendingPinSha256).apply();
                    pendingPinSha256 = "";
                }
                currentClientKey = key;
                boolean saved = saveEncryptedClientKey(currentClientKey);
                autoRescanDone = false;
                sendStatus("connected", "Conectado (WSS Pin) · " + currentIp + (saved ? "" : " · chave não salva: a TV vai pedir pareamento de novo"));
                requestPointerSocket();
                subscribeVolume();
                requestInstalledApps();
                requestNetworkInfo();
                return;
            }

            if ("register_0".equals(id) && "response".equals(type)) {
                sendStatus("pairing", "Aceite o pareamento na tela da TV!");
                return;
            }

            if (pendingReqs.containsKey(id)) {
                String uri = pendingReqs.remove(id);
                if ("error".equals(type)) {
                    sendStatus(isConnected ? "connected" : "error", "A TV recusou o comando (" + uri.replace("ssap://", "") + "): " + msg.optString("error", "erro"));
                }
                return;
            }

            if ("net_info".equals(id)) {
                if (payload != null && !"error".equals(type)) saveMacFromTv(payload);
                return; // older TVs without this call keep the MAC typed by hand
            }

            if (("ptr_req".equals(id) || "apps_req".equals(id) || "vol_sub".equals(id)) && "error".equals(type)) {
                sendStatus(isConnected ? "connected" : "error", "A TV recusou " + id + ": " + msg.optString("error", "erro"));
                return;
            }

            if ("vol_sub".equals(id) && payload != null) {
                emitToUi("volume", payload);
                return;
            }

            if ("apps_req".equals(id) && payload != null) {
                emitToUi("apps", payload);
                return;
            }

            if ("ptr_req".equals(id) && payload != null) {
                String sockPath = payload.optString("socketPath", "");
                if (!sockPath.isEmpty()) {
                    openPointerSocket(sockPath);
                }
            }
        } catch (Exception ignored) {}
    }

    private void requestPointerSocket() {
        sendSsapInternal("ptr_req", "request", "ssap://com.webos.service.networkinput/getPointerInputSocket", new JSONObject());
    }

    private void subscribeVolume() {
        sendSsapInternal("vol_sub", "subscribe", "ssap://audio/getVolume", new JSONObject());
    }

    private void requestInstalledApps() {
        sendSsapInternal("apps_req", "request", "ssap://com.webos.applicationManager/listLaunchPoints", new JSONObject());
    }

    private void requestNetworkInfo() {
        sendSsapInternal("net_info", "request", "ssap://com.webos.service.connectionmanager/getinfo", new JSONObject());
    }

    /** Saves the MAC of the TV interface that has the IP we are connected to (wired or Wi-Fi). */
    private void saveMacFromTv(JSONObject info) {
        String mac = "";
        for (String k : new String[]{"wiredInfo", "wifiInfo"}) {
            JSONObject nic = info.optJSONObject(k);
            if (nic == null) continue;
            String m = nic.optString("macAddress", "");
            if (!isValidMac(m)) continue;
            if (currentIp.equals(nic.optString("ipAddress", ""))) { mac = m; break; }
            if (mac.isEmpty() && "connected".equals(nic.optString("state", ""))) mac = m;
        }
        if (mac.isEmpty()) return;
        mac = mac.replace('-', ':').toUpperCase(Locale.ROOT);
        if (mac.equals(currentMac)) return;
        currentMac = mac;
        prefs.edit().putString("mac", currentMac).apply();
        sendStatus("connected", "Conectado (WSS Pin) · " + currentIp + " · MAC lido da TV");
    }

    /** Connects to the saved IP, or searches the network when there is none yet. */
    private void connectOrDiscover() {
        if (isValidPrivateIpv4(currentIp)) connectTv(currentIp, currentClientKey);
        else discoverTv(false);
    }

    /** SSDP search for LG webOS TVs on the Wi-Fi. Runs on a background thread. */
    private void discoverTv(final boolean auto) {
        if (discovering) return;
        discovering = true;
        if (!auto) sendStatus("connecting", "Procurando a TV na rede Wi-Fi...");
        new Thread(() -> {
            List<FoundTv> tvs = ssdpSearch(3500);
            runOnUiThread(() -> {
                discovering = false;
                onDiscovery(tvs, auto);
            });
        }).start();
    }

    private void onDiscovery(List<FoundTv> tvs, boolean auto) {
        synchronized (lastFound) {
            lastFound.clear();
            lastFound.addAll(tvs);
        }
        try {
            JSONArray arr = new JSONArray();
            for (FoundTv t : tvs) {
                JSONObject o = new JSONObject();
                o.put("ip", t.ip);
                o.put("name", t.name);
                o.put("uuid", t.uuid);
                arr.put(o);
            }
            JSONObject data = new JSONObject();
            data.put("tvs", arr);
            emitToUi("tvs", data);
        } catch (Exception ignored) {}

        FoundTv pick = null;
        for (FoundTv t : tvs) {
            if (!tvUuid.isEmpty() && tvUuid.equals(t.uuid)) { pick = t; break; }
        }
        if (pick == null && tvs.size() == 1) pick = tvs.get(0);

        if (pick != null) {
            if (auto && pick.ip.equals(currentIp)) {
                sendStatus("error", "A TV está em " + currentIp + " mas não aceitou a conexão. Tente de novo em instantes.");
                return;
            }
            useTv(pick);
        } else if (tvs.size() > 1) {
            sendStatus("error", "Achei " + tvs.size() + " TVs LG: escolha a sua na aba ⚙️ TV.");
        } else {
            sendStatus("error", "Nenhuma TV LG respondeu na rede. Confira se ela está ligada e no mesmo Wi-Fi"
                + (isValidMac(currentMac) ? " (o botão ligar usa Wake-on-LAN)." : "."));
        }
    }

    private void useTv(FoundTv tv) {
        currentIp = tv.ip;
        if (!tv.uuid.isEmpty()) tvUuid = tv.uuid;
        prefs.edit().putString("ip", currentIp).putString("tv_uuid", tvUuid).apply();
        connectTv(currentIp, currentClientKey);
    }

    private List<FoundTv> ssdpSearch(int millis) {
        List<FoundTv> found = new ArrayList<>();
        WifiManager.MulticastLock lock = null;
        DatagramSocket s = null;
        try {
            WifiManager wm = (WifiManager) getApplicationContext().getSystemService(Context.WIFI_SERVICE);
            if (wm != null) {
                lock = wm.createMulticastLock("lgtv-ssdp");
                lock.setReferenceCounted(false);
                lock.acquire();
            }
            s = new DatagramSocket();
            bindToWifi(s);
            s.setSoTimeout(300);
            byte[] query = ("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\n"
                + "MX: 2\r\nST: " + SSDP_ST + "\r\n\r\n").getBytes(StandardCharsets.US_ASCII);
            InetAddress group = InetAddress.getByName("239.255.255.250");
            byte[] buf = new byte[4096];
            long end = System.currentTimeMillis() + millis;
            long nextSend = 0;
            int sends = 0;
            while (System.currentTimeMillis() < end) {
                if (sends < 3 && System.currentTimeMillis() >= nextSend) {
                    s.send(new DatagramPacket(query, query.length, group, 1900));
                    sends++;
                    nextSend = System.currentTimeMillis() + 800;
                }
                DatagramPacket p = new DatagramPacket(buf, buf.length);
                try { s.receive(p); } catch (SocketTimeoutException e) { continue; }
                String ip = p.getAddress().getHostAddress();
                if (!isValidPrivateIpv4(ip)) continue;
                String resp = new String(p.getData(), 0, p.getLength(), StandardCharsets.UTF_8);
                String name = "", uuid = "";
                boolean isLg = false;
                for (String line : resp.split("\r?\n")) {
                    int c = line.indexOf(':');
                    if (c <= 0) continue;
                    String key = line.substring(0, c).trim().toLowerCase(Locale.ROOT);
                    String val = line.substring(c + 1).trim();
                    if (key.equals("st") && val.equalsIgnoreCase(SSDP_ST)) isLg = true;
                    if (key.equals("usn") && val.startsWith("uuid:")) {
                        int e = val.indexOf("::");
                        String u = e > 5 ? val.substring(5, e) : val.substring(5);
                        if (UUID_PATTERN.matcher(u).matches()) uuid = u;
                    }
                    if (key.equals("dlnadevicename.lge.com")) {
                        try { name = URLDecoder.decode(val, "UTF-8"); } catch (Exception ignored) { name = val; }
                    }
                }
                if (!isLg) continue;
                boolean dup = false;
                for (FoundTv t : found) dup |= t.ip.equals(ip);
                if (dup) continue;
                name = name.replaceAll("[\\p{Cntrl}<>]", "").trim();
                if (name.length() > 60) name = name.substring(0, 60);
                found.add(new FoundTv(ip, name.isEmpty() ? "TV LG webOS" : name, uuid));
            }
        } catch (Exception ignored) {
        } finally {
            if (s != null) s.close();
            if (lock != null) try { lock.release(); } catch (Exception ignored) {}
        }
        return found;
    }

    // Prevenção contra SSRF: garante que o socketPath de ponteiro aponta exclusivamente para wss://<currentIp>:3001/resources/...
    private void openPointerSocket(String socketPath) {
        try {
            URI uri = URI.create(socketPath);
            if (!"wss".equalsIgnoreCase(uri.getScheme())) return;
            if (!currentIp.equals(uri.getHost())) return;
            if (uri.getPort() != 3001) return;
            if (uri.getPath() == null || !POINTER_PATH_PATTERN.matcher(uri.getPath()).matches()) return;

            if (pointerWs != null) {
                try { pointerWs.close(1000, "reopen"); } catch (Exception ignored) {}
            }
            final int gen = connGen;
            Request req = new Request.Builder().url(socketPath).build();
            pointerWs = okHttpClient.newWebSocket(req, new WebSocketListener() {
                @Override
                public void onOpen(WebSocket webSocket, Response response) {
                    if (gen != connGen) { webSocket.close(1000, "stale"); return; }
                    String b = pendingButton;
                    pendingButton = null;
                    if (b != null) webSocket.send("type:button\nname:" + b + "\n\n");
                }

                @Override
                public void onFailure(WebSocket webSocket, Throwable t, Response response) {
                    if (webSocket == pointerWs) pointerWs = null;
                }

                @Override
                public void onClosed(WebSocket webSocket, int code, String reason) {
                    if (webSocket == pointerWs) pointerWs = null;
                }
            });
        } catch (Exception ignored) {}
    }

    private void sendSsapInternal(String customId, String type, String uri, JSONObject payload) {
        if (mainWs == null) return;
        try {
            JSONObject pkt = new JSONObject();
            String id = customId != null ? customId : ("req_" + (reqId++));
            if (customId == null) {
                if (pendingReqs.size() > 100) pendingReqs.clear();
                pendingReqs.put(id, uri);
            }
            pkt.put("id", id);
            pkt.put("type", type);
            pkt.put("uri", uri);
            if (payload != null) pkt.put("payload", payload);
            mainWs.send(pkt.toString());
        } catch (Exception ignored) {}
    }

    private void vibrateTap() {
        runOnUiThread(() -> {
            if (webView != null) {
                webView.performHapticFeedback(
                    HapticFeedbackConstants.KEYBOARD_TAP,
                    HapticFeedbackConstants.FLAG_IGNORE_GLOBAL_SETTING
                );
            }
        });
    }

    private void sendWakeOnLan(String macStr) {
        if (!isValidMac(macStr)) return;
        new Thread(() -> {
            try {
                String clean = macStr.replace(":", "").replace("-", "").trim();
                byte[] macBytes = new byte[6];
                for (int i = 0; i < 6; i++) {
                    macBytes[i] = (byte) Integer.parseInt(clean.substring(i * 2, i * 2 + 2), 16);
                }
                byte[] magic = new byte[6 + 16 * 6];
                for (int i = 0; i < 6; i++) magic[i] = (byte) 0xFF;
                for (int i = 6; i < magic.length; i += 6) {
                    System.arraycopy(macBytes, 0, magic, i, 6);
                }
                List<String> targets = new ArrayList<>();
                targets.add("255.255.255.255");
                if (isValidPrivateIpv4(currentIp)) {
                    String[] octets = currentIp.split("\\.");
                    targets.add(octets[0] + "." + octets[1] + "." + octets[2] + ".255");
                }

                DatagramSocket socket = new DatagramSocket();
                socket.setBroadcast(true);
                bindToWifi(socket); // otherwise a VPN can swallow the broadcast
                for (int round = 0; round < 3; round++) {
                    for (String target : targets) {
                        for (int port : new int[]{9, 7}) {
                            socket.send(new DatagramPacket(magic, magic.length, InetAddress.getByName(target), port));
                        }
                    }
                    Thread.sleep(100);
                }
                socket.close();
            } catch (Exception ignored) {}
        }).start();
    }

    private void bindToWifi(DatagramSocket socket) {
        try {
            ConnectivityManager cm = (ConnectivityManager) getSystemService(Context.CONNECTIVITY_SERVICE);
            if (cm == null) return;
            for (Network n : cm.getAllNetworks()) {
                NetworkCapabilities caps = cm.getNetworkCapabilities(n);
                if (caps != null && caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) {
                    n.bindSocket(socket);
                    return;
                }
            }
        } catch (Exception ignored) {}
    }

    public class LgNativeBridge {

        @JavascriptInterface
        public void haptic() {
            vibrateTap();
        }

        @JavascriptInterface
        public void saveAndConnect(String ip, String port, String mac) {
            vibrateTap();
            if (!isValidPrivateIpv4(ip)) {
                sendStatus("error", "Bloqueado: informe apenas IP privado (ex.: 192.168.0.20) ou use Procurar TV");
                return;
            }
            String m = mac == null ? "" : mac.trim();
            if (!m.isEmpty() && !isValidMac(m)) {
                sendStatus("error", "Formato de MAC inválido (use AA:BB:CC:DD:EE:FF ou deixe em branco)");
                return;
            }
            currentIp = ip.trim();
            currentMac = m.replace('-', ':').toUpperCase(Locale.ROOT);
            prefs.edit()
                .putString("ip", currentIp)
                .putString("mac", currentMac)
                .apply();
            connectTv(currentIp, currentClientKey);
        }

        @JavascriptInterface
        public void reconnect() {
            vibrateTap();
            autoRescanDone = false;
            connectOrDiscover();
        }

        @JavascriptInterface
        public void discover() {
            vibrateTap();
            discoverTv(false);
        }

        /** Picks one TV from the last search (only IPs that really answered are accepted). */
        @JavascriptInterface
        public void useFoundTv(String ip) {
            vibrateTap();
            FoundTv pick = null;
            synchronized (lastFound) {
                for (FoundTv t : lastFound) if (t.ip.equals(ip)) pick = t;
            }
            if (pick == null) return;
            final FoundTv chosen = pick;
            runOnUiThread(() -> useTv(chosen));
        }

        @JavascriptInterface
        public void resetKeyAndPair() {
            vibrateTap();
            currentClientKey = "";
            pinnedLeafSha256 = ""; // Permite re-pinar (TOFU) ao parear de novo
            saveEncryptedClientKey("");
            prefs.edit().remove("cert_pin_sha256").apply();
            if (isValidPrivateIpv4(currentIp)) connectTv(currentIp, "");
            else discoverTv(false);
        }

        @JavascriptInterface
        public void wakeOnLan() {
            vibrateTap();
            sendWakeOnLan(currentMac);
        }

        // Prevenção contra injeção de quebras de linha no protocolo do socket de ponteiro
        @JavascriptInterface
        public void sendButton(String name) {
            vibrateTap();
            if (name == null || !BUTTON_PATTERN.matcher(name).matches()) return;
            WebSocket p = pointerWs;
            if (p != null && p.send("type:button\nname:" + name + "\n\n")) return;
            // No pointer socket yet (or it died): keep the press and open one; it is sent on open
            pointerWs = null;
            pendingButton = name;
            requestPointerSocket();
        }

        @JavascriptInterface
        public void pointerMove(int dx, int dy) {
            int safeDx = Math.max(-500, Math.min(500, dx));
            int safeDy = Math.max(-500, Math.min(500, dy));
            if (pointerWs != null) {
                pointerWs.send("type:move\ndx:" + safeDx + "\ndy:" + safeDy + "\n\n");
            }
        }

        @JavascriptInterface
        public void pointerClick() {
            vibrateTap();
            if (pointerWs != null) {
                pointerWs.send("type:click\n\n");
            }
        }

        @JavascriptInterface
        public void pointerScroll(int dy) {
            vibrateTap();
            int safeDy = Math.max(-50, Math.min(50, dy));
            if (pointerWs != null) {
                pointerWs.send("type:scroll\ndx:0\ndy:" + safeDy + "\n\n");
            }
        }

        // Lista fechada (whitelist) de URIs SSAP + reconstrução estrita do payload por URI
        @JavascriptInterface
        public void ssap(String uri, String jsonPayload) {
            vibrateTap();
            if (uri == null || !ALLOWED_SSAP_URIS.contains(uri)) return;
            try {
                JSONObject raw = (jsonPayload == null || jsonPayload.isEmpty())
                    ? new JSONObject()
                    : new JSONObject(jsonPayload);
                JSONObject clean = new JSONObject();

                switch (uri) {
                    case "ssap://system.launcher/launch":
                        String appId = raw.optString("id", "").trim();
                        if (!APP_ID_PATTERN.matcher(appId).matches()) return;
                        clean.put("id", appId); // Descarta params / contentId / URLs
                        break;
                    case "ssap://tv/switchInput":
                        String inputId = raw.optString("inputId", "").trim();
                        if (!HDMI_PATTERN.matcher(inputId).matches()) return;
                        clean.put("inputId", inputId);
                        break;
                    case "ssap://audio/setMute":
                        clean.put("mute", raw.optBoolean("mute", false));
                        break;
                    case "ssap://com.webos.service.tvpower/power/turnOffScreen":
                    case "ssap://com.webos.service.tvpower/power/turnOnScreen":
                        clean.put("standbyMode", "active");
                        break;
                    case "ssap://ime/deleteCharacters":
                        clean.put("count", 1);
                        break;
                    case "ssap://ime/insertText":
                        String txt = raw.optString("text", "");
                        if (txt.isEmpty() || txt.length() > 200) return;
                        clean.put("text", txt);
                        clean.put("replace", 0);
                        break;
                    default:
                        // Todos os outros comandos (volumeUp/Down, turnOff, play/pause, etc.) vão com payload vazio {}
                        break;
                }
                sendSsapInternal(null, "request", uri, clean);
            } catch (Exception ignored) {}
        }
    }

    @Override
    protected void onDestroy() {
        disconnectSockets();
        super.onDestroy();
    }
}

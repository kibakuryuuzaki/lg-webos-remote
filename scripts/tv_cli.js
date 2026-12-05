/**
 * Script de teste rápido (Node 22+) para parear e enviar comandos a uma TV LG webOS (defina LG_TV_IP)
 * Zero dependências externas (usa WebSocket nativo do Node).
 * Salva a client-key do pareamento em ~/.lgtv-remote/lgtv-key.json.
 *
 * Exemplos de uso:
 *   LG_TV_IP=192.168.1.100 node scripts/tv_cli.js toast "Olá!"
 *   LG_TV_IP=192.168.1.100 node scripts/tv_cli.js volup
 *   LG_TV_IP=192.168.1.100 node scripts/tv_cli.js voldown
 *   LG_TV_IP=192.168.1.100 node scripts/tv_cli.js mute
 *   LG_TV_IP=192.168.1.100 node scripts/tv_cli.js btn HOME
 *   LG_TV_IP=192.168.1.100 node scripts/tv_cli.js off
 */

process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';

const fs = require('fs');
const os = require('os');
const path = require('path');

const TV_IP = process.env.LG_TV_IP;
if (!TV_IP) { console.error('Defina LG_TV_IP (ex.: LG_TV_IP=192.168.1.100 node scripts/tv_cli.js toast Olá)'); process.exit(2); }
const TV_PORT = process.env.LG_TV_PORT || '3001';
const KEY_DIR = path.join(os.homedir(), '.lgtv-remote');
const KEY_FILE = path.join(KEY_DIR, 'lgtv-key.json');

const cmd = (process.argv[2] || 'toast').toLowerCase();
const arg = process.argv.slice(3).join(' ') || 'Controle remoto conectado!';

function loadSavedKey() {
  try {
    if (fs.existsSync(KEY_FILE)) {
      const data = JSON.parse(fs.readFileSync(KEY_FILE, 'utf8'));
      return data[TV_IP] || null;
    }
  } catch (_e) {}
  return null;
}

function saveKey(key) {
  try {
    if (!fs.existsSync(KEY_DIR)) {
      fs.mkdirSync(KEY_DIR, { recursive: true });
    }
    let current = {};
    if (fs.existsSync(KEY_FILE)) {
      current = JSON.parse(fs.readFileSync(KEY_FILE, 'utf8'));
    }
    current[TV_IP] = key;
    fs.writeFileSync(KEY_FILE, JSON.stringify(current, null, 2), 'utf8');
  } catch (_e) {}
}

const MANIFEST = {
  manifestVersion: 1,
  appVersion: '1.1',
  signed: {
    created: '20140509',
    appId: 'com.lge.test',
    vendorId: 'com.lge',
    localizedAppNames: { '': 'LG Remote App', 'pt-BR': 'Controle Remoto LG' },
    localizedVendorNames: { '': 'LG Electronics' },
    permissions: [
      'TEST_SECURE',
      'CONTROL_INPUT_TEXT',
      'CONTROL_MOUSE_AND_KEYBOARD',
      'READ_INSTALLED_APPS',
      'READ_LGE_SDX',
      'READ_NOTIFICATIONS',
      'SEARCH',
      'WRITE_SETTINGS',
      'WRITE_NOTIFICATION_ALERT',
      'CONTROL_POWER',
      'READ_CURRENT_CHANNEL',
      'READ_RUNNING_APPS',
      'READ_UPDATE_INFO',
      'UPDATE_FROM_REMOTE_APP',
      'READ_LGE_TV_INPUT_EVENTS',
      'READ_TV_CURRENT_TIME',
    ],
    serial: '2f930e2d2cfe083771f68e4fe7bb07',
  },
  permissions: [
    'LAUNCH',
    'LAUNCH_WEBAPP',
    'APP_TO_APP',
    'CLOSE',
    'TEST_OPEN',
    'TEST_PROTECTED',
    'CONTROL_AUDIO',
    'CONTROL_DISPLAY',
    'CONTROL_INPUT_JOYSTICK',
    'CONTROL_INPUT_MEDIA_RECORDING',
    'CONTROL_INPUT_MEDIA_PLAYBACK',
    'CONTROL_INPUT_TV',
    'CONTROL_INPUT_TEXT',
    'CONTROL_MOUSE_AND_KEYBOARD',
    'CONTROL_POWER',
    'READ_APP_STATUS',
    'READ_CURRENT_CHANNEL',
    'READ_INPUT_DEVICE_LIST',
    'READ_INSTALLED_APPS',
    'READ_NETWORK_STATE',
    'READ_RUNNING_APPS',
    'READ_TV_CHANNEL_LIST',
    'WRITE_NOTIFICATION_TOAST',
    'READ_POWER_STATE',
    'READ_COUNTRY_INFO',
    'CONTROL_TV_SCREEN',
    'SEARCH',
  ],
};

const protocol = String(TV_PORT) === '3001' ? 'wss' : 'ws';
const wsUrl = `${protocol}://${TV_IP}:${TV_PORT}`;
const ws = new WebSocket(wsUrl);

ws.onopen = () => {
  const savedKey = loadSavedKey();
  const payload = {
    forcePairing: false,
    pairingType: 'PROMPT',
    manifest: MANIFEST,
  };
  if (savedKey) payload['client-key'] = savedKey;

  ws.send(JSON.stringify({ id: 'reg_1', type: 'register', payload }));
};

ws.onmessage = (event) => {
  const msg = JSON.parse(event.data);

  if (msg.id === 'reg_1' && msg.type === 'response') {
    console.log('📺 Confirme o pareamento na tela da TV LG...');
    return;
  }

  if (msg.id === 'reg_1' && msg.type === 'error') {
    console.error('❌ Pareamento recusado/cancelado na TV:', msg.error);
    ws.close();
    process.exit(1);
  }

  if (msg.type === 'registered') {
    const key = msg.payload && msg.payload['client-key'];
    if (key) saveKey(key);
    console.log(`✅ Pareado com a TV LG (${TV_IP})`);
    runCommand();
    return;
  }

  if (msg.id === 'cmd_1') {
    if (cmd === 'btn' && msg.payload && msg.payload.socketPath) {
      const pws = new WebSocket(msg.payload.socketPath);
      pws.onopen = () => {
        const btnName = (process.argv[3] || 'HOME').toUpperCase();
        pws.send(`type:button\nname:${btnName}\n\n`);
        console.log(`🎯 Botão enviado: ${btnName}`);
        setTimeout(() => {
          pws.close();
          ws.close();
          process.exit(0);
        }, 300);
      };
      return;
    }
    console.log('🎯 Resposta da TV:', JSON.stringify(msg.payload || {}));
    ws.close();
    process.exit(0);
  }
};

ws.onerror = (err) => {
  console.error('❌ Erro ao conectar na TV:', err.message || wsUrl);
  process.exit(1);
};

function runCommand() {
  const map = {
    toast: {
      uri: 'ssap://system.notifications/createToast',
      payload: { message: arg },
    },
    volup: { uri: 'ssap://audio/volumeUp', payload: {} },
    voldown: { uri: 'ssap://audio/volumeDown', payload: {} },
    mute: { uri: 'ssap://audio/setMute', payload: { mute: true } },
    unmute: { uri: 'ssap://audio/setMute', payload: { mute: false } },
    off: { uri: 'ssap://system/turnOff', payload: {} },
    btn: {
      uri: 'ssap://com.webos.service.networkinput/getPointerInputSocket',
      payload: {},
    },
  };

  const chosen = map[cmd] || map.toast;
  ws.send(
    JSON.stringify({
      id: 'cmd_1',
      type: 'request',
      uri: chosen.uri,
      payload: chosen.payload,
    })
  );
}

/**
 * Script de teste rápido (Node 18+) para parear e enviar comandos a uma TV LG webOS (defina LG_TV_IP).
 * Zero dependências externas: um cliente WebSocket mínimo sobre TLS (node:tls).
 *
 * Segurança:
 * - Só fala WSS na porta 3001 e só com IP privado (192.168.x.x, 10.x.x.x, 172.16-31.x.x).
 * - O certificado precisa ser o da TV LG (CN=LGE TV SSG, assinado pela CA intermediária da LG).
 *   A LG usa o mesmo certificado em muitos modelos, então isso barra certificados quaisquer,
 *   mas não prova QUAL TV respondeu: a prova é o aviso de pareamento na tela da TV.
 * - A client-key fica em ~/.lgtv-remote/lgtv-key.json, legível só pelo seu usuário.
 *
 * Exemplos de uso:
 *   LG_TV_IP=192.168.1.100 node scripts/tv_cli.js toast "Olá!"
 *   LG_TV_IP=192.168.1.100 node scripts/tv_cli.js volup
 *   LG_TV_IP=192.168.1.100 node scripts/tv_cli.js voldown
 *   LG_TV_IP=192.168.1.100 node scripts/tv_cli.js mute
 *   LG_TV_IP=192.168.1.100 node scripts/tv_cli.js btn HOME
 *   LG_TV_IP=192.168.1.100 node scripts/tv_cli.js off
 */

const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const tls = require('tls');

const LG_INTERMEDIATE_SHA256 = 'E2BD6464D3F51C1B95B7697D9D6773C33D9412EBA0299C568C34937D3FE68AA0';
const TV_PORT = 3001;
const TIMEOUT_MS = 60_000; // tempo para aceitar o pareamento na TV
const BUTTON_RE = /^[A-Z0-9_]{1,18}$/;
const POINTER_PATH_RE = /^\/resources\/[A-Za-z0-9._/-]+\/netinput\.pointer\.sock$/;

function isPrivateIpv4(ip) {
  const p = String(ip || '').trim().split('.');
  if (p.length !== 4 || p.some((x) => !/^\d{1,3}$/.test(x) || Number(x) > 255)) return false;
  const [a, b] = p.map(Number);
  return a === 10 || (a === 192 && b === 168) || (a === 172 && b >= 16 && b <= 31);
}

const TV_IP = (process.env.LG_TV_IP || '').trim();
if (!TV_IP) { console.error('Defina LG_TV_IP (ex.: LG_TV_IP=192.168.1.100 node scripts/tv_cli.js toast Olá)'); process.exit(2); }
if (!isPrivateIpv4(TV_IP)) { console.error('LG_TV_IP precisa ser um IP privado da sua rede (ex.: 192.168.1.100)'); process.exit(2); }
if (process.env.LG_TV_PORT && process.env.LG_TV_PORT !== '3001') {
  console.error('Só a porta 3001 (WSS) é aceita: na 3000 a client-key iria sem criptografia.');
  process.exit(2);
}

const KEY_DIR = path.join(os.homedir(), '.lgtv-remote');
const KEY_FILE = path.join(KEY_DIR, 'lgtv-key.json');

const cmd = (process.argv[2] || 'toast').toLowerCase();
const arg = process.argv.slice(3).join(' ') || 'Controle remoto conectado!';

let btnName = null;
if (cmd === 'btn') {
  btnName = (process.argv[3] || 'HOME').toUpperCase();
  if (!BUTTON_RE.test(btnName)) { console.error(`Nome de botão inválido: ${JSON.stringify(btnName)} (use letras, números e _)`); process.exit(2); }
}

function loadSavedKey() {
  try {
    if (fs.existsSync(KEY_FILE)) return JSON.parse(fs.readFileSync(KEY_FILE, 'utf8'))[TV_IP] || null;
  } catch (_e) {}
  return null;
}

function saveKey(key) {
  try {
    fs.mkdirSync(KEY_DIR, { recursive: true, mode: 0o700 });
    let current = {};
    if (fs.existsSync(KEY_FILE)) current = JSON.parse(fs.readFileSync(KEY_FILE, 'utf8'));
    current[TV_IP] = key;
    fs.writeFileSync(KEY_FILE, JSON.stringify(current, null, 2), { encoding: 'utf8', mode: 0o600 });
    try { fs.chmodSync(KEY_FILE, 0o600); } catch (_e) {}
  } catch (e) {
    console.error('⚠️  Não consegui salvar a client-key (a TV vai pedir pareamento de novo):', e.message);
  }
}

// As 11 permissões do app Android + o aviso na tela (toast). Sem bloco "signed".
const MANIFEST = {
  manifestVersion: 1,
  appVersion: '1.1',
  permissions: [
    'CONTROL_AUDIO', 'CONTROL_INPUT_JOYSTICK', 'CONTROL_INPUT_MEDIA_PLAYBACK', 'CONTROL_INPUT_TEXT',
    'CONTROL_INPUT_TV', 'CONTROL_MOUSE_AND_KEYBOARD', 'CONTROL_POWER', 'CONTROL_TV_SCREEN',
    'LAUNCH', 'READ_CURRENT_CHANNEL', 'READ_INSTALLED_APPS', 'WRITE_NOTIFICATION_TOAST',
  ],
};

function fail(msg) {
  console.error(`❌ ${msg}`);
  process.exit(1);
}

/** Checks that the server certificate is the LG webOS one (CN + intermediate CA + signature + dates). */
function checkLgCertificate(socket) {
  const leaf = socket.getPeerCertificate(true);
  if (!leaf || !leaf.raw) throw new Error('a TV não enviou certificado');
  if (!leaf.subject || leaf.subject.CN !== 'LGE TV SSG') throw new Error(`certificado não é de TV LG (CN=${leaf.subject && leaf.subject.CN})`);
  const issuer = leaf.issuerCertificate;
  if (!issuer || !issuer.raw || issuer === leaf) throw new Error('cadeia sem a CA intermediária da LG');
  const issuerHash = crypto.createHash('sha256').update(issuer.raw).digest('hex').toUpperCase();
  if (issuerHash !== LG_INTERMEDIATE_SHA256) throw new Error('CA intermediária não é a da LG');
  const leafX = new crypto.X509Certificate(leaf.raw);
  const issuerX = new crypto.X509Certificate(issuer.raw);
  if (!leafX.verify(issuerX.publicKey)) throw new Error('assinatura do certificado da TV inválida');
  const now = Date.now();
  if (now < Date.parse(leafX.validFrom) || now > Date.parse(leafX.validTo)) throw new Error('certificado da TV fora da validade');
}

/**
 * Minimal WebSocket client over TLS (RFC 6455): text frames, ping/pong, close.
 * The certificate is checked by checkLgCertificate before anything is sent.
 */
function connectWss(host, port, pathname, { onOpen, onMessage, onClose }) {
  // rejectUnauthorized is off only because the LG chain doesn't reach a public root;
  // checkLgCertificate runs on 'secureConnect' and closes the socket before any data is sent.
  const socket = tls.connect({ host, port, rejectUnauthorized: false });
  const key = crypto.randomBytes(16).toString('base64');
  let buf = Buffer.alloc(0);
  let open = false;
  let closed = false;
  let fragments = [];

  const finish = (reason) => {
    if (closed) return;
    closed = true;
    socket.destroy();
    onClose(reason);
  };

  const frame = (opcode, payload) => {
    const data = Buffer.from(payload);
    const mask = crypto.randomBytes(4);
    let header;
    if (data.length < 126) header = Buffer.from([0x80 | opcode, 0x80 | data.length]);
    else if (data.length < 65536) { header = Buffer.alloc(4); header[0] = 0x80 | opcode; header[1] = 0x80 | 126; header.writeUInt16BE(data.length, 2); }
    else { header = Buffer.alloc(10); header[0] = 0x80 | opcode; header[1] = 0x80 | 127; header.writeBigUInt64BE(BigInt(data.length), 2); }
    const masked = Buffer.alloc(data.length);
    for (let i = 0; i < data.length; i++) masked[i] = data[i] ^ mask[i % 4];
    return Buffer.concat([header, mask, masked]);
  };

  socket.on('secureConnect', () => {
    try {
      checkLgCertificate(socket);
    } catch (e) {
      return finish(`certificado recusado: ${e.message}`);
    }
    socket.write(
      `GET ${pathname} HTTP/1.1\r\nHost: ${host}:${port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n` +
      `Sec-WebSocket-Key: ${key}\r\nSec-WebSocket-Version: 13\r\n\r\n`
    );
  });

  socket.on('data', (chunk) => {
    buf = Buffer.concat([buf, chunk]);
    if (!open) {
      const end = buf.indexOf('\r\n\r\n');
      if (end < 0) return;
      const head = buf.slice(0, end).toString('latin1');
      buf = buf.slice(end + 4);
      const accept = crypto.createHash('sha1').update(key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest('base64');
      if (!/^HTTP\/1\.1 101/.test(head) || !head.toLowerCase().includes(`sec-websocket-accept: ${accept.toLowerCase()}`)) {
        return finish(`handshake WebSocket recusado: ${head.split('\r\n')[0]}`);
      }
      open = true;
      onOpen();
    }
    while (buf.length >= 2) {
      const fin = (buf[0] & 0x80) !== 0;
      const opcode = buf[0] & 0x0f;
      let len = buf[1] & 0x7f;
      let off = 2;
      if (len === 126) { if (buf.length < 4) return; len = buf.readUInt16BE(2); off = 4; }
      else if (len === 127) { if (buf.length < 10) return; len = Number(buf.readBigUInt64BE(2)); off = 10; }
      const masked = (buf[1] & 0x80) !== 0;
      if (buf.length < off + (masked ? 4 : 0) + len) return;
      const maskKey = masked ? buf.slice(off, off + 4) : null;
      if (masked) off += 4;
      let payload = buf.slice(off, off + len);
      buf = buf.slice(off + len);
      if (maskKey) payload = Buffer.from(payload.map((b, i) => b ^ maskKey[i % 4]));
      if (opcode === 0x8) return finish('a TV fechou a conexão');
      if (opcode === 0x9) { socket.write(frame(0xa, payload)); continue; }
      if (opcode === 0xa) continue;
      if (opcode === 0x1 || opcode === 0x0) {
        fragments.push(payload);
        if (fin) {
          const text = Buffer.concat(fragments).toString('utf8');
          fragments = [];
          onMessage(text);
        }
      }
    }
  });

  socket.on('error', (e) => finish(`erro de conexão: ${e.message}`));
  socket.on('close', () => finish('conexão encerrada'));

  return {
    send: (text) => socket.write(frame(0x1, text)),
    close: () => {
      if (!closed) { try { socket.write(frame(0x8, Buffer.alloc(0))); } catch (_e) {} }
      finish('fechado');
    },
  };
}

const deadline = setTimeout(() => fail(`a TV não respondeu em ${TIMEOUT_MS / 1000} s`), TIMEOUT_MS);
let done = false;

const ws = connectWss(TV_IP, TV_PORT, '/', {
  onOpen: () => {
    const payload = { forcePairing: false, pairingType: 'PROMPT', manifest: MANIFEST };
    const savedKey = loadSavedKey();
    if (savedKey) payload['client-key'] = savedKey;
    ws.send(JSON.stringify({ id: 'reg_1', type: 'register', payload }));
  },
  onMessage: (text) => {
    let msg;
    try { msg = JSON.parse(text); } catch (_e) { return; }

    if (msg.id === 'reg_1' && msg.type === 'response') {
      console.log('📺 Confirme o pareamento na tela da TV LG...');
      return;
    }
    if (msg.id === 'reg_1' && msg.type === 'error') fail(`pareamento recusado/cancelado na TV: ${msg.error}`);

    if (msg.id === 'reg_1' && msg.type === 'registered') {
      const key = msg.payload && msg.payload['client-key'];
      if (!key) fail('a TV respondeu sem client-key');
      saveKey(key);
      console.log(`✅ Pareado com a TV LG (${TV_IP})`);
      runCommand();
      return;
    }

    if (msg.id === 'cmd_1') {
      if (msg.type === 'error') fail(`a TV recusou o comando: ${msg.error}`);
      if (cmd === 'btn') return pressButton(msg.payload && msg.payload.socketPath);
      console.log('🎯 Resposta da TV:', JSON.stringify(msg.payload || {}));
      done = true;
      clearTimeout(deadline);
      ws.close();
      process.exit(0);
    }
  },
  onClose: (reason) => { if (!done) fail(reason); },
});

/** Opens the pointer socket (same checks as the Android app) and sends one button. */
function pressButton(socketPath) {
  let u;
  try { u = new URL(String(socketPath)); } catch (_e) { fail(`socketPath inválido: ${socketPath}`); }
  if (u.protocol !== 'wss:' || u.hostname !== TV_IP || Number(u.port) !== TV_PORT || !POINTER_PATH_RE.test(u.pathname)) {
    fail(`socketPath recusado (precisa ser wss://${TV_IP}:3001/resources/.../netinput.pointer.sock): ${socketPath}`);
  }
  const pws = connectWss(TV_IP, TV_PORT, u.pathname, {
    onOpen: () => {
      pws.send(`type:button\nname:${btnName}\n\n`);
      console.log(`🎯 Botão enviado: ${btnName}`);
      setTimeout(() => {
        done = true;
        clearTimeout(deadline);
        pws.close();
        ws.close();
        process.exit(0);
      }, 300);
    },
    onMessage: () => {},
    onClose: (reason) => { if (!done) fail(`socket do ponteiro: ${reason}`); },
  });
}

function runCommand() {
  const map = {
    toast: { uri: 'ssap://system.notifications/createToast', payload: { message: arg } },
    volup: { uri: 'ssap://audio/volumeUp', payload: {} },
    voldown: { uri: 'ssap://audio/volumeDown', payload: {} },
    mute: { uri: 'ssap://audio/setMute', payload: { mute: true } },
    unmute: { uri: 'ssap://audio/setMute', payload: { mute: false } },
    off: { uri: 'ssap://system/turnOff', payload: {} },
    btn: { uri: 'ssap://com.webos.service.networkinput/getPointerInputSocket', payload: {} },
  };
  const chosen = map[cmd] || map.toast;
  ws.send(JSON.stringify({ id: 'cmd_1', type: 'request', uri: chosen.uri, payload: chosen.payload }));
}

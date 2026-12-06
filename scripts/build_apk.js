/**
 * Compilador local blindado do Controle-TV-LG.apk (Node.js)
 * - NÃO embute nenhuma client-key no binário do APK (o celular faz o pareamento próprio e guarda no Android Keystore AES-256-GCM)
 * - Gera e usa um Keystore privado exclusivo de release em ~/.lgtv-remote/lgtv-release.jks (fora do repositório)
 * - Compila na pasta isolada %LOCALAPPDATA%\lgtv-apk-build e copia o Controle-TV-LG.apk assinado para a pasta do projeto
 *
 * Uso:
 *   node scripts/build_apk.js
 */

const { execFileSync } = require('child_process');
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');

const SDK_BASE = process.env.LGTV_SDK_BASE || path.join(process.env.LOCALAPPDATA || os.homedir(), 'lgtv-sdk');
const BUILD_DIR = path.join(os.tmpdir(), 'lgtv-apk-build');
const PROJ_DIR = path.resolve(__dirname, '..');
const SRC_NATIVE = path.join(PROJ_DIR, 'android');
const APK_DEST = path.join(PROJ_DIR, 'lg-webos-remote.apk');

const SECRETS_DIR = path.join(os.homedir(), '.lgtv-remote');
const JKS_FILE = path.join(SECRETS_DIR, 'lgtv-release.jks');
const JKS_META = path.join(SECRETS_DIR, 'lgtv-keystore.json');
const KEY_ALIAS = 'lgtv_release';

// Paths go into a Windows command line (gradle.bat): refuse characters cmd.exe would interpret.
for (const p of [SDK_BASE, BUILD_DIR]) {
  if (/["&|<>^%!]/.test(p)) { console.error(`Path not allowed (special characters): ${p}`); process.exit(2); }
}

// The keystore and its password stay in ~/.lgtv-remote, readable only by you.
// (chmod is a no-op on Windows; there the folder inherits your user profile permissions.)
function ensureReleaseKeystore() {
  if (!fs.existsSync(SECRETS_DIR)) {
    fs.mkdirSync(SECRETS_DIR, { recursive: true, mode: 0o700 });
  }
  try { fs.chmodSync(SECRETS_DIR, 0o700); } catch (_e) {}
  if (fs.existsSync(JKS_FILE) && fs.existsSync(JKS_META)) {
    return JSON.parse(fs.readFileSync(JKS_META, 'utf8'));
  }
  const pass = crypto.randomBytes(24).toString('hex');
  const keytool = path.join(SDK_BASE, 'jdk17', 'bin', 'keytool.exe');
  if (fs.existsSync(JKS_FILE)) fs.unlinkSync(JKS_FILE);

  execFileSync(
    keytool,
    [
      '-genkeypair',
      '-v',
      '-keystore',
      JKS_FILE,
      '-alias',
      KEY_ALIAS,
      '-keyalg',
      'RSA',
      '-keysize',
      '2048',
      '-validity',
      '10000',
      '-storepass:env',
      'LGTV_KS_PASS',
      '-keypass:env',
      'LGTV_KS_PASS',
      '-dname',
      'CN=LG webOS Remote',
    ],
    { stdio: 'ignore', env: { ...process.env, LGTV_KS_PASS: pass } } // password via env, never on the command line
  );

  const meta = { keystorePath: JKS_FILE, alias: KEY_ALIAS, password: pass };
  fs.writeFileSync(JKS_META, JSON.stringify(meta, null, 2), { encoding: 'utf8', mode: 0o600 });
  try { fs.chmodSync(JKS_FILE, 0o600); } catch (_e) {}
  console.log('🔐 Keystore exclusivo de release gerado em ~/.lgtv-remote/lgtv-release.jks');
  return meta;
}

const ks = ensureReleaseKeystore();

fs.rmSync(BUILD_DIR, { recursive: true, force: true });
fs.cpSync(SRC_NATIVE, BUILD_DIR, { recursive: true });

const gradleBat = path.join(SDK_BASE, 'gradle-8.5', 'bin', 'gradle.bat');
// .bat files need cmd.exe; the paths were checked above. With /s, cmd strips the outer pair of
// quotes, so the whole command is wrapped once more (otherwise a path with a space breaks).
execFileSync(process.env.ComSpec || 'cmd.exe', ['/d', '/s', '/c', `""${gradleBat}" -p "${BUILD_DIR}" assembleRelease --no-daemon"`], {
  stdio: 'inherit',
  windowsVerbatimArguments: true,
  env: {
    ...process.env,
    JAVA_HOME: path.join(SDK_BASE, 'jdk17'),
    ANDROID_HOME: path.join(SDK_BASE, 'android-sdk'),
    ANDROID_SDK_ROOT: path.join(SDK_BASE, 'android-sdk'),
    LGTV_JKS_PATH: ks.keystorePath,
    LGTV_JKS_PASS: ks.password,
    LGTV_JKS_ALIAS: ks.alias,
  },
});

const builtApk = path.join(
  BUILD_DIR,
  'app',
  'build',
  'outputs',
  'apk',
  'release',
  'app-release.apk'
);
fs.copyFileSync(builtApk, APK_DEST);
console.log(`✅ APK blindado gerado com sucesso: ${APK_DEST} (${fs.statSync(APK_DEST).size} bytes)`);

/**
 * Compilador local blindado do Controle-TV-LG.apk (Node.js)
 * - NÃO embute nenhuma client-key no binário do APK (o celular faz o pareamento próprio e guarda no Android Keystore AES-256-GCM)
 * - Gera e usa um Keystore privado exclusivo de release em ~/.lgtv-remote/lgtv-release.jks (fora do repositório)
 * - Compila na pasta isolada %LOCALAPPDATA%\lgtv-apk-build e copia o Controle-TV-LG.apk assinado para a pasta do projeto
 *
 * Uso:
 *   node scripts/build_apk.js
 */

const { execFileSync, execSync } = require('child_process');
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

function ensureReleaseKeystore() {
  if (!fs.existsSync(SECRETS_DIR)) {
    fs.mkdirSync(SECRETS_DIR, { recursive: true });
  }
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
      '-storepass',
      pass,
      '-keypass',
      pass,
      '-dname',
      'CN=LG webOS Remote',
    ],
    { stdio: 'ignore' }
  );

  const meta = { keystorePath: JKS_FILE, alias: KEY_ALIAS, password: pass };
  fs.writeFileSync(JKS_META, JSON.stringify(meta, null, 2), 'utf8');
  console.log('🔐 Keystore exclusivo de release gerado em ~/.lgtv-remote/lgtv-release.jks');
  return meta;
}

const ks = ensureReleaseKeystore();

fs.rmSync(BUILD_DIR, { recursive: true, force: true });
fs.cpSync(SRC_NATIVE, BUILD_DIR, { recursive: true });

const gradleBat = path.join(SDK_BASE, 'gradle-8.5', 'bin', 'gradle.bat');
execSync(`"${gradleBat}" -p "${BUILD_DIR}" assembleRelease --no-daemon`, {
  stdio: 'inherit',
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

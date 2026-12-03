// Creates everything that must never be committed, inside .local/:
//   - a throwaway certificate authority (CA) and certificates for Keycloak, for
//     the MCP server and for the server that hosts the client metadata document
//   - random passwords for the Keycloak admin and the demo user, and the secret
//     behind the demo user's one-time codes
// Safe to run again: existing files are kept. Use --force to replace them.
import { execFileSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

const root = join(import.meta.dirname, '..');
const local = join(root, '.local');
const certs = join(local, 'certs');
const envFile = join(local, 'keycloak.env');

const openssl = findOpenssl();

if (process.argv.includes('--force')) rmSync(local, { recursive: true, force: true });
mkdirSync(certs, { recursive: true });

const ca = { key: join(certs, 'ca.key'), crt: join(certs, 'ca.crt') };
if (existsSync(ca.key) && existsSync(ca.crt)) {
  console.log('kept     local CA');
} else {
  // Name constraints: even if someone trusted this CA, it could only vouch
  // for localhost and notes.test, never for a real website.
  run([
    'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-noenc', '-sha256',
    '-days', '365', '-subj', '/CN=notes-mcp-oauth local CA',
    '-keyout', ca.key, '-out', ca.crt,
  ], [
    'basicConstraints=critical,CA:TRUE,pathlen:0',
    'keyUsage=critical,keyCertSign,cRLSign',
    'subjectKeyIdentifier=hash',
    'nameConstraints=critical,permitted;DNS:localhost,permitted;DNS:notes.test,permitted;IP:127.0.0.1/255.255.255.255',
  ]);
  console.log('created  local CA');
  // Certificates signed by an older CA would no longer be valid.
  for (const name of ['keycloak', 'client', 'mcp']) {
    for (const ext of ['key', 'crt']) rmSync(join(certs, `${name}.${ext}`), { force: true });
  }
}

issue('keycloak', 'DNS:localhost,IP:127.0.0.1');
issue('client', 'DNS:client.notes.test');
issue('mcp', 'DNS:localhost');

const secret = () => randomBytes(18).toString('base64url');
const wanted = {
  KC_BOOTSTRAP_ADMIN_USERNAME: () => 'admin',
  KC_BOOTSTRAP_ADMIN_PASSWORD: secret,
  NOTES_DEMO_PASSWORD: secret,
  NOTES_DEMO_OTP_SECRET: () => randomBytes(16).toString('hex'),
};
const env = existsSync(envFile) ? readFileSync(envFile, 'utf8') : '';
const missing = Object.keys(wanted).filter((name) => !env.includes(`${name}=`));
if (missing.length) {
  writeFileSync(envFile, env + missing.map((name) => `${name}=${wanted[name]()}\n`).join(''), { mode: 0o600 });
  console.log(`created  ${missing.join(', ')} in .local/keycloak.env`);
} else {
  console.log('kept     passwords');
}

function issue(name, san) {
  const key = join(certs, `${name}.key`);
  const crt = join(certs, `${name}.crt`);
  if (existsSync(key) && existsSync(crt)) return console.log(`kept     certificate for ${name}`);
  run([
    'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-noenc', '-sha256',
    '-days', '365', '-subj', `/CN=${name}`, '-CA', ca.crt, '-CAkey', ca.key,
    '-keyout', key, '-out', crt,
  ], [
    'basicConstraints=critical,CA:FALSE',
    'keyUsage=critical,digitalSignature',
    'extendedKeyUsage=serverAuth',
    `subjectAltName=${san}`,
  ]);
  console.log(`created  certificate for ${name}`);
}

function run(args, extensions) {
  // An own, empty config file: results do not depend on the machine's openssl.cnf.
  const config = join(local, 'openssl.cnf');
  writeFileSync(config, '[req]\ndistinguished_name = dn\n[dn]\n');
  try {
    execFileSync(openssl, [...args, '-config', config, ...extensions.flatMap((e) => ['-addext', e])], {
      stdio: ['ignore', 'ignore', 'pipe'],
    });
  } finally {
    rmSync(config, { force: true });
  }
}

function findOpenssl() {
  const candidates = [
    'openssl',
    'C:\\Program Files\\Git\\mingw64\\bin\\openssl.exe',
    'C:\\Program Files\\Git\\usr\\bin\\openssl.exe',
  ];
  for (const candidate of candidates) {
    try {
      const version = execFileSync(candidate, ['version'], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] });
      if (/^OpenSSL 3\.([2-9]|\d\d)|^OpenSSL [4-9]/.test(version)) return candidate;
    } catch { /* try the next one */ }
  }
  console.error('OpenSSL 3.2 or newer was not found. It comes with Git for Windows: https://git-scm.com');
  process.exit(1);
}

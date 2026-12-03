// Shared by the scripts: local addresses, the local CA and generated passwords.
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import tls from 'node:tls';

const local = join(import.meta.dirname, '..', '..', '.local');

export { ISSUER, RESOURCE } from '../../src/config.ts';
export const CLIENT_ID = 'https://client.notes.test:9443/client.json';

// Trust only our own CA, and only inside this process.
export function trustLocalCa() {
  tls.setDefaultCACertificates([readFileSync(join(local, 'certs', 'ca.crt'), 'utf8')]);
}

export function readSecrets() {
  const lines = readFileSync(join(local, 'keycloak.env'), 'utf8').trim().split(/\r?\n/);
  return Object.fromEntries(lines.map((l) => [l.slice(0, l.indexOf('=')), l.slice(l.indexOf('=') + 1)]));
}

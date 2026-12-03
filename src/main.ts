import { readFileSync } from 'node:fs';
import { createServer } from 'node:https';
import { join } from 'node:path';
import tls from 'node:tls';
import { createRemoteJWKSet } from 'jose';
import { createVerifier } from './auth/verifier.ts';
import { KEYS_URL, RESOURCE } from './config.ts';
import { createApp } from './http/app.ts';

const certs = join(import.meta.dirname, '..', '.local', 'certs');

// The only server this one ever contacts is Keycloak, so it trusts only the
// local CA that signed Keycloak's certificate.
tls.setDefaultCACertificates([readFileSync(join(certs, 'ca.crt'), 'utf8')]);

const server = createServer(
  { key: readFileSync(join(certs, 'mcp.key')), cert: readFileSync(join(certs, 'mcp.crt')) },
  createApp(createVerifier(createRemoteJWKSet(new URL(KEYS_URL)))),
);
// 127.0.0.1: other devices on the network cannot connect.
server.listen(Number(new URL(RESOURCE).port), '127.0.0.1', () => console.log(`Listening on ${RESOURCE}`));

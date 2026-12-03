import { readFileSync } from 'node:fs';
import { createServer } from 'node:https';
import { join } from 'node:path';
import tls from 'node:tls';
import { createRemoteJWKSet } from 'jose';
import { createVerifier } from './auth/verifier.ts';
import { KEYS_URL, RESOURCE } from './config.ts';
import { createApp } from './http/app.ts';
import { createHandler } from './mcp/handler.ts';
import { SqliteNoteStore } from './notes/sqlite-store.ts';

const local = join(import.meta.dirname, '..', '.local');
const certs = join(local, 'certs');
// The check scripts use another file, so they never touch real notes.
const notes = process.env.NOTES_FILE ?? join(local, 'notes.sqlite');

// The only server this one ever contacts is Keycloak, so it trusts only the
// local CA that signed Keycloak's certificate.
tls.setDefaultCACertificates([readFileSync(join(certs, 'ca.crt'), 'utf8')]);

const server = createServer(
  { key: readFileSync(join(certs, 'mcp.key')), cert: readFileSync(join(certs, 'mcp.crt')) },
  createApp(
    createVerifier(createRemoteJWKSet(new URL(KEYS_URL))),
    createHandler(new SqliteNoteStore(notes)),
  ),
);
// 127.0.0.1: other devices on the network cannot connect.
server.listen(Number(new URL(RESOURCE).port), '127.0.0.1', () => console.log(`Listening on ${RESOURCE}`));

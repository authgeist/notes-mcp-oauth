import { readFileSync } from 'node:fs';
import { createServer } from 'node:https';
import { join } from 'node:path';
import { OAuthError, OAuthErrorCode } from '@modelcontextprotocol/server';
import { RESOURCE } from './config.ts';
import { createApp } from './http/app.ts';

const certs = join(import.meta.dirname, '..', '.local', 'certs');

// Until the real token checks exist, nobody gets in.
const refuseEveryone = {
  verifyAccessToken: async () => { throw new OAuthError(OAuthErrorCode.InvalidToken, 'No token is accepted yet'); },
};

const server = createServer(
  { key: readFileSync(join(certs, 'mcp.key')), cert: readFileSync(join(certs, 'mcp.crt')) },
  createApp(refuseEveryone),
);
// 127.0.0.1: other devices on the network cannot connect.
server.listen(Number(new URL(RESOURCE).port), '127.0.0.1', () => console.log(`Listening on ${RESOURCE}`));

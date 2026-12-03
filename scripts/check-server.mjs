// Steps 5 and 6 check: starts the real server over HTTPS next to the real
// Keycloak, follows the discovery steps a client would, and tries real tokens.
import { randomUUID } from 'node:crypto';
import { spawn } from 'node:child_process';
import { connect } from 'node:net';
import { networkInterfaces } from 'node:os';
import { join } from 'node:path';
import { check, finish, logIn, readToken, redeem, token } from './lib/login.mjs';
import { ISSUER, RESOURCE, readSecrets } from './lib/local.mjs';

const { port, origin } = new URL(RESOURCE);
const server = spawn(process.execPath, [join(import.meta.dirname, '..', 'src', 'main.ts')], { stdio: ['ignore', 'pipe', 'inherit'] });
process.on('exit', () => server.kill());
await new Promise((ready, failed) => {
  server.stdout.once('data', ready);
  server.once('exit', () => failed(new Error(`The server did not start. Is something else using port ${port}?`)));
});

const call = (headers) => fetch(RESOURCE, {
  method: 'POST',
  headers: { 'content-type': 'application/json', ...headers },
  body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }),
});

console.log('Discovery, knowing only the server address');
const refusal = await call();
const challenge = refusal.headers.get('www-authenticate') ?? '';
check('a call without a token gets 401', refusal.status === 401, refusal.status);
const metadataUrl = challenge.match(/resource_metadata="([^"]+)"/)?.[1];
check('the refusal says where the metadata is', metadataUrl?.startsWith(`${origin}/.well-known/`), challenge);
const metadata = await (await fetch(metadataUrl)).json();
check('the metadata is about exactly this server', metadata.resource === RESOURCE, metadata.resource);
const [issuer] = metadata.authorization_servers;
const at = new URL(issuer);
const login = await (await fetch(`${at.origin}/.well-known/oauth-authorization-server${at.pathname}`)).json();
check('it leads to Keycloak, which confirms its own name', issuer === ISSUER && login.issuer === issuer, login.issuer);
check('Keycloak knows the suggested permission', metadata.scopes_supported.every((s) => login.scopes_supported.includes(s)), login.scopes_supported);

console.log('\nReal tokens from Keycloak');
const tokens = await redeem(await logIn({ scope: 'openid notes:read' }));
const answer = async (bearer, headers) => {
  if (!bearer) return 'no token to try';
  const res = await call({ authorization: `Bearer ${bearer}`, ...headers });
  return `${res.status} ${res.headers.get('www-authenticate')?.match(/error_description="([^"]*)"/)?.[1] ?? ''}`.trim();
};
const tries = async (name, bearer, expected, headers) => {
  const got = await answer(bearer, headers);
  check(name, got === expected, got);
};
// 404: it got past the token checks, and there are no tools behind them yet.
await tries('the access token of a logged-in user passes', tokens.access_token, '404');
await tries('but not when a web page sends it', tokens.access_token, '403', { origin: 'https://evil.example' });
const [head, body, signature] = tokens.access_token.split('.');
const changed = Buffer.from(JSON.stringify({ ...JSON.parse(Buffer.from(body, 'base64url')), scope: 'notes:read notes:delete' })).toString('base64url');
await tries('with a permission added by hand it fails', `${head}.${changed}.${signature}`, '401 The token is not valid');
await tries('the ID token fails', tokens.id_token, '401 The token is not valid');
await tries('the refresh token fails', tokens.refresh_token, '401 The token is not valid');

const { KC_BOOTSTRAP_ADMIN_USERNAME: username, KC_BOOTSTRAP_ADMIN_PASSWORD: password } = readSecrets();
const admin = await (await fetch(`${at.origin}/realms/master/protocol/openid-connect/token`, {
  method: 'POST', body: new URLSearchParams({ grant_type: 'password', client_id: 'admin-cli', username, password }),
})).json();
await tries("the Keycloak administrator's token, from another realm, fails", admin.access_token, '401 The token is not valid');

// A program that gets a token by itself. Only an administrator can create one
// with a secret, so this does it for a moment and removes it again.
const robot = { client_id: `robot-${randomUUID()}`, client_secret: randomUUID() };
const asAdmin = { authorization: `Bearer ${admin.access_token}`, 'content-type': 'application/json' };
const created = await fetch(`${at.origin}/admin/realms/notes/clients`, {
  method: 'POST',
  headers: asAdmin,
  body: JSON.stringify({
    clientId: robot.client_id, secret: robot.client_secret, publicClient: false,
    serviceAccountsEnabled: true, standardFlowEnabled: false,
    defaultClientScopes: ['basic', 'acr'], optionalClientScopes: ['notes:delete'],
    protocolMappers: [{
      name: 'audience', protocol: 'openid-connect', protocolMapper: 'oidc-audience-mapper',
      config: { 'included.custom.audience': RESOURCE, 'access.token.claim': 'true' },
    }],
  }),
});
try {
  const alone = await token({ grant_type: 'client_credentials', scope: 'notes:delete', ...robot });
  const claims = await readToken(alone);
  check('(a program can get a token for our server with notes:delete)',
    claims.aud === RESOURCE && claims.scope === 'notes:delete', JSON.stringify(claims));
  await tries('it fails, because nobody logged in', alone.access_token, '401 Nobody logged in for this token');
} finally {
  await fetch(created.headers.get('location'), { method: 'DELETE', headers: asAdmin });
}

console.log('\nOnly this computer, only HTTPS');
const plain = await fetch(RESOURCE.replace('https', 'http')).then((r) => r.status, () => 'no answer');
check('plain HTTP gets no answer', plain === 'no answer', plain);
const addresses = Object.values(networkInterfaces()).flat().filter((a) => a.family === 'IPv4' && !a.internal).map((a) => a.address);
const reachable = (host) => new Promise((answer) => {
  const socket = connect({ host, port, timeout: 2000 });
  const end = (result) => { socket.destroy(); answer(result); };
  socket.on('connect', () => end(true)).on('error', () => end(false)).on('timeout', () => end(false));
});
const open = [];
for (const address of addresses) if (await reachable(address)) open.push(address);
check(`closed on this computer's ${addresses.length} network address(es)`, open.length === 0, open);

finish();
server.kill();

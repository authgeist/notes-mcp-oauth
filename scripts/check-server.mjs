// Steps 5 to 8 check: starts the real server over HTTPS next to the real
// Keycloak, follows the discovery steps a client would, tries real tokens and
// uses the tools, deleting included. It also plays the demo user's authenticator
// app, so it can take up to a minute. The notes go into a temporary file.
import { randomUUID } from 'node:crypto';
import { spawn } from 'node:child_process';
import { connect } from 'node:net';
import { mkdtempSync, rmSync } from 'node:fs';
import { networkInterfaces, tmpdir } from 'node:os';
import { join } from 'node:path';
import { Browser } from './lib/browser.mjs';
import { check, finish, logIn, readToken, redeem, refresh, token } from './lib/login.mjs';
import { CLIENT_ID, ISSUER, RESOURCE, readSecrets } from './lib/local.mjs';

const { port, origin } = new URL(RESOURCE);
const folder = mkdtempSync(join(tmpdir(), 'notes-check-'));
const server = spawn(process.execPath, [join(import.meta.dirname, '..', 'src', 'main.ts')], {
  stdio: ['ignore', 'pipe', 'inherit'],
  env: { ...process.env, NOTES_FILE: join(folder, 'notes.sqlite') },
});
process.on('exit', () => server.kill());
await new Promise((ready, failed) => {
  server.stdout.once('data', ready);
  server.once('exit', () => failed(new Error(`The server did not start. Is something else using port ${port}?`)));
});

const VERSION = '2026-07-28';
const call = (headers, method = 'tools/list', params = {}) => fetch(RESOURCE, {
  method: 'POST',
  headers: {
    'content-type': 'application/json',
    accept: 'application/json, text/event-stream',
    'mcp-protocol-version': VERSION,
    'mcp-method': method,
    ...(params.name && { 'mcp-name': params.name }),
    ...headers,
  },
  body: JSON.stringify({
    jsonrpc: '2.0', id: 1, method,
    params: {
      ...params,
      _meta: {
        'io.modelcontextprotocol/protocolVersion': VERSION,
        'io.modelcontextprotocol/clientInfo': { name: 'check-server', version: '1' },
        'io.modelcontextprotocol/clientCapabilities': {},
      },
    },
  }),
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
await tries('the access token of a logged-in user passes', tokens.access_token, '200');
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

console.log('\nEach tool needs its permission');
const use = async (bearer, name, args) => {
  const res = await call({ authorization: `Bearer ${bearer}` }, 'tools/call', { name, arguments: args });
  return { status: res.status, challenge: res.headers.get('www-authenticate'), result: (await res.json()).result?.structuredContent };
};
const note = { title: 'From the check', body: 'Hello' };
const denied = await use(tokens.access_token, 'create_note', note);
check('creating with only notes:read gets 403', denied.status === 403, denied.status);
const missing = denied.challenge?.match(/[ ,]scope="([^"]+)"/)?.[1];
check('the refusal names the missing permission', missing === 'notes:write', denied.challenge);
// What a client does then: ask again, for the old permissions and the new one.
const more = await redeem(await logIn({ scope: `notes:read ${missing}` }));
const made = await use(more.access_token, 'create_note', note);
check('with both permissions it works', made.status === 200 && made.result?.created, JSON.stringify(made));
const seen = await use(tokens.access_token, 'read_note', { id: made.result?.created.id });
check('the same user can read the note with the first token', seen.result?.note.body === 'Hello', JSON.stringify(seen));

console.log('\nDeleting needs a new one-time code');
const id = made.result?.created.id;
const count = async () => (await use(tokens.access_token, 'list_notes', {})).result?.notes.length;
const noDelete = await use(more.access_token, 'delete_note', { id });
check('deleting with read and write gets 403, naming notes:delete',
  noDelete.status === 403 && /[ ,]scope="notes:delete"/.test(noDelete.challenge), `${noDelete.status} ${noDelete.challenge}`);
const browser = new Browser(); // one browser, so both logins below share a session
const withCode = await logIn({ scope: 'notes:read notes:delete' }, browser);
check('Keycloak asks for the password and a code', withCode.steps.includes('password') && withCode.steps.includes('code'), withCode.steps);
const strong = await redeem(withCode);
const gone = await use(strong.access_token, 'delete_note', { id });
check('then deleting works', gone.status === 200 && gone.result?.deleted === 1, JSON.stringify(gone));
check('and the note is gone', await count() === 0, await count());

// Another client logs in with only the password. Keycloak then gives the first
// client a token that looks like a new strong login, except for amr.
await use(more.access_token, 'create_note', note);
await logIn({ client_id: CLIENT_ID.replace('client.json', 'second-client.json'), prompt: 'login' }, browser);
const misleading = await refresh(strong);
const weak = await use(misleading.access_token, 'delete_all_notes', {});
check('a token that only looks fresh gets 401, asking for a new login',
  weak.status === 401 && ['error="insufficient_user_authentication"', 'acr_values="2"', 'max_age="300"'].every((p) => weak.challenge?.includes(p)),
  `${weak.status} ${weak.challenge}`);
check('and nothing was deleted', await count() === 1, await count());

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
server.once('exit', () => rmSync(folder, { recursive: true, force: true }));
server.kill();

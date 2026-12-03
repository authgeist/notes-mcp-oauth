// Step 5 check: starts the real server over HTTPS next to the real Keycloak and
// follows the discovery steps a client would. Nobody may get in yet.
import { spawn } from 'node:child_process';
import { connect } from 'node:net';
import { networkInterfaces } from 'node:os';
import { join } from 'node:path';
import { check, finish, logIn, redeem } from './lib/login.mjs';
import { ISSUER, RESOURCE } from './lib/local.mjs';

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

console.log('\nNobody gets in');
const { access_token: real } = await redeem(await logIn());
const withToken = await call({ authorization: `Bearer ${real}` });
check('a real token from Keycloak is refused for now', real && withToken.status === 401, withToken.status);
check('a call from a web page is refused', (await call({ origin: 'https://evil.example' })).status === 403, 'something else');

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

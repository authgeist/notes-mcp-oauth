// Step 2 check: log in through Keycloak's real pages as the demo client would,
// inspect the token, and confirm that the attacks in the plan are refused.
import { createHash, createPublicKey, randomBytes, verify } from 'node:crypto';
import { Browser } from './lib/browser.mjs';
import { CLIENT_ID, ISSUER, RESOURCE, readSecrets, trustLocalCa } from './lib/local.mjs';

trustLocalCa();
const { NOTES_DEMO_PASSWORD } = readSecrets();
// The document registers http://127.0.0.1/callback without a port.
// A desktop client listens on whichever port is free, so any port must work.
const REDIRECT = 'http://127.0.0.1:53682/callback';

const meta = await (await fetch('https://localhost:8443/.well-known/oauth-authorization-server/realms/notes')).json();

let failed = 0;
function check(name, ok, detail) {
  console.log(`${ok ? 'ok  ' : 'FAIL'}  ${name}${ok ? '' : `\n      got: ${detail}`}`);
  if (!ok) failed++;
}

const pkce = () => {
  const verifier = randomBytes(32).toString('base64url');
  return { verifier, challenge: createHash('sha256').update(verifier).digest('base64url') };
};

// Builds a correct request. Tests change or remove (undefined) single parts.
function authorizationRequest(changes = {}) {
  const { verifier, challenge } = pkce();
  const params = {
    response_type: 'code',
    client_id: CLIENT_ID,
    redirect_uri: REDIRECT,
    scope: 'notes:read',
    state: randomBytes(16).toString('base64url'),
    code_challenge: challenge,
    code_challenge_method: 'S256',
    resource: RESOURCE,
    prompt: 'consent',
    ...changes,
  };
  const url = new URL(meta.authorization_endpoint);
  for (const [k, v] of Object.entries(params)) if (v !== undefined) url.searchParams.set(k, v);
  return { url: url.href, params, verifier };
}

async function logIn(changes) {
  const request = authorizationRequest(changes);
  const browser = new Browser();
  let page = await browser.open(request.url);
  if (!page.html?.includes('name="password"')) throw new Error(`No login page: ${describe(page)}`);
  page = await browser.open(Browser.formAction(page), { username: 'demo', password: NOTES_DEMO_PASSWORD });
  const consent = page.html ?? '';
  if (consent.includes('name="accept"')) page = await browser.open(Browser.formAction(page), { accept: 'Yes' });
  if (!page.leftTo) throw new Error(`Login did not finish: ${describe(page)}`);
  return { ...request, consent, callback: page.leftTo, code: page.leftTo.searchParams.get('code') };
}

async function token(params) {
  const sent = Object.entries(params).filter(([, v]) => v !== undefined);
  const res = await fetch(meta.token_endpoint, { method: 'POST', body: new URLSearchParams(sent) });
  return { status: res.status, ...(await res.json()) };
}
const redeem = (login, changes = {}) => token({
  grant_type: 'authorization_code', client_id: CLIENT_ID, code: login.code,
  redirect_uri: REDIRECT, code_verifier: login.verifier, resource: RESOURCE, ...changes,
});

const refresh = (tokens) => token({
  grant_type: 'refresh_token', client_id: CLIENT_ID, refresh_token: tokens.refresh_token, resource: RESOURCE,
});

// What Keycloak answered: an error sent to the callback, or an error page.
function describe(page) {
  if (page.leftTo) {
    const q = page.leftTo.searchParams;
    return q.has('error') ? `${q.get('error')}: ${q.get('error_description')}` : `callback with ${[...q.keys()]}`;
  }
  if (page.html?.includes('name="password"')) return 'login page';
  const text = page.html?.match(/<p class="instruction"[^>]*>([^<]*)/)?.[1].trim();
  return `error page ${page.status}: ${text}`;
}

async function refusedAtLogin(name, changes, expected) {
  const result = describe(await new Browser().open(authorizationRequest(changes).url));
  check(name, expected.test(result), result);
}

console.log('A correct login');
const login = await logIn();
const query = login.callback.searchParams;
check('the consent page names the client and the permission',
  login.consent.includes('Notes demo client') && login.consent.includes('Read and search your notes'), 'a different page');
check('the callback has a code, our state and the right iss',
  login.code && query.get('state') === login.params.state && query.get('iss') === ISSUER, login.callback.search);
const first = await redeem(login);
check('the code gives an access token', first.status === 200, JSON.stringify(first));
const claims = await readToken(first.access_token);
check('aud is only our server', claims.aud === RESOURCE, JSON.stringify(claims.aud));
check('scope is only what was asked for', claims.scope === 'notes:read', claims.scope);
check('issuer, client and type are right',
  claims.iss === ISSUER && claims.azp === CLIENT_ID && claims.typ === 'Bearer', JSON.stringify(claims));
check('sub, acr and auth_time are present',
  Boolean(claims.sub && claims.acr && Number.isInteger(claims.auth_time)), JSON.stringify(claims));
check('it lasts 5 minutes', claims.exp - claims.iat === 300, claims.exp - claims.iat);
const second = await refresh(first);
const refreshed = second.access_token ? await readToken(second.access_token) : {};
check('refreshing keeps the same audience and scope',
  refreshed.aud === RESOURCE && refreshed.scope === 'notes:read', JSON.stringify(second));

// Clients MUST send resource. One that does not must still never get a wider token.
const careless = await redeem(await logIn({ resource: undefined }), { resource: undefined });
const carelessClaims = careless.access_token ? await readToken(careless.access_token) : {};
check('leaving out resource does not widen the audience', carelessClaims.aud === RESOURCE, JSON.stringify(carelessClaims.aud ?? careless));

console.log('\nRefused: login requests');
await refusedAtLogin('no PKCE', { code_challenge: undefined, code_challenge_method: undefined }, /^invalid_request: .*code_challenge_method/);
await refusedAtLogin('weak PKCE (plain)', { code_challenge_method: 'plain' }, /^invalid_request: .*code.challenge.method/i);
await refusedAtLogin('client document on an unknown domain', { client_id: 'https://client.example.com/client.json' }, /^error page 400: Client not found/i);
await refusedAtLogin('client document over plain HTTP', { client_id: CLIENT_ID.replace('https', 'http') }, /^error page 400: Client not found/i);
await refusedAtLogin('document whose client_id is not its address', { client_id: CLIENT_ID.replace('client.json', 'wrong-id.json') }, /^error page 400: .*client_id property does not exactly match/);
await refusedAtLogin('callback on another website', { redirect_uri: 'https://attacker.example.com/callback' }, /^error page 400: Invalid parameter: redirect_uri/i);
await refusedAtLogin('callback with another path', { redirect_uri: 'http://127.0.0.1:53682/other' }, /^error page 400: Invalid parameter: redirect_uri/i);
await refusedAtLogin('another server as resource', { resource: 'https://other.example.com/mcp' }, /^error page 400: The requested resource is invalid/);
await refusedAtLogin('offline_access', { scope: 'notes:read offline_access' }, /^invalid_scope/);

console.log('\nRefused: token requests');
const refusedAtToken = (name, r, error) => check(name, r.status === 400 && r.error === error && !r.access_token, JSON.stringify(r));
refusedAtToken('wrong PKCE verifier', await redeem(await logIn(), { code_verifier: pkce().verifier }), 'invalid_grant');
refusedAtToken('another server as resource', await redeem(await logIn(), { resource: 'https://other.example.com/mcp' }), 'invalid_target');
refusedAtToken('another resource after a login without one',
  await redeem(await logIn({ resource: undefined }), { resource: 'https://other.example.com/mcp' }), 'invalid_target');
// Reuse means something was stolen, so Keycloak also ends the tokens already given.
// Each test needs its own login, or the second would fail only because of the first.
const stolenCode = await logIn();
const fromCode = await redeem(stolenCode);
refusedAtToken('using a code twice', await redeem(stolenCode), 'invalid_grant');
refusedAtToken('the refresh token from that code', await refresh(fromCode), 'invalid_grant');
const original = await redeem(await logIn());
const newest = await refresh(original);
check('(a refresh token works once)', newest.status === 200, JSON.stringify(newest));
refusedAtToken('using a refresh token twice', await refresh(original), 'invalid_grant');
refusedAtToken('the newest refresh token after that', await refresh(newest), 'invalid_grant');

console.log('\nRefused: Dynamic Client Registration');
const dcr = await fetch(meta.registration_endpoint, {
  method: 'POST', headers: { 'content-type': 'application/json' },
  body: JSON.stringify({ client_name: 'x', redirect_uris: ['http://127.0.0.1/callback'], token_endpoint_auth_method: 'none' }),
});
check('anonymous registration', dcr.status === 403, `${dcr.status} ${await dcr.text()}`);

if (process.argv.includes('--show-token')) console.log('\nClaims in the access token:', claims);
console.log(failed ? `\n${failed} check(s) failed` : '\nAll checks passed');
process.exitCode = failed ? 1 : 0;

// Checks the signature with Keycloak's public key before trusting any claim.
async function readToken(jwt) {
  const [head, body, signature] = jwt.split('.');
  const { alg, kid } = JSON.parse(Buffer.from(head, 'base64url'));
  const { keys } = await (await fetch(meta.jwks_uri)).json();
  const jwk = keys.find((k) => k.kid === kid && k.use === 'sig');
  const valid = alg === 'RS256' && jwk && verify('sha256', Buffer.from(`${head}.${body}`),
    createPublicKey({ key: jwk, format: 'jwk' }), Buffer.from(signature, 'base64url'));
  if (!valid) throw new Error('The token signature is not valid');
  return JSON.parse(Buffer.from(body, 'base64url'));
}

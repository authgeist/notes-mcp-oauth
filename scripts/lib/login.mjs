// What a client and a user do together to get a token, shared by the checks.
import { createHash, createPublicKey, randomBytes, verify } from 'node:crypto';
import { Browser } from './browser.mjs';
import { CLIENT_ID, RESOURCE, readSecrets, trustLocalCa } from './local.mjs';
import { codeAt, nextCode } from './otp.mjs';

trustLocalCa();
const secrets = readSecrets();
const DEMO = { username: 'demo', password: secrets.NOTES_DEMO_PASSWORD };
// The document registers http://127.0.0.1/callback without a port.
// A desktop client listens on whichever port is free, so any port must work.
const REDIRECT = 'http://127.0.0.1:53682/callback';

export const meta = await (await fetch('https://localhost:8443/.well-known/oauth-authorization-server/realms/notes')).json();

let failed = 0;
export function check(name, ok, detail) {
  console.log(`${ok ? 'ok  ' : 'FAIL'}  ${name}${ok ? '' : `\n      got: ${detail}`}`);
  if (!ok) failed++;
}
export function finish() {
  console.log(failed ? `\n${failed} check(s) failed` : '\nAll checks passed');
  process.exitCode = failed ? 1 : 0;
}

export const pkce = () => {
  const verifier = randomBytes(32).toString('base64url');
  return { verifier, challenge: createHash('sha256').update(verifier).digest('base64url') };
};

// Builds a correct request. Tests change or remove (undefined) single parts.
export function authorizationRequest(changes = {}) {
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

// Which of Keycloak's pages the user is looking at.
export function pageKind(page) {
  if (page.leftTo) return 'callback';
  if (page.html.includes('name="password"')) return 'password';
  if (page.html.includes('name="totpSecret"')) return 'new device';
  if (page.html.includes('name="otp"')) return 'code';
  if (page.html.includes('name="accept"')) return 'consent';
  return 'other';
}

// Plays the user: answers Keycloak's pages until it returns to the client.
// `steps` lists the pages the user had to go through.
export async function answerPages(url, browser, { code, user = DEMO } = {}) {
  const steps = [];
  let consent = '';
  let page = await browser.open(url);
  while (!page.leftTo) {
    const kind = pageKind(page);
    if (steps.includes(kind)) throw new Error(`Keycloak showed the ${kind} page twice`);
    const answer = {
      password: () => user,
      code: async () => ({ otp: code ?? await nextCode(secrets.NOTES_DEMO_OTP_SECRET) }),
      // The first login of a new user. The page holds the secret for the codes.
      'new device': () => {
        const secret = page.html.match(/name="totpSecret" value="([^"]+)"/)[1];
        return { totpSecret: secret, totp: codeAt(secret, Math.floor(Date.now() / 30_000)), userLabel: 'check' };
      },
      consent: () => ({ accept: 'Yes' }),
    }[kind];
    if (!answer) throw new Error(`Login did not finish: ${describe(page)}`);
    if (kind === 'consent') consent = page.html;
    steps.push(kind);
    page = await browser.open(Browser.formAction(page), await answer());
  }
  return { leftTo: page.leftTo, steps, consent };
}

export async function logIn(changes, browser = new Browser(), who = {}) {
  const request = authorizationRequest(changes);
  const { leftTo, steps, consent } = await answerPages(request.url, browser, who);
  return { ...request, browser, steps, consent, callback: leftTo, code: leftTo.searchParams.get('code') };
}

export async function token(params) {
  const sent = Object.entries(params).filter(([, v]) => v !== undefined);
  const res = await fetch(meta.token_endpoint, { method: 'POST', body: new URLSearchParams(sent) });
  return { status: res.status, ...(await res.json()) };
}
export const redeem = (login, changes = {}) => token({
  grant_type: 'authorization_code', client_id: login.params.client_id, code: login.code,
  redirect_uri: REDIRECT, code_verifier: login.verifier, resource: RESOURCE, ...changes,
});
export const refresh = (tokens, changes = {}) => token({
  grant_type: 'refresh_token', client_id: CLIENT_ID, refresh_token: tokens.refresh_token, resource: RESOURCE, ...changes,
});

// What Keycloak answered: an error sent to the callback, or an error page.
export function describe(page) {
  if (page.leftTo) {
    const q = page.leftTo.searchParams;
    return q.has('error') ? `${q.get('error')}: ${q.get('error_description')}` : `callback with ${[...q.keys()]}`;
  }
  if (pageKind(page) !== 'other') return `${pageKind(page)} page`;
  const text = page.html.match(/<p class="instruction"[^>]*>([^<]*)/)?.[1].trim();
  return `error page ${page.status}: ${text}`;
}

// Checks the signature with Keycloak's public key before trusting any claim.
export async function readToken({ access_token: jwt, ...answer }) {
  if (!jwt) throw new Error(`No access token: ${JSON.stringify(answer)}`);
  const [head, body, signature] = jwt.split('.');
  const { alg, kid } = JSON.parse(Buffer.from(head, 'base64url'));
  const { keys } = await (await fetch(meta.jwks_uri)).json();
  const jwk = keys.find((k) => k.kid === kid && k.use === 'sig');
  const valid = alg === 'RS256' && jwk && verify('sha256', Buffer.from(`${head}.${body}`),
    createPublicKey({ key: jwk, format: 'jwk' }), Buffer.from(signature, 'base64url'));
  if (!valid) throw new Error('The token signature is not valid');
  return JSON.parse(Buffer.from(body, 'base64url'));
}

import { createHash } from 'node:crypto';
import type { FetchLike } from '@modelcontextprotocol/client';
import { beforeEach, describe, expect, test, vi } from 'vitest';
import { waitForCallback } from '../client/callback.ts';
import { connect, useTool } from '../client/demo.ts';
import { Login } from '../client/login.ts';

const SERVER = 'https://notes.example/mcp';
const ISSUER = 'https://login.example/realm';
const CLIENT_ID = 'https://client.example/client.json';
const METADATA = 'https://notes.example/.well-known/oauth-protected-resource/mcp';

// A pretend server and login server. Tests change single parts of them.
let resource: Record<string, unknown>;
let keycloak: Record<string, unknown>;
let refuse: (tool: string, token: Token) => Response | undefined;
let refreshWorks: boolean;
let callback: (query: URLSearchParams) => void; // changes the answer of the login page
let beforeAnswer: (redirectUri: string, state: string) => Promise<void>;
let logins: URLSearchParams[]; // what the client asked for, each time
let tokenRequests: URLSearchParams[];
let registrations: number;
let contacted: Set<string>;

interface Token { scope: string; expired?: boolean; strong?: boolean }
let issued: Map<string, Token>;

beforeEach(() => {
  resource = { resource: SERVER, authorization_servers: [ISSUER], scopes_supported: ['notes:read'] };
  keycloak = {
    issuer: ISSUER, authorization_endpoint: `${ISSUER}/auth`, token_endpoint: `${ISSUER}/token`, registration_endpoint: `${ISSUER}/register`,
    response_types_supported: ['code'], code_challenge_methods_supported: ['S256'], token_endpoint_auth_methods_supported: ['none'],
    client_id_metadata_document_supported: true, authorization_response_iss_parameter_supported: true,
  };
  refuse = () => undefined;
  refreshWorks = true;
  callback = () => {};
  beforeAnswer = async () => {};
  logins = [];
  tokenRequests = [];
  registrations = 0;
  contacted = new Set();
  issued = new Map();
});

const refusal = (status: number, details: string) =>
  new Response('{}', { status, headers: { 'www-authenticate': `Bearer ${details}resource_metadata="${METADATA}"` } });
const missing = (scope: string) => refusal(403, `error="insufficient_scope", scope="${scope}", `);
const weak = () => refusal(401, 'error="insufficient_user_authentication", acr_values="2", max_age="300", scope="notes:delete", ');

const world: FetchLike = async (address, init) => {
  const url = new URL(address);
  contacted.add(url.origin);
  if (url.href === METADATA) return Response.json(resource);
  if (url.pathname.startsWith('/.well-known/')) return url.origin === new URL(ISSUER).origin ? Response.json(keycloak) : new Response('', { status: 404 });
  if (url.pathname.endsWith('/register')) { registrations++; return Response.json({ client_id: 'registered' }); }
  if (url.pathname.endsWith('/token')) {
    const body = new URLSearchParams(String(init!.body));
    tokenRequests.push(body);
    const refreshing = body.get('grant_type') === 'refresh_token';
    if (refreshing && !refreshWorks) return Response.json({ error: 'invalid_grant' }, { status: 400 });
    const last = logins.at(-1)!;
    const token = { scope: last.get('scope') ?? '', strong: !refreshing && last.has('acr_values') };
    const name = `token-${issued.size}`;
    issued.set(name, token);
    return Response.json({ access_token: name, token_type: 'Bearer', expires_in: 300, refresh_token: `refresh-${name}`, scope: token.scope });
  }
  expect(url.href).toBe(SERVER);
  const token = issued.get(new Headers(init!.headers).get('authorization')?.replace('Bearer ', '') ?? '');
  if (!token) return refusal(401, 'scope="notes:read", ');
  if (token.expired) return refusal(401, 'error="invalid_token", scope="notes:read", ');
  const { id, method, params } = JSON.parse(String(init!.body));
  const refused = method === 'tools/call' && refuse(params.name, token);
  if (refused) return refused;
  const result = method === 'tools/call'
    ? { content: [], structuredContent: { used: params.name } }
    : { supportedVersions: ['2026-07-28'], capabilities: { tools: {} }, ttlMs: 0, cacheScope: 'private' };
  return Response.json({ jsonrpc: '2.0', id, result: { resultType: 'complete', _meta: { 'io.modelcontextprotocol/serverInfo': { name: 's', version: '1' } }, ...result } });
};

// Plays the user and the browser.
const openBrowser = vi.fn(async (address: string) => {
  const asked = new URL(address).searchParams;
  logins.push(asked);
  const redirectUri = asked.get('redirect_uri')!;
  await beforeAnswer(redirectUri, asked.get('state')!);
  const query = new URLSearchParams({ code: 'the-code', state: asked.get('state')!, iss: ISSUER });
  callback(query);
  await fetch(`${redirectUri}?${query}`, { headers: { connection: 'close' } });
});
const create = () => new Login({ server: SERVER, clientId: CLIENT_ID, openBrowser, fetch: world });

describe('the first login', () => {
  test('asks exactly what the specification says', async () => {
    const login = create();
    await connect(login);
    expect(logins).toHaveLength(1);
    const asked = Object.fromEntries(logins[0]!);
    expect(asked).toEqual({
      response_type: 'code', client_id: CLIENT_ID, scope: 'notes:read', resource: SERVER, code_challenge_method: 'S256',
      redirect_uri: expect.stringMatching(/^http:\/\/127\.0\.0\.1:\d+\/callback$/),
      state: expect.stringMatching(/^[\w-]{43}$/), code_challenge: expect.stringMatching(/^[\w-]{43}$/),
    });
    const sent = Object.fromEntries(tokenRequests[0]!);
    expect(sent).toEqual({
      grant_type: 'authorization_code', client_id: CLIENT_ID, code: 'the-code', resource: SERVER,
      redirect_uri: asked.redirect_uri, code_verifier: expect.any(String),
    });
    expect(createHash('sha256').update(sent.code_verifier!).digest('base64url')).toBe(asked.code_challenge);
  });

  test.each<[string, () => void, RegExp]>([
    ['the metadata is about another server', () => { resource.resource = 'https://bank.example/mcp'; }, /another server/],
    ['the metadata is about the whole website', () => { resource.resource = 'https://notes.example/'; }, /another server/],
    ['the login server has another name', () => { keycloak.issuer = 'https://evil.example'; }, /issuer/i],
    ['PKCE is not mentioned', () => { delete keycloak.code_challenge_methods_supported; }, /PKCE/],
    ['PKCE is only plain', () => { keycloak.code_challenge_methods_supported = ['plain']; }, /PKCE/],
    ['the login page has no HTTPS', () => { keycloak.authorization_endpoint = 'http://login.example/auth'; }, /HTTPS/],
    ['the token address has no HTTPS', () => { keycloak.token_endpoint = 'http://login.example/token'; }, /HTTPS/],
    ['client metadata documents are not supported', () => { delete keycloak.client_id_metadata_document_supported; }, /does not register itself/],
  ])('stops before opening a browser when %s', async (_, change, reason) => {
    change();
    await expect(connect(create())).rejects.toThrow(reason);
    expect(logins).toHaveLength(0);
    expect(registrations).toBe(0);
  });
});

describe('coming back from the login page', () => {
  test.each<[string, (query: URLSearchParams) => void]>([
    ['another login server', (q) => q.set('iss', 'https://evil.example')],
    ['an unnamed login server', (q) => q.delete('iss')],
  ])('a code from %s is not sent anywhere', async (_, change) => {
    callback = change;
    await expect(connect(create())).rejects.toThrow(/iss/i);
    expect(tokenRequests).toHaveLength(0);
  });

  test('the name of the login server is required even if it does not promise to send it', async () => {
    keycloak.authorization_response_iss_parameter_supported = false;
    callback = (q) => q.delete('iss');
    await expect(connect(create())).rejects.toThrow(/iss/i);
    expect(tokenRequests).toHaveLength(0);
  });

  test('an error from another login server is not shown', async () => {
    callback = (q) => { q.delete('code'); q.set('error', 'call this number'); q.set('iss', 'https://evil.example'); };
    const error = await connect(create()).catch((e: Error) => e);
    expect(String(error)).toMatch(/iss/i);
    expect(String(error)).not.toContain('call this number');
  });

  test('a refusal by the user is reported', async () => {
    callback = (q) => { q.delete('code'); q.set('error', 'access_denied'); };
    await expect(connect(create())).rejects.toThrow('The login was refused: "access_denied"');
    expect(tokenRequests).toHaveLength(0);
  });

  test('a visit without the right state is ignored, and the real login still works', async () => {
    beforeAnswer = async (redirectUri, state) => {
      for (const visit of [`${redirectUri}?code=evil&iss=${ISSUER}`, `${redirectUri}?code=evil&state=guess&iss=${ISSUER}`, `${redirectUri}/other?code=evil&state=${state}&iss=${ISSUER}`]) {
        expect((await fetch(visit, { headers: { connection: 'close' } })).status).toBe(400);
      }
    };
    await connect(create());
    expect(tokenRequests.map((r) => r.get('code'))).toEqual(['the-code']);
  });

  test('afterwards nothing listens any more', async () => {
    await connect(create());
    await expect(fetch(logins[0]!.get('redirect_uri')!)).rejects.toThrow();
  });
});

describe('when the server asks for more', () => {
  test('a missing permission is added to the ones it already had', async () => {
    refuse = (_, { scope }) => (scope.includes('notes:write') ? undefined : missing('notes:write'));
    const login = create();
    const client = await connect(login);
    expect(await useTool(client, login, 'create_note')).toEqual({ used: 'create_note' });
    expect(logins.map((l) => l.get('scope'))).toEqual(['notes:read', 'notes:read notes:write']);
    expect(logins[0]!.get('state')).not.toBe(logins[1]!.get('state'));
    expect(logins[0]!.get('code_challenge')).not.toBe(logins[1]!.get('code_challenge'));
  });

  test('a login that is too weak leads to a new login, not to a refresh', async () => {
    refuse = (_, { strong }) => (strong ? undefined : weak());
    const login = create();
    const client = await connect(login);
    expect(await useTool(client, login, 'delete_note')).toEqual({ used: 'delete_note' });
    expect(tokenRequests.map((r) => r.get('grant_type'))).toEqual(['authorization_code', 'authorization_code']);
    expect(Object.fromEntries(logins[1]!)).toMatchObject({ scope: 'notes:read notes:delete', acr_values: '2', max_age: '300' });
  });

  test.each([['permission', () => missing('notes:write')], ['login', weak]])('a server that is never satisfied with the %s does not cause an endless loop', async (_, answer) => {
    refuse = answer;
    const login = create();
    const client = await connect(login);
    await expect(useTool(client, login, 'create_note')).rejects.toThrow();
    expect(logins).toHaveLength(3); // the first one, and two for this action
  });
});

describe('an expired token', () => {
  test('is refreshed without the user', async () => {
    const login = create();
    const client = await connect(login);
    issued.get('token-0')!.expired = true;
    expect(await useTool(client, login, 'list_notes')).toEqual({ used: 'list_notes' });
    expect(logins).toHaveLength(1);
    expect(Object.fromEntries(tokenRequests[1]!)).toEqual({
      grant_type: 'refresh_token', client_id: CLIENT_ID, refresh_token: 'refresh-token-0', resource: SERVER,
    });
  });

  test('leads to a new login if it cannot be refreshed', async () => {
    const login = create();
    const client = await connect(login);
    issued.get('token-0')!.expired = true;
    refreshWorks = false;
    expect(await useTool(client, login, 'list_notes')).toEqual({ used: 'list_notes' });
    expect(logins).toHaveLength(2);
  });
});

test('only the two servers are ever contacted', async () => {
  await connect(create());
  expect([...contacted].sort()).toEqual(['https://login.example', 'https://notes.example']);
});

test.each([
  ['code=abc', 'notes:read', 'Well done', true],
  ['code=abc', 'notes:write', 'write notes too', true],
  ['code=abc', 'notes:delete', 'Code accepted', true],
  ['error=access_denied', 'notes:read', 'No login', false],
])('the last page fits the answer: %s for %s', async (query, scope, text, closes) => {
  const { redirectUri, close } = await waitForCallback('right', 1000, scope);
  try {
    const page = await (await fetch(`${redirectUri}?state=right&${query}`)).text();
    expect(page).toContain(text);
    expect(page.includes('window.close()')).toBe(closes);
  } finally {
    close();
  }
});

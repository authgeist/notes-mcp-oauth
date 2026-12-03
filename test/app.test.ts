import { request, type IncomingHttpHeaders, type OutgoingHttpHeaders, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { discoverOAuthProtectedResourceMetadata, extractWWWAuthenticateParams } from '@modelcontextprotocol/client';
import { OAuthError, OAuthErrorCode, type AuthInfo, type McpHttpHandler } from '@modelcontextprotocol/server';
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';
import { createApp } from '../src/http/app.ts';

const METADATA = '/.well-known/oauth-protected-resource/mcp';
const METADATA_URL = `https://localhost:3443${METADATA}`;
const REFUSED = new OAuthError(OAuthErrorCode.InvalidToken, 'Not valid');

// Stands for everything behind the gate. test/tools.test.ts tests the real thing.
const behind = vi.fn<McpHttpHandler['fetch']>();
const verifyAccessToken = vi.fn<(token: string) => Promise<AuthInfo>>();
let server: Server;
beforeEach(async () => {
  verifyAccessToken.mockReset().mockRejectedValue(REFUSED);
  behind.mockReset().mockImplementation(async () => new Response('behind the gate'));
  const mcp = { fetch: behind } as unknown as McpHttpHandler;
  await new Promise<void>((ready) => { server = createApp({ verifyAccessToken }, mcp).listen(0, '127.0.0.1', () => ready()); });
});
afterEach(async () => {
  await new Promise((done) => server.close(done));
});

interface Answer { status: number; headers: IncomingHttpHeaders; text: string }
// fetch() does not allow changing Host, so this uses the basic client.
function send(method: string, path: string, headers: OutgoingHttpHeaders = {}, body?: string): Promise<Answer> {
  return new Promise((resolve, reject) => {
    const { port } = server.address() as AddressInfo;
    // A new connection each time: a kept one may belong to an earlier test's server.
    const req = request({ agent: false, host: '127.0.0.1', port, method, path, headers: { host: 'localhost:3443', ...headers } }, (res) => {
      let text = '';
      res.on('data', (chunk) => { text += chunk; });
      res.on('end', () => resolve({ status: res.statusCode!, headers: res.headers, text }));
    });
    req.on('error', reject);
    req.end(body);
  });
}
const call = (headers?: OutgoingHttpHeaders, path = '/mcp') =>
  send('POST', path, { 'content-type': 'application/json', ...headers }, '{"jsonrpc":"2.0","id":1,"method":"tools/list"}');

describe('metadata document', () => {
  test('is public JSON with exactly what RFC 9728 and MCP ask for', async () => {
    const answer = await send('GET', METADATA);
    expect(answer.status).toBe(200);
    expect(answer.headers['content-type']).toMatch(/^application\/json/);
    expect(JSON.parse(answer.text)).toEqual({
      resource: 'https://localhost:3443/mcp',
      resource_name: 'Personal notes',
      authorization_servers: ['https://localhost:8443/realms/notes'],
      scopes_supported: ['notes:read'],
      bearer_methods_supported: ['header'],
    });
  });

  test('can only be read', async () => {
    const answer = await send('POST', METADATA);
    expect(answer.status).toBe(405);
    expect(answer.headers.allow).toBe('GET, HEAD');
  });

  test('the official MCP client finds it from the refusal alone', async () => {
    const refusal = await call();
    const { resourceMetadataUrl, scope } = extractWWWAuthenticateParams(
      new Response(null, { status: 401, headers: { 'www-authenticate': refusal.headers['www-authenticate']! } }));
    expect(scope).toBe('notes:read');
    const asked: string[] = [];
    const found = await discoverOAuthProtectedResourceMetadata('https://localhost:3443/mcp', { resourceMetadataUrl: resourceMetadataUrl! },
      async (url) => {
        asked.push(String(url));
        const answer = await send('GET', new URL(url).pathname);
        return new Response(answer.text, { status: answer.status });
      });
    expect(asked).toEqual([METADATA_URL]);
    expect(found.authorization_servers).toEqual(['https://localhost:8443/realms/notes']);
  });
});

describe('without a usable token', () => {
  const POINTER = `resource_metadata="${METADATA_URL}", scope="notes:read"`;

  test.each([
    ['no header', {}],
    ['a password instead of a token', { authorization: 'Basic YTpi' }],
  ])('%s: 401 that says where to log in, without an error', async (_, headers) => {
    const answer = await call(headers);
    expect(answer.status).toBe(401);
    expect(answer.headers['www-authenticate']).toBe(`Bearer ${POINTER}`);
    expect(verifyAccessToken).not.toHaveBeenCalled();
  });

  test.each<[string, OutgoingHttpHeaders]>([
    ['an empty token', { authorization: 'Bearer ' }],
    ['something after the token', { authorization: 'Bearer good extra' }],
    ['two tokens in one header', { authorization: 'Bearer good, Bearer good' }],
    ['two headers', { authorization: ['Bearer good', 'Bearer good'] as unknown as string }],
  ])('%s: 401 invalid_token, without asking the verifier', async (_, headers) => {
    const answer = await call(headers);
    expect(answer.status).toBe(401);
    expect(answer.headers['www-authenticate']).toContain('error="invalid_token"');
    expect(answer.headers['www-authenticate']).toContain(POINTER);
    expect(verifyAccessToken).not.toHaveBeenCalled();
  });

  test('a refused token: 401 invalid_token', async () => {
    const answer = await call({ authorization: 'Bearer abc.def.ghi' });
    expect(answer.status).toBe(401);
    expect(answer.headers['www-authenticate']).toBe(
      `Bearer error="invalid_token", error_description="Not valid", ${POINTER}`);
    expect(answer.text).not.toContain('abc.def.ghi');
  });

  test('a token in the address is ignored', async () => {
    const answer = await call({}, '/mcp?access_token=good');
    expect(answer.status).toBe(401);
    expect(verifyAccessToken).not.toHaveBeenCalled();
  });

  test.each(['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS', 'HEAD'])('%s is refused too', async (method) => {
    expect((await send(method, '/mcp')).status).toBe(401);
    expect(behind).not.toHaveBeenCalled();
  });

  test.each(['/mcp/', '/MCP', '/mcp/anything', '/%6dcp'])('%s is no way around it', async (path) => {
    expect((await call({}, path)).status).toBeOneOf([401, 404]);
    expect(behind).not.toHaveBeenCalled();
  });

  test('a body that is not JSON does not change the answer', async () => {
    expect((await send('POST', '/mcp', { 'content-type': 'application/json' }, '{broken')).status).toBe(401);
  });
});

describe('even if the verifier accepts the token', () => {
  const info: AuthInfo = {
    token: 'good', clientId: 'c', scopes: ['notes:read'],
    expiresAt: Date.now() / 1000 + 60, resource: new URL('https://localhost:3443/mcp'),
  };
  const { resource: _resource, ...noResource } = info;
  const { expiresAt: _expiresAt, ...noExpiry } = info;

  test('only a good one passes the gate', async () => {
    verifyAccessToken.mockResolvedValue(info);
    expect((await call({ authorization: 'Bearer good' })).text).toBe('behind the gate');
    expect(behind.mock.calls[0]?.[1]?.authInfo).toMatchObject(info);
    expect(verifyAccessToken).toHaveBeenCalledExactlyOnceWith('good');
  });

  test.each<[string, AuthInfo]>([
    ['made for another server', { ...info, resource: new URL('https://other.example/mcp') }],
    ['made for no server', noResource],
    ['expired', { ...info, expiresAt: Date.now() / 1000 - 60 }],
    ['without an expiry time', noExpiry],
  ])('one %s is refused', async (_, wrong) => {
    verifyAccessToken.mockResolvedValue(wrong);
    expect((await call({ authorization: 'Bearer good' })).status).toBe(401);
    expect(behind).not.toHaveBeenCalled();
  });

  test.each([[[]], [['openid']], [['notes:readx']]])('one with only the permissions %j gets 403 with the first one to ask for', async (scopes) => {
    verifyAccessToken.mockResolvedValue({ ...info, scopes });
    const answer = await call({ authorization: 'Bearer good' });
    expect(answer.status).toBe(403);
    expect(answer.headers['www-authenticate']).toMatch(/^Bearer error="insufficient_scope", .*scope="notes:read"$/);
  });

  test.each(['notes:write', 'notes:delete'])('%s alone is enough to pass the gate', async (scope) => {
    verifyAccessToken.mockResolvedValue({ ...info, scopes: [scope] });
    expect((await call({ authorization: 'Bearer good' })).text).toBe('behind the gate');
  });

  test('a broken verifier gives no access and shows no details', async () => {
    const log = vi.spyOn(console, 'error').mockImplementation(() => {});
    verifyAccessToken.mockRejectedValue(new Error('secret detail'));
    const answer = await call({ authorization: 'Bearer good' });
    log.mockRestore();
    expect(answer.status).toBe(500);
    expect(answer.text).toBe('{"error":"server_error"}');
  });
});

describe('websites', () => {
  test.each(['evil.example', 'evil.example:3443', 'localhost.evil.example', '127.0.0.1:3443', ''])(
    'Host "%s" is refused, also for the metadata', async (host) => {
      expect((await call({ host })).status).toBe(403);
      expect((await send('GET', METADATA, { host })).status).toBe(403);
    });

  test.each(['https://evil.example', 'http://localhost:5173', 'https://localhost:3443', 'null', 'nonsense'])(
    'Origin "%s" is refused before the token is looked at', async (origin) => {
      expect((await call({ origin, authorization: 'Bearer good' })).status).toBe(403);
      expect(verifyAccessToken).not.toHaveBeenCalled();
    });
});

test('other addresses do not exist', async () => {
  for (const path of ['/', '/admin', '/.well-known/oauth-protected-resource', '/.well-known/oauth-authorization-server']) {
    expect((await send('GET', path)).status).toBe(404);
  }
});

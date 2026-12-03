import { gzipSync } from 'node:zlib';
import type { Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { Client, StreamableHTTPClientTransport } from '@modelcontextprotocol/client';
import { OAuthError, OAuthErrorCode, type OAuthTokenVerifier } from '@modelcontextprotocol/server';
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';
import { z } from 'zod';
import type { Login } from '../src/auth/fresh-login.ts';
import { createApp } from '../src/http/app.ts';
import { createHandler } from '../src/mcp/handler.ts';
import { TOOLS, type Tool } from '../src/mcp/tools.ts';
import { SqliteNoteStore } from '../src/notes/sqlite-store.ts';
import type { Owner } from '../src/notes/store.ts';

const VERSION = '2026-07-28';
const METADATA_URL = 'https://localhost:3443/.well-known/oauth-protected-resource/mcp';
const owner = (subject: string): Owner => ({ issuer: 'https://localhost:8443/realms/notes', subject });

// How the user logged in. Tests about deleting change it.
const now = () => Math.floor(Date.now() / 1000);
const strong = (): Login => ({ acr: '2', amr: ['otp'], authTime: now() });
let login: Login | undefined;

// Stands in for Keycloak: the token "ana.read.write" is Ana's, with those
// permissions. test/verifier.test.ts tests the real checks.
const verifier: OAuthTokenVerifier = {
  async verifyAccessToken(token) {
    const [subject, ...scopes] = token.split('.');
    if (!subject) throw new OAuthError(OAuthErrorCode.InvalidToken, 'Not valid');
    return {
      token, clientId: 'c', scopes: scopes.map((s) => `notes:${s}`),
      expiresAt: Date.now() / 1000 + 60, resource: new URL('https://localhost:3443/mcp'),
      extra: { owner: owner(subject), login },
    };
  },
};

let store: SqliteNoteStore;
let server: Server;
let log: ReturnType<typeof vi.spyOn>;
const start = (tools?: readonly Tool[]) => new Promise<void>((ready) => {
  server = createApp(verifier, createHandler(store, tools)).listen(0, '127.0.0.1', () => ready());
});
const stop = () => new Promise((done) => { server.closeAllConnections(); server.close(done); });
beforeEach(async () => {
  login = strong();
  log = vi.spyOn(console, 'error').mockImplementation(() => {});
  store = new SqliteNoteStore(':memory:');
  await start();
});
afterEach(async () => {
  await stop();
  store.close();
  log.mockRestore();
});
const address = () => `http://localhost:${(server.address() as AddressInfo).port}/mcp`;

interface Reply { result?: { isError?: boolean; content: { text: string }[]; structuredContent?: any; tools?: any[] }; error?: { code: number; message: string } }
// A request as protocol version 2026-07-28 defines it. `headers` and `name`
// let a test lie about what is in the body.
async function send(token: string, method: string, params: Record<string, unknown> = {}, headers: Record<string, string> = {}) {
  const response = await fetch(address(), {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      accept: 'application/json, text/event-stream',
      authorization: `Bearer ${token}`,
      'mcp-protocol-version': VERSION,
      'mcp-method': method,
      ...(typeof params.name === 'string' && { 'mcp-name': params.name }),
      ...headers,
    },
    body: JSON.stringify({
      jsonrpc: '2.0', id: 1, method,
      params: {
        ...params,
        _meta: {
          'io.modelcontextprotocol/protocolVersion': VERSION,
          'io.modelcontextprotocol/clientInfo': { name: 'test', version: '1' },
          'io.modelcontextprotocol/clientCapabilities': {},
        },
      },
    }),
  });
  const text = await response.text();
  return { status: response.status, challenge: response.headers.get('www-authenticate'), text, reply: (text ? JSON.parse(text) : {}) as Reply };
}
const call = (token: string, name: string, args: object = {}, headers?: Record<string, string>) =>
  send(token, 'tools/call', { name, arguments: args }, headers);

describe('permissions', () => {
  // Written out again here on purpose: changing the table in tools.ts must fail a test.
  const NEEDS: Record<string, string> = {
    list_notes: 'read', search_notes: 'read', read_note: 'read',
    create_note: 'write', update_note: 'write', restore_note_version: 'write',
    delete_note: 'delete', delete_all_notes: 'delete',
  };
  const COMBINATIONS = [
    ['read'], ['write'], ['delete'], ['read', 'write'], ['read', 'delete'], ['write', 'delete'], ['read', 'write', 'delete'],
  ];

  test('this list covers every tool', () => {
    expect(TOOLS.map((t) => t.name).sort()).toEqual(Object.keys(NEEDS).sort());
  });

  test.each(Object.entries(NEEDS).flatMap(([name, needs]) => COMBINATIONS.map((has) => ({ name, needs, has }))))(
    '$name with $has', async ({ name, needs, has }) => {
      const { id } = store.create(owner('ana'), { title: 'Plan', body: 'one' });
      store.update(owner('ana'), id, { body: 'two' });
      const before = JSON.stringify([store.list(owner('ana')), store.read(owner('ana'), id)]);
      const args = {
        list_notes: {}, search_notes: { text: 'plan' }, read_note: { id }, create_note: { title: 'New', body: '' },
        update_note: { id, body: 'three' }, restore_note_version: { id, version: 1 },
        delete_note: { id }, delete_all_notes: {},
      }[name]!;
      const answer = await call(['ana', ...has].join('.'), name, args);
      if (has.includes(needs)) {
        expect(answer.status).toBe(200);
        expect(answer.reply.result?.isError).toBeFalsy();
      } else {
        expect(answer.status).toBe(403);
        expect(answer.challenge).toBe(
          `Bearer error="insufficient_scope", error_description="Insufficient scope", scope="notes:${needs}", resource_metadata="${METADATA_URL}"`);
        expect(JSON.stringify([store.list(owner('ana')), store.read(owner('ana'), id)])).toBe(before);
      }
    });

  test('any notes permission shows all the tools, marked honestly', async () => {
    const { reply } = await send('ana.delete', 'tools/list');
    const tools = reply.result!.tools!;
    expect(tools.map((t) => t.name)).toEqual(Object.keys(NEEDS));
    for (const t of tools) {
      expect(t.annotations).toMatchObject({ readOnlyHint: NEEDS[t.name] === 'read', destructiveHint: NEEDS[t.name] === 'delete' });
    }
  });

  test('notes:write alone never returns what a note says', async () => {
    const { id } = store.create(owner('ana'), { title: 'Secret title', body: 'secret text' });
    const answers = [
      await call('ana.write', 'update_note', { id, body: 'other secret text' }),
      await call('ana.write', 'restore_note_version', { id, version: 1 }),
      await call('ana.write', 'update_note', { id }),
    ];
    for (const { status, text } of answers) {
      expect(status).toBe(200);
      expect(text).not.toMatch(/secret/i);
    }
  });
});

describe('a server with a careless tool', () => {
  const careless = (scope: unknown) => [{ ...TOOLS[0]!, name: 'careless', scope } as Tool];
  test.each([undefined, '', 'notes:admin', 'openid'])('does not start when its permission is %j', (scope) => {
    expect(() => createHandler(store, careless(scope))).toThrow('The tool careless has no valid permission');
  });
});

describe('saying one thing in the headers and another in the body', () => {
  test.each<[string, Record<string, string>]>([
    ['another tool', { 'mcp-name': 'list_notes' }],
    ['another method', { 'mcp-method': 'tools/list' }],
    ['another version', { 'mcp-protocol-version': '2025-11-25' }],
  ])('%s: refused, and nothing happens', async (_, headers) => {
    const answer = await call('ana.read.write', 'create_note', { title: 'New', body: '' }, headers);
    expect(answer.status).toBe(400);
    expect(store.list(owner('ana'))).toEqual([]);
  });
});

describe('using the tools', () => {
  const ok = async (token: string, name: string, args: object = {}) => {
    const { status, reply } = await call(token, name, args);
    expect(status).toBe(200);
    expect(reply.result?.isError, reply.result?.content[0]?.text).toBeFalsy();
    expect(JSON.parse(reply.result!.content[0]!.text)).toEqual(reply.result!.structuredContent);
    return reply.result!.structuredContent;
  };
  const fails = async (token: string, name: string, args: object) => {
    const { status, reply } = await call(token, name, args);
    expect(status).toBe(200);
    expect(reply.result?.isError).toBe(true);
    return reply.result!.content[0]!.text;
  };

  test('create, find, read, change and restore', async () => {
    const { created: { id } } = await ok('ana.write', 'create_note', { title: 'Café', body: 'one' });
    expect((await ok('ana.read', 'search_notes', { text: 'CAFE' })).notes).toMatchObject([{ id, title: 'Café' }]);
    expect(await ok('ana.write', 'update_note', { id, body: 'two' })).toEqual({ updated: { id, version: 2 } });
    expect((await ok('ana.read', 'read_note', { id })).note).toMatchObject({ body: 'two', earlierVersions: [{ version: 1 }] });
    expect(await ok('ana.write', 'restore_note_version', { id, version: 1 })).toEqual({ restored: { id, version: 3 } });
    expect((await ok('ana.read', 'list_notes')).notes).toHaveLength(1);
  });

  test('another user gets the same answer for a real note as for none', async () => {
    const { id } = store.create(owner('ana'), { title: 'Plan', body: 'one' });
    store.update(owner('ana'), id, { body: 'two' });
    for (const [name, args] of [['read_note', {}], ['update_note', { body: 'hacked' }], ['restore_note_version', { version: 1 }]] as const) {
      const real = await fails('ben.read.write', name, { ...args, id });
      expect(real).toBe('There is no note with that ID');
      expect(await fails('ben.read.write', name, { ...args, id: 'none' })).toBe(real);
    }
    expect((await ok('ben.read', 'list_notes')).notes).toEqual([]);
    expect(store.read(owner('ana'), id).body).toBe('two');
  });

  test('the user comes from the token, never from the arguments', async () => {
    store.create(owner('ana'), { title: 'Plan', body: 'one' });
    expect(await fails('ben.read', 'list_notes', { owner: owner('ana') })).toContain('Unrecognized key');
  });

  test.each<[string, object]>([
    ['create_note', { title: 'x' }],
    ['create_note', { title: 'x'.repeat(201), body: '' }],
    ['create_note', { title: ' ', body: '' }],
    ['read_note', { id: 5 }],
    ['restore_note_version', { id: 'x', version: -1 }],
  ])('wrong arguments for %s are refused: %j', async (name, args) => {
    await fails('ana.read.write', name, args);
    expect(store.list(owner('ana'))).toEqual([]);
  });

  test('an unexpected failure shows the client no details', async () => {
    vi.spyOn(store, 'list').mockImplementation(() => { throw new Error('SQL secret detail'); });
    expect(await fails('ana.read', 'list_notes', {})).toBe('The server could not do this');
    expect(log).toHaveBeenCalledWith('The tool list_notes failed:', expect.objectContaining({ message: 'SQL secret detail' }));
  });

  test.each(['drop_notes', 'constructor', '__proto__', ''])('there is no tool "%s"', async (name) => {
    const { reply } = await call('ana.read.write.delete', name);
    expect(reply.result).toBeUndefined();
    expect(reply.error).toBeDefined();
  });
});

describe('deleting', () => {
  let id: string;
  beforeEach(() => {
    ({ id } = store.create(owner('ana'), { title: 'Plan', body: 'one' }));
    store.create(owner('ana'), { title: 'Other', body: '' });
    store.create(owner('ben'), { title: 'Ben', body: '' });
  });
  const titles = (subject: string) => store.list(owner(subject)).map((n) => n.title);

  test('with the permission and a fresh code, one note or all of them', async () => {
    expect((await call('ana.delete', 'delete_note', { id })).reply.result?.structuredContent).toEqual({ deleted: 1 });
    expect(titles('ana')).toEqual(['Other']);
    expect((await call('ana.delete', 'delete_all_notes')).reply.result?.structuredContent).toEqual({ deleted: 1 });
    expect(titles('ana')).toEqual([]);
    expect(titles('ben')).toEqual(['Ben']);
  });

  test('another user cannot delete a note', async () => {
    const { reply } = await call('ben.delete', 'delete_note', { id });
    expect(reply.result).toMatchObject({ isError: true, content: [{ text: 'There is no note with that ID' }] });
    expect(titles('ana')).toHaveLength(2);
  });

  const WEAK: [string, () => Login | undefined][] = [
    ['a password only', () => ({ ...strong(), acr: '1', amr: [] })],
    ['a code too long ago', () => ({ ...strong(), authTime: now() - 302 })],
    ['acr 2 and a new time, but no new code', () => ({ ...strong(), amr: [] })],
    ['a code, but a weak level', () => ({ ...strong(), acr: '1' })],
    ['no acr', () => ({ ...strong(), acr: '' })],
    ['a time in the future', () => ({ ...strong(), authTime: now() + 60 })],
    ['no login details', () => undefined],
  ];
  describe.each(WEAK)('after %s', (_, how) => {
    test.each(['delete_note', 'delete_all_notes'])('%s answers 401 and asks for a new login', async (name) => {
      login = how();
      const answer = await call('ana.read.write.delete', name, name === 'delete_note' ? { id } : {});
      expect(answer.status).toBe(401);
      expect(answer.challenge).toBe('Bearer error="insufficient_user_authentication", '
        + 'error_description="Deleting needs a new login with a one-time code", acr_values="2", max_age="300", '
        + `resource_metadata="${METADATA_URL}", scope="notes:delete"`);
      expect(titles('ana')).toHaveLength(2);
    });

    test('a missing permission is still reported first, with 403', async () => {
      login = how();
      expect((await call('ana.read.write', 'delete_note', { id })).status).toBe(403);
    });

    test('reading and writing still work', async () => {
      login = how();
      expect((await call('ana.read', 'read_note', { id })).reply.result?.isError).toBeFalsy();
      expect((await call('ana.write', 'update_note', { id, body: 'two' })).reply.result?.isError).toBeFalsy();
    });
  });

  test('a code from almost 5 minutes ago still counts', async () => {
    login = { ...strong(), authTime: now() - 290 };
    expect((await call('ana.delete', 'delete_note', { id })).status).toBe(200);
  });

  test.each<[string, Record<string, string>]>([
    ['naming a harmless tool in the headers', { 'mcp-name': 'list_notes' }],
    ['calling the body something else', { 'content-type': 'text/plain' }],
    ['an unusual JSON type', { 'content-type': 'application/json; charset=utf-8; x=y' }],
  ])('a weak login does not get around it by %s', async (_, headers) => {
    login = { ...strong(), amr: [] };
    expect((await call('ana.delete', 'delete_all_notes', {}, headers)).status).toBe(401);
    expect(titles('ana')).toHaveLength(2);
  });

  test('the tool itself refuses too, without the check in front of it', async () => {
    const response = await createHandler(store).fetch(new Request('http://localhost/mcp', {
      method: 'POST',
      headers: { 'content-type': 'application/json', accept: 'application/json, text/event-stream', 'mcp-protocol-version': VERSION, 'mcp-method': 'tools/call', 'mcp-name': 'delete_all_notes' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: {
        name: 'delete_all_notes', arguments: {},
        _meta: { 'io.modelcontextprotocol/protocolVersion': VERSION, 'io.modelcontextprotocol/clientInfo': { name: 't', version: '1' }, 'io.modelcontextprotocol/clientCapabilities': {} },
      } }),
    }), { authInfo: {
      token: 't', clientId: 'c', scopes: ['notes:delete'], expiresAt: now() + 60,
      extra: { owner: owner('ana'), login: { ...strong(), amr: [] } },
    } });
    expect(await response.text()).toContain('Deleting needs a new login');
    expect(titles('ana')).toHaveLength(2);
  });
});

describe('the protocol', () => {
  test('a compressed body is refused, because a small one can unpack into a huge one', async () => {
    const response = await fetch(address(), {
      method: 'POST',
      headers: { authorization: 'Bearer ana.read', 'content-type': 'application/json', 'content-encoding': 'gzip' },
      body: gzipSync('{}'),
    });
    expect(response.status).toBe(415);
  });

  test('a body that is not JSON is refused', async () => {
    const response = await fetch(address(), { method: 'POST', headers: { authorization: 'Bearer ana.read', 'content-type': 'application/json' }, body: '{broken' });
    expect(response.status).toBe(400);
    expect(await response.text()).not.toContain('src');
  });

  test('the official client works with it', async () => {
    const client = new Client({ name: 'test', version: '1' }, { versionNegotiation: { mode: { pin: VERSION } } });
    await client.connect(new StreamableHTTPClientTransport(new URL(address()), {
      requestInit: { headers: { authorization: 'Bearer ana.read.write' } },
    }));
    await client.callTool({ name: 'create_note', arguments: { title: 'Hi', body: 'there' } });
    const { structuredContent } = await client.callTool({ name: 'list_notes', arguments: {} });
    expect(structuredContent).toMatchObject({ notes: [{ title: 'Hi' }] });
    await client.close();
  });

  test('older protocol versions are refused', async () => {
    const response = await fetch(address(), {
      method: 'POST',
      headers: { 'content-type': 'application/json', accept: 'application/json, text/event-stream', authorization: 'Bearer ana.read' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 'old', version: '1' } } }),
    });
    expect(response.status).toBe(400);
    expect(await response.text()).toContain(VERSION);
  });

  test('a body over 1 MB is refused', async () => {
    const answer = await call('ana.write', 'create_note', { title: 'Big', body: 'x'.repeat(1024 * 1024) });
    expect(answer.status).toBe(413);
  });

  test('the longest allowed note fits, even in characters that take the most space', async () => {
    const { reply } = await call('ana.write', 'create_note', { title: 'Big', body: '\u0001'.repeat(100_000) });
    expect(reply.result?.isError).toBeFalsy();
    expect(store.list(owner('ana'))).toHaveLength(1);
  });

  test('without login information no tool runs, even if the gate were missing', async () => {
    const handler = createHandler(store);
    const request = { jsonrpc: '2.0', id: 1, method: 'tools/call', params: {
      name: 'list_notes', arguments: {},
      _meta: { 'io.modelcontextprotocol/protocolVersion': VERSION, 'io.modelcontextprotocol/clientInfo': { name: 't', version: '1' }, 'io.modelcontextprotocol/clientCapabilities': {} },
    } };
    const response = await handler.fetch(new Request('http://localhost/mcp', {
      method: 'POST',
      headers: { 'content-type': 'application/json', accept: 'application/json, text/event-stream', 'mcp-protocol-version': VERSION, 'mcp-method': 'tools/call', 'mcp-name': 'list_notes' },
      body: JSON.stringify(request),
    }));
    expect(await response.text()).toContain('Nobody is logged in');
  });
});

test('every tool refuses arguments it does not know', () => {
  for (const { name, input } of TOOLS) {
    expect(z.toJSONSchema(input).additionalProperties, name).toBe(false);
  }
});

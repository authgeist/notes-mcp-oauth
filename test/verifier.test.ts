import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { OAuthError, OAuthErrorCode } from '@modelcontextprotocol/server';
import {
  base64url, createLocalJWKSet, createRemoteJWKSet, exportJWK, exportSPKI, generateKeyPair, SignJWT,
  type CryptoKey, type JWTHeaderParameters, type JWTPayload,
} from 'jose';
import { beforeAll, describe, expect, test } from 'vitest';
import { createVerifier } from '../src/auth/verifier.ts';

const ISSUER = 'https://localhost:8443/realms/notes';
const RESOURCE = 'https://localhost:3443/mcp';

let ours: { publicKey: CryptoKey; privateKey: CryptoKey };
let stranger: { publicKey: CryptoKey; privateKey: CryptoKey };
let jwks: { keys: object[] };
let verifier: ReturnType<typeof createVerifier>;
beforeAll(async () => {
  ours = await generateKeyPair('RS256', { extractable: true });
  stranger = await generateKeyPair('RS256', { extractable: true });
  jwks = { keys: [{ ...await exportJWK(ours.publicKey), kid: 'ours', use: 'sig', alg: 'RS256' }] };
  verifier = createVerifier(createLocalJWKSet(jwks as never));
});

const now = () => Math.floor(Date.now() / 1000);
// The claims Keycloak really sends, seen with `check-login.mjs --show-token`.
const goodClaims = (): JWTPayload => ({
  iss: ISSUER, aud: RESOURCE, sub: 'user-1', typ: 'Bearer', azp: 'https://client.notes.test:9443/client.json',
  scope: 'notes:read notes:write', acr: '2', amr: ['otp'], iat: now(), auth_time: now(), exp: now() + 300,
});
type Claims = Record<string, unknown>;
interface Changes { claims?: Claims; header?: Partial<JWTHeaderParameters>; key?: CryptoKey | Uint8Array }
// A correct token, except for what a test changes. undefined removes a claim.
const sign = ({ claims, header, key }: Changes = {}) =>
  new SignJWT({ ...goodClaims(), ...claims } as JWTPayload)
    .setProtectedHeader({ alg: 'RS256', typ: 'JWT', kid: 'ours', ...header })
    .sign(key ?? ours.privateKey);

const refused = async (token: string, message: string) => {
  const error: unknown = await verifier.verifyAccessToken(token).catch((e: unknown) => e);
  expect(error).toBeInstanceOf(OAuthError);
  expect(error).toMatchObject({ code: OAuthErrorCode.InvalidToken, message });
};

describe('a good token', () => {
  test('gives the user, the client and the permissions', async () => {
    const token = await sign();
    expect(await verifier.verifyAccessToken(token)).toEqual({
      token,
      clientId: 'https://client.notes.test:9443/client.json',
      scopes: ['notes:read', 'notes:write'],
      expiresAt: expect.any(Number),
      resource: new URL(RESOURCE),
      extra: {
        owner: { issuer: ISSUER, subject: 'user-1' },
        login: { acr: '2', amr: ['otp'], authTime: expect.any(Number) },
      },
    });
  });

  test('may list its one audience in an array, and have no scope', async () => {
    const info = await verifier.verifyAccessToken(await sign({ claims: { aud: [RESOURCE], scope: undefined } }));
    expect(info.scopes).toEqual([]);
  });
});

test.each<[string, Claims]>([
  ['missing', { acr: undefined, amr: undefined }],
  ['of the wrong type', { acr: 2, amr: 'otp' }],
])('login details that are %s count as a weak login', async (_, claims) => {
  const { extra } = await verifier.verifyAccessToken(await sign({ claims }));
  expect(extra?.login).toMatchObject({ acr: '', amr: [] });
});

describe('forged', () => {
  const NOT_VALID = 'The token is not valid';

  test('signed with another key, also when it claims to be ours', async () => {
    await refused(await sign({ key: stranger.privateKey }), NOT_VALID);
    await refused(await sign({ key: stranger.privateKey, header: { kid: 'theirs' } }), NOT_VALID);
  });

  test('brings its own key or says where to find one', async () => {
    const jwk = await exportJWK(stranger.publicKey);
    const header = { jwk, jku: 'https://evil.example/keys', x5u: 'https://evil.example/cert' };
    await refused(await sign({ key: stranger.privateKey, header }), NOT_VALID);
  });

  test('changed after signing', async () => {
    const [head, , signature] = (await sign()).split('.');
    const body = base64url.encode(JSON.stringify({ ...goodClaims(), sub: 'user-2' }));
    await refused(`${head}.${body}.${signature}`, NOT_VALID);
  });

  test('without a signature (alg none)', async () => {
    const part = (o: object) => base64url.encode(JSON.stringify(o));
    for (const alg of ['none', 'None', '']) {
      await refused(`${part({ alg, typ: 'JWT', kid: 'ours' })}.${part(goodClaims())}.`, NOT_VALID);
    }
  });

  test('uses our public key as if it were a shared secret', async () => {
    const secret = new TextEncoder().encode(await exportSPKI(ours.publicKey));
    await refused(await sign({ key: secret, header: { alg: 'HS256' } }), NOT_VALID);
  });

  test('uses another algorithm, even with the right key', async () => {
    const pss = await crypto.subtle.importKey('pkcs8', await crypto.subtle.exportKey('pkcs8', ours.privateKey),
      { name: 'RSA-PSS', hash: 'SHA-256' }, false, ['sign']);
    // This key set does not say which algorithm the key is for, so only our own list refuses it.
    const { alg: _alg, ...anyAlg } = jwks.keys[0] as Record<string, unknown>;
    const lenient = createVerifier(createLocalJWKSet({ keys: [anyAlg] } as never));
    const token = await sign({ key: pss, header: { alg: 'PS256' } });
    await expect(lenient.verifyAccessToken(token)).rejects.toThrow(NOT_VALID);
  });

  test.each(['', 'nonsense', 'a.b.c', '..'])('not a token at all: "%s"', (token) => refused(token, NOT_VALID));
});

describe('genuine, but not for this', () => {
  test.each<[string, Claims, string]>([
    ['another realm of the same Keycloak', { iss: 'https://localhost:8443/realms/master' }, 'The token is not valid'],
    ['an issuer with a slash more', { iss: `${ISSUER}/` }, 'The token is not valid'],
    ['no issuer', { iss: undefined }, 'The token is not valid'],
    ['another server', { aud: 'https://other.example/mcp' }, 'The token is not valid'],
    ['a similar address', { aud: `${RESOURCE}/` }, 'The token is not valid'],
    ['no audience', { aud: undefined }, 'The token is not valid'],
    ['our server and another one', { aud: [RESOURCE, 'https://other.example/mcp'] }, 'The token is not only for this server'],
    ['expired', { exp: now() - 60 }, 'The token is not valid'],
    ['no expiry', { exp: undefined }, 'The token is not valid'],
    ['not valid yet', { nbf: now() + 60 }, 'The token is not valid'],
    ['an ID token', { typ: 'ID' }, 'This is not an access token'],
    ['no type', { typ: undefined }, 'This is not an access token'],
    ['no user', { sub: undefined }, 'The token names no user'],
    ['an empty user', { sub: '' }, 'The token names no user'],
    ['a program, without a person', { auth_time: undefined }, 'Nobody logged in for this token'],
    ['no client', { azp: undefined }, 'The token names no client'],
  ])('%s', async (_, claims, message) => refused(await sign({ claims }), message));
});

describe('when the keys come from Keycloak', () => {
  const serve = async (status: number, body: () => unknown) => {
    const server: Server = createServer((_req, res) => { res.writeHead(status, { location: '/elsewhere' }).end(JSON.stringify(body())); });
    await new Promise<void>((ready) => server.listen(0, '127.0.0.1', ready));
    return { server, url: new URL(`http://127.0.0.1:${(server.address() as AddressInfo).port}/certs`) };
  };

  test('a new signing key is picked up without a restart', async () => {
    let published = { keys: [] as object[] };
    const { server, url } = await serve(200, () => published);
    try {
      const remote = createVerifier(createRemoteJWKSet(url, { cooldownDuration: 0 }));
      await expect(remote.verifyAccessToken(await sign())).rejects.toThrow('The token is not valid');
      published = jwks;
      await expect(remote.verifyAccessToken(await sign())).resolves.toBeDefined();
    } finally { server.close(); }
  });

  test.each([500, 302])('an answer with status %i is not blamed on the token, and gives no access', async (status) => {
    const { server, url } = await serve(status, () => jwks);
    try {
      const error: unknown = await createVerifier(createRemoteJWKSet(url)).verifyAccessToken(await sign()).catch((e: unknown) => e);
      expect(error).toBeInstanceOf(Error);
      expect(error).not.toBeInstanceOf(OAuthError);
    } finally { server.close(); }
  });

  test('neither is no answer', async () => {
    const { server, url } = await serve(200, () => jwks);
    await new Promise((closed) => server.close(closed));
    const error: unknown = await createVerifier(createRemoteJWKSet(url)).verifyAccessToken(await sign()).catch((e: unknown) => e);
    expect(error).toBeInstanceOf(Error);
    expect(error).not.toBeInstanceOf(OAuthError);
  });
});

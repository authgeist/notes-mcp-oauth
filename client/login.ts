import { randomBytes } from 'node:crypto';
import {
  computeScopeUnion, discoverOAuthServerInfo, exchangeAuthorization, extractWWWAuthenticateParams,
  InsufficientScopeError, OAuthError, refreshAuthorization, startAuthorization,
  validateAuthorizationResponseIssuer,
  type AuthorizationServerMetadata, type AuthProvider, type FetchLike, type OAuthTokens,
} from '@modelcontextprotocol/client';
import { waitForCallback } from './callback.ts';

const LOGIN_TIMEOUT = 5 * 60 * 1000;
const MAX_LOGINS = 2; // for one action, so a confused server cannot cause an endless loop

// What the server asked for when it refused a request.
interface Challenge {
  scope?: string | undefined;
  metadataUrl?: URL | undefined;
  // Sent on to the login page, so the user logs in strongly and recently enough.
  strength?: Record<string, string>;
}

class LoginNeeded extends Error {
  readonly challenge: Challenge;
  constructor(challenge: Challenge) {
    super('The server asks for a login');
    this.challenge = challenge;
  }
}

export interface LoginOptions {
  server: string;
  clientId: string;
  openBrowser: (url: string) => unknown;
  log?: (text: string) => void;
  fetch?: FetchLike;
}

// Logs the user in when the server asks for it. Tokens stay in memory.
//
// The SDK can do the whole login itself, but not the way this project needs:
// - When the server wants a new login (RFC 9470) it only refreshes the token,
//   which does not count as logging in.
// - Without support for client metadata documents it tries to register the
//   client (DCR), which this project does not use.
// So this uses the SDK's separate steps and decides between them here.
export class Login implements AuthProvider {
  readonly server: string;
  readonly fetch: FetchLike;
  readonly #options: LoginOptions;
  readonly #log: (text: string) => void;
  #tokens: OAuthTokens | undefined;
  #keycloak: AuthorizationServerMetadata | undefined;

  constructor(options: LoginOptions) {
    this.server = options.server;
    this.fetch = options.fetch ?? fetch;
    this.#options = options;
    this.#log = options.log ?? (() => {});
  }

  // The SDK asks for this before every request.
  async token(): Promise<string | undefined> {
    return this.#tokens?.access_token;
  }

  // The SDK calls this after a 401. Returning means: try once more.
  async onUnauthorized({ response }: { response: Response }): Promise<void> {
    const { scope, error, resourceMetadataUrl: metadataUrl } = extractWWWAuthenticateParams(response);
    if (error === 'insufficient_user_authentication') {
      this.#log('Server: 401, the last login was not strong or recent enough');
      throw new LoginNeeded({ scope, metadataUrl, strength: strengthFrom(response) });
    }
    this.#log(this.#tokens ? 'Server: 401, the token is no longer valid' : 'Server: 401, please log in');
    if (await this.refresh()) return;
    throw new LoginNeeded({ scope, metadataUrl });
  }

  // Does something, and each time the server asks for a login, logs in and tries again.
  async run<T>(action: () => Promise<T>): Promise<T> {
    for (let logins = 0; ; logins++) {
      try {
        return await action();
      } catch (error) {
        const challenge = challengeFrom(error);
        if (!challenge || logins === MAX_LOGINS) throw error;
        if (error instanceof InsufficientScopeError) this.#log(`Server: 403, this needs the permission ${challenge.scope}`);
        await this.#logIn(challenge);
      }
    }
  }

  // Gets a newer token without the user. Returns false if that is not possible.
  async refresh(): Promise<boolean> {
    const old = this.#tokens;
    if (!old?.refresh_token || !this.#keycloak) return false;
    try {
      this.#tokens = await refreshAuthorization(this.#keycloak.issuer, {
        metadata: this.#keycloak,
        clientInformation: { client_id: this.#options.clientId },
        refreshToken: old.refresh_token,
        resource: new URL(this.server),
        fetchFn: this.fetch,
      });
    } catch (error) {
      if (!(error instanceof OAuthError)) throw error; // for example, no connection
      return false;
    }
    this.#tokens.scope ??= old.scope; // not said means not changed
    this.#log('Client: refreshed the token');
    return true;
  }

  async #logIn({ scope, metadataUrl, strength = {} }: Challenge): Promise<void> {
    const keycloak = this.#keycloak ??= await this.#discover(metadataUrl);
    const { clientId, openBrowser } = this.#options;
    const state = randomBytes(32).toString('base64url');
    const callback = await waitForCallback(state, LOGIN_TIMEOUT, scope);
    try {
      // The permissions it already had plus the new one, or the old ones would be lost.
      const wanted = computeScopeUnion(this.#tokens?.scope, scope);
      const { authorizationUrl, codeVerifier } = await startAuthorization(keycloak.issuer, {
        metadata: keycloak,
        clientInformation: { client_id: clientId },
        redirectUrl: callback.redirectUri,
        state,
        resource: new URL(this.server),
        ...(wanted && { scope: wanted }),
      });
      for (const [name, value] of Object.entries(strength)) authorizationUrl.searchParams.set(name, value);
      this.#log(`Client: opening the login page, asking for ${wanted ?? 'the default permissions'}`);
      await openBrowser(authorizationUrl.href);

      const answer = await callback.answer;
      const iss = answer.get('iss') ?? undefined;
      // Before anything else in the answer is used. A code from another login
      // server must not be sent anywhere.
      validateAuthorizationResponseIssuer({ iss, expectedIssuer: keycloak.issuer, issParameterSupported: true });
      const code = answer.get('code');
      if (!code) throw new Error(`The login was refused: ${JSON.stringify(answer.get('error'))}`);

      this.#tokens = await exchangeAuthorization(keycloak.issuer, {
        metadata: keycloak,
        clientInformation: { client_id: clientId },
        authorizationCode: code,
        iss: iss!,
        codeVerifier,
        redirectUri: callback.redirectUri,
        resource: new URL(this.server),
        fetchFn: this.fetch,
      });
      // If the answer does not say it, the permissions are the ones asked for (RFC 6749).
      this.#tokens.scope ??= wanted;
      this.#log(`Keycloak: logged in, with ${this.#tokens.scope}`);
    } finally {
      callback.close();
    }
  }

  // Finds the login server, and refuses to go on if any MUST of the spec is missing.
  async #discover(resourceMetadataUrl: URL | undefined): Promise<AuthorizationServerMetadata> {
    const found = await discoverOAuthServerInfo(this.server, {
      fetchFn: this.fetch,
      ...(resourceMetadataUrl && { resourceMetadataUrl }),
    });
    const keycloak = found.authorizationServerMetadata;
    if (!found.resourceMetadata || !keycloak) throw new Error('The server does not say where to log in');
    // Otherwise a server could ask for tokens that work at another one.
    if (found.resourceMetadata.resource !== this.server) throw new Error('The metadata is about another server');
    const endpoints = [keycloak.authorization_endpoint, keycloak.token_endpoint];
    if (!endpoints.every((url) => new URL(url).protocol === 'https:')) throw new Error('The login server does not use HTTPS');
    if (!keycloak.code_challenge_methods_supported?.includes('S256')) throw new Error('The login server does not support PKCE');
    if (keycloak.client_id_metadata_document_supported !== true) {
      throw new Error('The login server does not support client metadata documents. This client does not register itself instead');
    }
    this.#log(`Client: the server trusts the login server ${keycloak.issuer}`);
    return keycloak;
  }
}

function challengeFrom(error: unknown): Challenge | undefined {
  if (error instanceof LoginNeeded) return error.challenge;
  if (error instanceof InsufficientScopeError) return { scope: error.requiredScope, metadataUrl: error.resourceMetadataUrl };
  return undefined;
}

// The SDK does not read these two.
function strengthFrom(response: Response): Record<string, string> {
  const header = response.headers.get('www-authenticate') ?? '';
  const strength: Record<string, string> = {};
  for (const name of ['acr_values', 'max_age']) {
    const value = header.match(new RegExp(`[ ,]${name}="([^"]+)"`))?.[1];
    if (value) strength[name] = value;
  }
  return strength;
}

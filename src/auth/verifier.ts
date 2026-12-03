import { OAuthError, OAuthErrorCode, type AuthInfo, type OAuthTokenVerifier } from '@modelcontextprotocol/server';
import { errors, jwtVerify, type JWTPayload, type JWTVerifyGetKey } from 'jose';
import { ISSUER, RESOURCE } from '../config.ts';
import type { Owner } from '../notes/store.ts';
import type { Login } from './fresh-login.ts';

// Problems with the token itself. Anything else, such as Keycloak not
// answering, is not the token's fault and must not be reported as such.
const BAD_TOKEN = [
  errors.JWTInvalid, errors.JWTExpired, errors.JWTClaimValidationFailed,
  errors.JWSInvalid, errors.JWSSignatureVerificationFailed,
  errors.JOSEAlgNotAllowed, errors.JOSENotSupported,
  errors.JWKSNoMatchingKey, errors.JWKSMultipleMatchingKeys,
];

// `keys` finds Keycloak's public keys. Addresses inside the token are never used.
export function createVerifier(keys: JWTVerifyGetKey): OAuthTokenVerifier {
  return {
    async verifyAccessToken(token): Promise<AuthInfo> {
      const claims = await checkSignatureAndTimes(token, keys);

      // One audience, ours. A token that also works elsewhere is refused.
      const audience = [claims.aud].flat();
      if (audience.length !== 1 || audience[0] !== RESOURCE) throw bad('The token is not only for this server');

      // ID tokens are signed with the same key, but are not meant for this.
      if (claims.typ !== 'Bearer') throw bad('This is not an access token');

      if (typeof claims.sub !== 'string' || !claims.sub) throw bad('The token names no user');
      // Missing in tokens that a program got by itself, without a person logging in.
      const authTime = claims.auth_time;
      if (typeof authTime !== 'number' || !Number.isInteger(authTime)) throw bad('Nobody logged in for this token');
      if (typeof claims.azp !== 'string' || !claims.azp) throw bad('The token names no client');

      const owner: Owner = { issuer: ISSUER, subject: claims.sub };
      const login: Login = {
        acr: typeof claims.acr === 'string' ? claims.acr : '',
        amr: Array.isArray(claims.amr) ? claims.amr : [],
        authTime,
      };
      return {
        token,
        clientId: claims.azp,
        scopes: typeof claims.scope === 'string' ? claims.scope.split(' ').filter(Boolean) : [],
        expiresAt: claims.exp!,
        resource: new URL(RESOURCE),
        extra: { owner, login },
      };
    },
  };
}

async function checkSignatureAndTimes(token: string, keys: JWTVerifyGetKey): Promise<JWTPayload> {
  try {
    const { payload } = await jwtVerify(token, keys, {
      algorithms: ['RS256'],
      issuer: ISSUER,
      audience: RESOURCE,
      requiredClaims: ['exp'],
      // For nbf ("not before"). An expired token gets no extra time: the SDK
      // compares the expiry again, without tolerance.
      clockTolerance: 5,
    });
    return payload;
  } catch (error) {
    if (BAD_TOKEN.some((type) => error instanceof type)) throw bad('The token is not valid');
    throw error;
  }
}

const bad = (message: string) => new OAuthError(OAuthErrorCode.InvalidToken, message);

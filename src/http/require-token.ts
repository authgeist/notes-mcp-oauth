import { OAuthError, OAuthErrorCode, verifyBearerToken, type OAuthTokenVerifier } from '@modelcontextprotocol/server';
import type { RequestHandler, Response } from 'express';
import { FIRST_SCOPE, RESOURCE, SCOPES } from '../config.ts';
import { METADATA_URL } from './metadata.ts';

// One token in the form RFC 6750 allows. Anything else in the header is refused.
const BEARER = /^Bearer +[A-Za-z0-9._~+/-]+=*$/i;

// Lets a request through only with a token the verifier accepts. The SDK has a
// similar gate, but it can only suggest a first scope by also demanding it, and
// our scopes are independent: a token for notes:write alone is fine.
export function requireToken(verifier: OAuthTokenVerifier): RequestHandler {
  return async (req, res, next) => {
    const headers = req.headersDistinct.authorization ?? [];
    if (!headers.some((header) => /^Bearer\b/i.test(header))) {
      refuse(res, 401); // no token at all: say where to get one, without an error
      return;
    }
    try {
      if (headers.length !== 1 || !BEARER.test(headers[0]!)) {
        throw new OAuthError(OAuthErrorCode.InvalidToken, 'Send exactly one token');
      }
      req.auth = await verifyBearerToken(headers[0]!.replace(/ +/, ' '), {
        verifier,
        expectedResource: new URL(RESOURCE),
        resourceMetadataUrl: METADATA_URL,
      });
    } catch (error) {
      // A broken verifier is our problem, not a bad token. Still no access.
      if (!(error instanceof OAuthError) || error.code !== OAuthErrorCode.InvalidToken) throw error;
      refuse(res, 401, 'invalid_token', error.message);
      return;
    }
    if (!SCOPES.some((scope) => req.auth?.scopes.includes(scope))) {
      refuse(res, 403, 'insufficient_scope', 'The token has no permission for notes');
      return;
    }
    next();
  };
}

function refuse(res: Response, status: number, error?: string, problem = ''): void {
  challenge(res, status, error ? { error, error_description: problem } : {}, FIRST_SCOPE);
}

// Every refusal says which permission to ask for and where to log in.
export function challenge(res: Response, status: number, details: Record<string, string>, scope: string): void {
  const header = Object.entries({ ...details, resource_metadata: METADATA_URL, scope })
    .map(([name, value]) => `${name}="${value.replace(/[^\x20-\x7e]|["\\]/g, '')}"`);
  res.status(status)
    .set('WWW-Authenticate', `Bearer ${header.join(', ')}`)
    .set('Cache-Control', 'no-store')
    .json({ error: details.error ?? 'unauthorized' });
}

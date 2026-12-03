import type { RequestHandler } from 'express';
import { isFresh, MAX_AGE, STRONG, type Login } from '../auth/fresh-login.ts';
import { isDestructive, TOOLS } from '../mcp/tools.ts';
import { challenge } from './require-token.ts';

// Tells the client to log the user in again (RFC 9470). The SDK cannot send
// this answer. The tools check the same rule again before they delete, so this
// is about a useful answer, not the only protection.
export const requireFreshLogin: RequestHandler = (req, res, next) => {
  const { method, params } = req.body ?? {};
  const tool = method === 'tools/call' ? TOOLS.find(({ name }) => name === params?.name) : undefined;
  if (!tool || !isDestructive(tool)
    || !req.auth?.scopes.includes(tool.scope) // the SDK answers 403 and names the permission
    || isFresh(req.auth.extra?.login as Login | undefined)) {
    next();
    return;
  }
  challenge(res, 401, {
    error: 'insufficient_user_authentication',
    error_description: 'Deleting needs a new login with a one-time code',
    acr_values: STRONG,
    max_age: String(MAX_AGE),
  }, tool.scope);
};

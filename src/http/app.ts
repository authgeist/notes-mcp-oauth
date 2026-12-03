import { hostHeaderValidation, originValidation } from '@modelcontextprotocol/express';
import { toNodeHandler } from '@modelcontextprotocol/node';
import type { McpHttpHandler, OAuthTokenVerifier } from '@modelcontextprotocol/server';
import express, { type ErrorRequestHandler, type Express } from 'express';
import { RESOURCE } from '../config.ts';
import { requireFreshLogin } from './require-fresh-login.ts';
import { requireToken } from './require-token.ts';
import { METADATA_PATH, metadata } from './metadata.ts';

// The longest note fits, even if every character needs the most space in JSON.
const MAX_REQUEST = 1024 * 1024;

// The order matters: each step only sees what the ones before it let through.
export function createApp(verifier: OAuthTokenVerifier, mcp: McpHttpHandler): Express {
  const resource = new URL(RESOURCE);
  const app = express();
  app.disable('x-powered-by');

  // A website can point its own domain at this computer (DNS rebinding).
  // Its requests then carry that domain as Host.
  app.use(hostHeaderValidation([resource.hostname]));

  // The only thing anyone may read without a token.
  app.route(METADATA_PATH)
    .get((_req, res) => { res.json(metadata); })
    .all((_req, res) => { res.set('Allow', 'GET, HEAD').sendStatus(405); });

  // Browsers add Origin to requests made by web pages. No web page should call
  // this server, so nothing is on the list. Other programs send no Origin.
  app.use(resource.pathname, originValidation([]));

  // Request bodies are read only after this point.
  app.use(resource.pathname, requireToken(verifier));

  // Read here, whatever type it claims to be, and passed on already parsed. So
  // the login check and the SDK cannot see two different requests.
  app.use(resource.pathname, express.json({ limit: MAX_REQUEST, type: () => true, inflate: false }));
  app.use(resource.pathname, requireFreshLogin);

  const handle = toNodeHandler(mcp, { onerror: (error) => console.error(error) });
  app.all(resource.pathname, (req, res) => handle(req, res, req.body));

  // A body that is too large or not JSON.
  app.use(((error, _req, res, next) => {
    if (!(error.status >= 400 && error.status < 500)) return next(error);
    res.status(error.status).json({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'The request could not be read' } });
  }) satisfies ErrorRequestHandler);

  // Without this, Express shows the visitor internal details of an error.
  app.use(((error, _req, res, _next) => {
    console.error(error);
    if (!res.headersSent) res.status(500).json({ error: 'server_error' });
    else res.destroy();
  }) satisfies ErrorRequestHandler);

  return app;
}

import { hostHeaderValidation, originValidation } from '@modelcontextprotocol/express';
import { toNodeHandler } from '@modelcontextprotocol/node';
import type { McpHttpHandler, OAuthTokenVerifier } from '@modelcontextprotocol/server';
import express, { type ErrorRequestHandler, type Express } from 'express';
import { RESOURCE } from '../config.ts';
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

  const handle = toNodeHandler(mcp, { maxRequestBodySize: MAX_REQUEST, onerror: (error) => console.error(error) });
  app.all(resource.pathname, (req, res) => handle(req, res));

  // Without this, Express shows the visitor internal details of an error.
  app.use(((error, _req, res, _next) => {
    console.error(error);
    if (!res.headersSent) res.status(500).json({ error: 'server_error' });
    else res.destroy();
  }) satisfies ErrorRequestHandler);

  return app;
}

import { createHash } from 'node:crypto';
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';

// Closes the tab if nothing was typed in it. Browsers allow that only for a tab
// that has shown no other page, so after a real login the text stays.
const CLOSE = 'window.close()';

const PAGE_HEADERS = {
  'content-type': 'text/html; charset=utf-8',
  'content-security-policy': `default-src 'none'; script-src 'sha256-${createHash('sha256').update(CLOSE).digest('base64')}'`,
  'cache-control': 'no-store',
  'referrer-policy': 'no-referrer',
  connection: 'close',
};

// Only fixed texts go in here, never anything from the address.
const page = (title: string, text: string, script = '') =>
  `<!doctype html><html lang="en"><meta name="color-scheme" content="light dark"><title>${title}</title><h1>${title}</h1><p>${text}</p>${script}</html>`;

const wellDone = (title: string, text: string) =>
  page(title, `${text}</p><p>You can close this tab and go back to the terminal.`, `<script>${CLOSE}</script>`);

const READ = wellDone('🎉 Well done, Keycloak believes you are you!', "Your notes are waiting. They promise they haven't been talking about you.");
const WRITE = wellDone('✍️ Now you can write notes too!', 'Reading was the first permission, writing is the second. Your notes are a little nervous.');
const DELETE = wellDone('🗑️ Code accepted. You really mean it!', 'Deleting needs a new code, even if you are logged in. One note is about to have a bad day.');
const NO_LOGIN = page('🙈 No login this time', 'Your notes will pretend they never saw you.</p><p>You can close this tab. The terminal says what happened.');

// `scope` is the new permission this login is for.
function answerPage(scope: string | undefined): string {
  const scopes = scope?.split(' ') ?? [];
  if (scopes.includes('notes:delete')) return DELETE;
  return scopes.includes('notes:write') ? WRITE : READ;
}

export interface Callback {
  redirectUri: string;
  answer: Promise<URLSearchParams>;
  close: () => void;
}

// Waits on this computer, on any free port, for the browser to come back from
// the login page. Ignores everything without the right state: any website can
// make the browser open this address, and must not be able to end the login.
export async function waitForCallback(state: string, timeout: number, scope?: string): Promise<Callback> {
  const { promise: answer, resolve, reject } = Promise.withResolvers<URLSearchParams>();
  answer.catch(() => {}); // it may fail before anyone waits for it
  const server = createServer((req, res) => {
    const url = new URL(req.url ?? '/', 'http://127.0.0.1');
    if (req.method !== 'GET' || url.pathname !== '/callback' || url.searchParams.get('state') !== state) {
      res.writeHead(400, PAGE_HEADERS).end('This is not the login the client is waiting for.');
      return;
    }
    res.writeHead(200, PAGE_HEADERS).end(url.searchParams.has('code') ? answerPage(scope) : NO_LOGIN);
    resolve(url.searchParams);
  });
  await new Promise<void>((ready, failed) => server.once('error', failed).listen(0, '127.0.0.1', ready));
  const timer = setTimeout(() => reject(new Error('Nobody finished the login in time')), timeout);
  return {
    redirectUri: `http://127.0.0.1:${(server.address() as AddressInfo).port}/callback`,
    answer,
    close: () => {
      clearTimeout(timer);
      server.close();
    },
  };
}

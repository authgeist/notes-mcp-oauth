import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';

const PAGE_HEADERS = {
  'content-type': 'text/plain; charset=utf-8',
  'cache-control': 'no-store',
  'referrer-policy': 'no-referrer',
  connection: 'close',
};

const WELL_DONE = `🎉 Well done, Keycloak believes you are you!

Your notes are waiting. They promise they haven't been talking about you.

You can close this page and go back to the terminal.`;

const NO_LOGIN = `🙈 No login this time. Your notes will pretend they never saw you.

You can close this page. The terminal says what happened.`;

export interface Callback {
  redirectUri: string;
  answer: Promise<URLSearchParams>;
  close: () => void;
}

// Waits on this computer, on any free port, for the browser to come back from
// the login page. Ignores everything without the right state: any website can
// make the browser open this address, and must not be able to end the login.
export async function waitForCallback(state: string, timeout: number): Promise<Callback> {
  const { promise: answer, resolve, reject } = Promise.withResolvers<URLSearchParams>();
  answer.catch(() => {}); // it may fail before anyone waits for it
  const server = createServer((req, res) => {
    const url = new URL(req.url ?? '/', 'http://127.0.0.1');
    if (req.method !== 'GET' || url.pathname !== '/callback' || url.searchParams.get('state') !== state) {
      res.writeHead(400, PAGE_HEADERS).end('This is not the login the client is waiting for.');
      return;
    }
    res.writeHead(200, PAGE_HEADERS).end(url.searchParams.has('code') ? WELL_DONE : NO_LOGIN);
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

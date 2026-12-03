// The demo: node client/main.ts, while the server and Keycloak are running.
import { spawn } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import tls from 'node:tls';
import { CLIENT_ID, SERVER } from './config.ts';
import { demo } from './demo.ts';
import { Login } from './login.ts';

// Trust only the local CA, and only inside this process.
tls.setDefaultCACertificates([readFileSync(join(import.meta.dirname, '..', '.local', 'certs', 'ca.crt'), 'utf8')]);

// Starts a program directly, not through a shell, so nothing in the address
// can be taken for a command.
function openBrowser(url: string): void {
  const [program, ...args] = {
    win32: ['rundll32', 'url.dll,FileProtocolHandler'],
    darwin: ['open'],
  }[process.platform as string] ?? ['xdg-open'];
  console.log(`If no browser opens, open this address yourself:\n${url}`);
  spawn(program!, [...args, url], { stdio: 'ignore', detached: true }).on('error', () => {}).unref();
}

try {
  await demo(new Login({ server: SERVER, clientId: CLIENT_ID, openBrowser, log: console.log }), console.log);
} catch (error) {
  let reason = error as Error & { code?: string };
  while (reason.cause) reason = reason.cause as typeof reason; // the SDK wraps it
  console.error(`\nStopped: ${reason.code === 'ECONNREFUSED'
    ? 'no connection. Are the server (npm start) and Keycloak (docker compose up -d) running?'
    : reason.message}`);
  process.exitCode = 1;
}

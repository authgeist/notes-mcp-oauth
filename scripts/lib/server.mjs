// Starts the real MCP server for a check, with its notes in a temporary file.
import { spawn } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { RESOURCE } from './local.mjs';

// Returns a function that stops the server and deletes the notes. Its `log`
// gives everything the server has printed.
export async function startServer() {
  const folder = mkdtempSync(join(tmpdir(), 'notes-check-'));
  const server = spawn(process.execPath, [join(import.meta.dirname, '..', '..', 'src', 'main.ts')], {
    stdio: ['ignore', 'pipe', 'pipe'],
    env: { ...process.env, NOTES_FILE: join(folder, 'notes.sqlite') },
  });
  process.on('exit', () => server.kill());
  let log = '';
  server.stdout.on('data', (text) => { log += text; });
  server.stderr.on('data', (text) => { log += text; process.stderr.write(text); });
  await new Promise((ready, failed) => {
    server.stdout.once('data', ready);
    server.once('exit', () => failed(new Error(`The server did not start. Is something else using port ${new URL(RESOURCE).port}?`)));
  });
  const stop = () => {
    server.once('exit', () => rmSync(folder, { recursive: true, force: true }));
    server.kill();
  };
  stop.log = () => log;
  return stop;
}

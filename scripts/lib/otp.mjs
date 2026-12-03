// Plays the part of the demo user's authenticator app (RFC 6238 codes).
import { createHmac } from 'node:crypto';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';

const PERIOD = 30;
const now = () => Math.floor(Date.now() / 1000 / PERIOD);

export function codeAt(secret, counter) {
  const message = Buffer.alloc(8);
  message.writeBigUInt64BE(BigInt(counter));
  const hash = createHmac('sha1', secret).update(message).digest();
  const at = hash.at(-1) & 0xf;
  return String((hash.readUInt32BE(at) & 0x7fffffff) % 1_000_000).padStart(6, '0');
}

// Keycloak accepts each code once, so this waits for a new one when needed.
// The last one is remembered in a file, so a script can be run twice in a row.
const lastFile = join(import.meta.dirname, '..', '..', '.local', 'last-code-period');
export async function nextCode(secret) {
  const last = existsSync(lastFile) ? Number(readFileSync(lastFile, 'utf8')) : 0;
  if (now() <= last) {
    const wait = (last + 1) * PERIOD * 1000 - Date.now() + 500;
    console.log(`      (waiting ${Math.ceil(wait / 1000)} s for a new one-time code)`);
    await sleep(wait);
  }
  const period = now();
  writeFileSync(lastFile, String(period));
  return codeAt(secret, period);
}

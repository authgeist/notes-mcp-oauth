// Runs all the tests and checks, and stops at the first that fails.
// Keycloak must be running, and the MCP server must not.
import { spawnSync } from 'node:child_process';
import { join } from 'node:path';

const root = join(import.meta.dirname, '..');
const run = (...args) => spawnSync(process.execPath, args, { cwd: root, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });

const vitest = ['node_modules/vitest/vitest.mjs', 'run'];
const steps = [
  ['Types', ['node_modules/typescript/bin/tsc']],
  ['Tests without Keycloak', vitest],
  ...['keycloak', 'login', 'stepup', 'server', 'client', 'attacks'].map((name) => [`Check: ${name}`, [`scripts/check-${name}.mjs`]]),
];

const started = Date.now();
for (const [name, command] of steps) {
  process.stdout.write(`${name.padEnd(26)}`);
  const begin = Date.now();
  let result = run(...command);
  let note = '';
  // Node itself sometimes crashes on Windows during the tests (see the README).
  // Only that is tried again, once, and never when a test failed.
  const output = result.stdout + result.stderr;
  if (command === vitest && result.status && output.includes('Worker exited unexpectedly') && !/\d+ failed/.test(output)) {
    result = run(...command);
    note = ', second try after Node crashed';
  }
  console.log(`${result.status === 0 ? 'ok' : 'FAILED'}  (${Math.round((Date.now() - begin) / 1000)} s${note})`);
  if (result.status !== 0) {
    console.log(`\n${result.stdout}${result.stderr}\nStopped. Run only this part again with: node ${command.join(' ')}`);
    process.exit(1);
  }
}
console.log(`\nEverything passed in ${Math.round((Date.now() - started) / 1000)} s`);

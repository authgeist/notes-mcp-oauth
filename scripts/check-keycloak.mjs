// Step 1 check: is Keycloak up over HTTPS, and does it advertise what MCP needs?
// Waits up to 3 minutes, because the first start is slow.
import { readFileSync } from 'node:fs';
import { get } from 'node:https';
import { join } from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';

const ISSUER = 'https://localhost:8443/realms/notes';
const METADATA = 'https://localhost:8443/.well-known/oauth-authorization-server/realms/notes';
const ca = readFileSync(join(import.meta.dirname, '..', '.local', 'certs', 'ca.crt'));

const metadata = await waitForMetadata();
const scopes = metadata.scopes_supported ?? [];
const endpoints = Object.entries(metadata).filter(([k]) => /_endpoint$|^jwks_uri$/.test(k));

const checks = [
  ['issuer is the notes realm', metadata.issuer === ISSUER],
  ['all endpoints use HTTPS on localhost', endpoints.length > 0 && endpoints.every(([, v]) => v.startsWith('https://localhost:8443/'))],
  ['PKCE with S256', metadata.code_challenge_methods_supported?.includes('S256')],
  ['Client ID Metadata Documents', metadata.client_id_metadata_document_supported === true],
  ['public clients (auth method "none")', metadata.token_endpoint_auth_methods_supported?.includes('none')],
  ['iss in the authorization response', metadata.authorization_response_iss_parameter_supported === true],
  ['the three notes scopes', ['notes:read', 'notes:write', 'notes:delete'].every((s) => scopes.includes(s))],
  ['offline_access is not offered', !scopes.includes('offline_access')],
];

let failed = 0;
for (const [name, ok] of checks) {
  console.log(`${ok ? 'ok  ' : 'FAIL'}  ${name}`);
  if (!ok) failed++;
}
console.log(failed ? `\n${failed} check(s) failed` : '\nAll checks passed');
process.exitCode = failed ? 1 : 0;

async function waitForMetadata() {
  const deadline = Date.now() + 180_000;
  for (;;) {
    try {
      return await fetchJson(METADATA);
    } catch (error) {
      // A certificate problem will not fix itself, so do not keep waiting.
      const certificateProblem = /CERT|ALTNAME|SIGNATURE|ISSUER/.test(error.code ?? '');
      if (certificateProblem || Date.now() > deadline) {
        console.error(`Could not read ${METADATA}\n${error.code ?? ''} ${error.message}`);
        process.exit(1);
      }
      await sleep(3000);
    }
  }
}

function fetchJson(url) {
  return new Promise((resolve, reject) => {
    get(url, { ca, timeout: 5000 }, (res) => {
      let body = '';
      res.setEncoding('utf8');
      res.on('data', (chunk) => (body += chunk));
      res.on('error', reject);
      res.on('end', () => {
        if (res.statusCode !== 200) return reject(new Error(`HTTP ${res.statusCode}`));
        try { resolve(JSON.parse(body)); } catch (error) { reject(error); }
      });
    }).on('timeout', function () { this.destroy(new Error('timed out')); }).on('error', reject);
  });
}

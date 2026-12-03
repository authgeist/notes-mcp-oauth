// Uses Keycloak's administrator account to create things that only exist for a
// moment, such as another user. Each is removed again, also after an error.
import { ISSUER, readSecrets } from './local.mjs';

const { origin } = new URL(ISSUER);

export async function adminToken() {
  const { KC_BOOTSTRAP_ADMIN_USERNAME: username, KC_BOOTSTRAP_ADMIN_PASSWORD: password } = readSecrets();
  const res = await fetch(`${origin}/realms/master/protocol/openid-connect/token`, {
    method: 'POST', body: new URLSearchParams({ grant_type: 'password', client_id: 'admin-cli', username, password }),
  });
  return (await res.json()).access_token;
}

// `kind` is "clients" or "users".
export async function withTemporary(kind, details, action) {
  const headers = { authorization: `Bearer ${await adminToken()}`, 'content-type': 'application/json' };
  const created = await fetch(`${origin}/admin/realms/notes/${kind}`, { method: 'POST', headers, body: JSON.stringify(details) });
  if (created.status !== 201) throw new Error(`Keycloak did not create it: ${created.status} ${await created.text()}`);
  try {
    return await action();
  } finally {
    // The first token may be too old by now.
    const removed = await fetch(created.headers.get('location'), { method: 'DELETE', headers: { authorization: `Bearer ${await adminToken()}` } });
    if (!removed.ok) throw new Error(`Could not remove it from Keycloak again: ${created.headers.get('location')}`);
  }
}

// Makes Keycloak put this audience into a client's tokens.
export const audience = (value) => ({
  name: 'audience', protocol: 'openid-connect', protocolMapper: 'oidc-audience-mapper',
  config: { 'included.custom.audience': value, 'access.token.claim': 'true' },
});

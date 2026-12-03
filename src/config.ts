// The public addresses and permissions. Nothing here is secret.

// The address clients call. Tokens must be made for exactly this value.
export const RESOURCE = 'https://localhost:3443/mcp';
export const ISSUER = 'https://localhost:8443/realms/notes';
// Where Keycloak publishes the public keys it signs tokens with.
export const KEYS_URL = `${ISSUER}/protocol/openid-connect/certs`;

export const SCOPES = ['notes:read', 'notes:write', 'notes:delete'] as const;
// What a client should ask for first. Other permissions are requested when needed.
export const FIRST_SCOPE = SCOPES[0];

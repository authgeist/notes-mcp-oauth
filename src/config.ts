// The public addresses and permissions. Nothing here is secret.

// The address clients call. Tokens must be made for exactly this value.
export const RESOURCE = 'https://localhost:3443/mcp';
export const ISSUER = 'https://localhost:8443/realms/notes';

// What a client should ask for first. Other permissions are requested when needed.
export const FIRST_SCOPE = 'notes:read';

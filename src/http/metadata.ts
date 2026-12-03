// The Protected Resource Metadata document (RFC 9728). It tells a client that
// knows only our address where to log in.
import { getOAuthProtectedResourceMetadataUrl } from '@modelcontextprotocol/server';
import { FIRST_SCOPE, ISSUER, RESOURCE } from '../config.ts';

export const METADATA_URL = getOAuthProtectedResourceMetadataUrl(new URL(RESOURCE));
export const METADATA_PATH = new URL(METADATA_URL).pathname;

export const metadata = {
  resource: RESOURCE,
  resource_name: 'Personal notes',
  authorization_servers: [ISSUER],
  // Only what is needed to begin, so clients do not ask for everything at once.
  scopes_supported: [FIRST_SCOPE],
  bearer_methods_supported: ['header'],
};

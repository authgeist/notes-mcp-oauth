// Plain requests to the MCP server, without the SDK, so that checks can also
// send what a correct client never would.
import { RESOURCE } from './local.mjs';

const VERSION = '2026-07-28';

export const call = (headers, method = 'tools/list', params = {}) => fetch(RESOURCE, {
  method: 'POST',
  headers: {
    'content-type': 'application/json',
    accept: 'application/json, text/event-stream',
    'mcp-protocol-version': VERSION,
    'mcp-method': method,
    ...(params.name && { 'mcp-name': params.name }),
    ...headers,
  },
  body: JSON.stringify({
    jsonrpc: '2.0', id: 1, method,
    params: {
      ...params,
      _meta: {
        'io.modelcontextprotocol/protocolVersion': VERSION,
        'io.modelcontextprotocol/clientInfo': { name: 'check', version: '1' },
        'io.modelcontextprotocol/clientCapabilities': {},
      },
    },
  }),
});

export async function use(bearer, name, args = {}) {
  const res = await call({ authorization: `Bearer ${bearer}` }, 'tools/call', { name, arguments: args });
  const { result } = await res.json();
  return {
    status: res.status,
    challenge: res.headers.get('www-authenticate'),
    result: result?.structuredContent,
    problem: result?.isError ? result.content[0].text : undefined,
  };
}

// The status and the reason of a refusal, such as "401 The token is not valid".
export async function answer(bearer, headers) {
  if (!bearer) return 'no token to try';
  const res = await call({ authorization: `Bearer ${bearer}`, ...headers });
  return `${res.status} ${res.headers.get('www-authenticate')?.match(/error_description="([^"]*)"/)?.[1] ?? ''}`.trim();
}

// Step 10 check: attacks from the plan that need a second user, a second
// service or the server's log. The other checks cover the rest. The extra user
// and client exist in Keycloak only while this runs.
import { randomUUID } from 'node:crypto';
import { audience, withTemporary } from './lib/admin.mjs';
import { Browser } from './lib/browser.mjs';
import { RESOURCE } from './lib/local.mjs';
import { authorizationRequest, check, describe, finish, logIn, readToken, redeem } from './lib/login.mjs';
import { answer, use } from './lib/mcp.mjs';
import { startServer } from './lib/server.mjs';

const stop = await startServer();
const BOTH = 'notes:read notes:write';
const seen = []; // every token used here
const tokenOf = async (login, changes) => {
  const tokens = await redeem(login, changes);
  seen.push(tokens.access_token, tokens.refresh_token);
  return tokens;
};

try {
  const { access_token: owner } = await tokenOf(await logIn({ scope: BOTH }));
  const { result } = await use(owner, 'create_note', { title: 'Private', body: 'Only for the owner' });
  const id = result.created.id;

  console.log('A genuine token for another service of the same company');
  const other = { clientId: `other-${randomUUID()}`, audience: 'https://other.example.com/mcp' };
  await withTemporary('clients', {
    clientId: other.clientId, publicClient: true, standardFlowEnabled: true, redirectUris: ['http://127.0.0.1/callback'],
    defaultClientScopes: ['basic', 'acr'], optionalClientScopes: ['notes:read'], protocolMappers: [audience(other.audience)],
  }, async () => {
    const login = await logIn({ client_id: other.clientId, resource: undefined });
    const { access_token: token } = await tokenOf(login, { resource: undefined });
    const claims = await readToken({ access_token: token });
    check('(Keycloak signed it, for a user, with notes:read)',
      claims.aud === other.audience && claims.scope === 'notes:read' && claims.sub && claims.auth_time, JSON.stringify(claims));
    const got = await answer(token);
    check('it does not work here', got.startsWith('401'), got);
  });

  console.log('\nAnother real user');
  const stranger = { username: `stranger-${randomUUID()}`, password: randomUUID() };
  await withTemporary('users', {
    username: stranger.username, enabled: true, email: `${stranger.username}@notes.test`, emailVerified: true,
    firstName: 'Another', lastName: 'User', credentials: [{ type: 'password', value: stranger.password, temporary: false }],
  }, async () => {
    const login = await logIn({ scope: BOTH }, new Browser(), { user: stranger });
    check('must set up a device for one-time codes at the first login', login.steps.includes('new device'), login.steps);
    const { access_token: token } = await tokenOf(login);
    const list = await use(token, 'list_notes');
    check('sees none of the notes', list.result?.notes.length === 0, JSON.stringify(list));
    const missing = (await use(token, 'read_note', { id: randomUUID() })).problem;
    for (const [tool, args] of [['read_note', {}], ['update_note', { body: 'changed' }], ['restore_note_version', { version: 1 }]]) {
      const { problem } = await use(token, tool, { id, ...args });
      check(`${tool} with the right ID answers as if there were no such note`, problem && problem === missing, problem);
    }
  });
  const { result: after } = await use(owner, 'read_note', { id });
  check('the owner still has the note, unchanged', after?.note.body === 'Only for the owner', JSON.stringify(after));

  console.log('\nClient IDs that point to addresses inside the network');
  for (const address of [
    'https://localhost:8443/realms/notes', 'https://127.0.0.1:8443/client.json', 'https://keycloak:8443/client.json',
    'https://169.254.169.254/latest/meta-data', 'https://client.notes.test.example.com/client.json',
    'https://client.notes.test@127.0.0.1:8443/client.json',
  ]) {
    const got = describe(await new Browser().open(authorizationRequest({ client_id: address }).url));
    check(address, /^error page 400: Client not found/i.test(got), got);
  }

  console.log('\nThe server\'s log');
  // Also a token that the server refuses, because errors are what gets logged.
  await answer(`${owner}x`);
  const log = stop.log();
  // The last part of a token, so that a shortened one is found too.
  const leaked = seen.filter((token) => token && log.includes(token.split('.').at(-1).slice(0, 20)));
  check(`none of the ${seen.filter(Boolean).length} tokens used here is in it`, seen.filter(Boolean).length >= 6 && leaked.length === 0, leaked.length);
  check('nor any text from a note', !log.includes('Only for the owner'), 'the text of the note');
  check('(the log was really read)', log.includes(`Listening on ${RESOURCE}`), log);
} finally {
  stop();
}
finish();

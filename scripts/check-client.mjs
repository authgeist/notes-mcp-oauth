// Step 9 check: runs the demo client against the real server and the real
// Keycloak. The only part played by this script is the user with a browser and
// an authenticator app, so it can take up to a minute.
import { demo, connect, useTool } from '../client/demo.ts';
import { Login } from '../client/login.ts';
import { Browser } from './lib/browser.mjs';
import { CLIENT_ID, RESOURCE } from './lib/local.mjs';
import { answerPages, check, finish, logIn } from './lib/login.mjs';
import { startServer } from './lib/server.mjs';

const stop = await startServer();
const browser = new Browser(); // one browser throughout, so the user stays logged in
const visits = []; // what the client asked for, and the pages the user had to go through
async function openBrowser(address) {
  const asked = new URL(address).searchParams;
  const { leftTo, steps } = await answerPages(address, browser);
  // Keycloak may list permissions in any order.
  visits.push({ scope: asked.get('scope').split(' ').sort().join(' '), strength: asked.get('acr_values'), steps });
  await fetch(leftTo, { headers: { connection: 'close' } });
}
const create = (log) => new Login({ server: RESOURCE, clientId: CLIENT_ID, openBrowser, log });
const show = (text) => console.log(text.replace(/^(\n?)/, '$1    '));
const pages = (visit) => visit?.steps.filter((s) => s !== 'consent').join(' and ') || 'nothing';

try {
  console.log('The demo, as the user sees it');
  await demo(create(show), show);

  console.log('\nWhat the user had to do');
  check('three logins', visits.length === 3, visits.length);
  const [read, write, remove] = visits;
  check('to read: the password', read.scope === 'notes:read' && pages(read) === 'password', JSON.stringify(read));
  // Keycloak shows the consent page only the first time, and then remembers it.
  check('to write: at most to agree',
    write?.scope === 'notes:read notes:write' && pages(write) === 'nothing', JSON.stringify(write));
  check('to delete: the password and a one-time code',
    remove?.scope === 'notes:delete notes:read notes:write' && pages(remove) === 'password and code', JSON.stringify(remove));

  console.log('\nWhen the server no longer accepts the login for deleting');
  visits.length = 0;
  const login = create(show);
  const client = await connect(login);
  const note = { title: 'From the check', body: '' };
  const first = await useTool(client, login, 'create_note', note);
  const second = await useTool(client, login, 'create_note', note);
  await useTool(client, login, 'delete_note', { id: first.created.id });
  // Another client logs in with only the password. After that, a refreshed
  // token has the permission but no sign of a new code.
  await logIn({ client_id: CLIENT_ID.replace('client.json', 'second-client.json'), prompt: 'login' }, browser);
  check('the token can be refreshed', await login.refresh(), 'no');
  const before = visits.length;
  const { deleted } = await useTool(client, login, 'delete_note', { id: second.created.id });
  const again = visits.slice(before);
  check('the client asks for one new, strong login', again.length === 1 && again[0].strength === '2', JSON.stringify(again));
  check('the user enters the password and a new code', pages(again[0]) === 'password and code', JSON.stringify(again));
  check('then the note is deleted', deleted === 1, deleted);
  await client.close();
} finally {
  stop();
}
finish();

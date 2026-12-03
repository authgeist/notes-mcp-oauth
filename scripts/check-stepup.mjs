// Step 3 check: asking for notes:delete needs the password and a new one-time
// code, even when the user is already logged in, and the token shows it.
import { setTimeout as sleep } from 'node:timers/promises';
import { Browser } from './lib/browser.mjs';
import { authorizationRequest, check, describe, finish, logIn, pageKind, readToken, redeem, refresh } from './lib/login.mjs';
import { CLIENT_ID, RESOURCE, readSecrets } from './lib/local.mjs';
import { nextCode } from './lib/otp.mjs';

const { NOTES_DEMO_PASSWORD, NOTES_DEMO_OTP_SECRET } = readSecrets();
const BOTH = 'notes:read notes:delete';
// What the MCP server will look at before deleting anything.
const loginFacts = ({ acr, amr, auth_time }) => JSON.stringify({ acr, amr, auth_time });
const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);

console.log('Reading: password only');
const browser = new Browser(); // one browser throughout, so the user stays logged in
const reading = await logIn({}, browser);
check('asks for the password, not for a code', same(reading.steps, ['password', 'consent']), reading.steps);
const readTokens = await redeem(reading);
const read = await readToken(readTokens);
check('acr is 1 and there is no sign of a code', read.acr === '1' && !read.amr?.length, loginFacts(read));
const again = await logIn({}, browser);
check('a second login asks for neither', same(again.steps, ['consent']), again.steps);

console.log('\nDeleting: password and code, although already logged in');
await sleep(1100); // so that a new auth_time is visibly different
let page = await browser.open(authorizationRequest({ scope: BOTH }).url);
check('asks for the password again', pageKind(page) === 'password', describe(page));
page = await browser.open(Browser.formAction(page), { username: 'demo', password: NOTES_DEMO_PASSWORD });
check('then asks for a code', pageKind(page) === 'code', describe(page));
const rightCode = await nextCode(NOTES_DEMO_OTP_SECRET);
const wrongCode = String((Number(rightCode) + 1) % 1_000_000).padStart(6, '0');
page = await browser.open(Browser.formAction(page), { otp: wrongCode });
check('a wrong code is refused', pageKind(page) === 'code' && page.html.includes('Invalid authenticator code'), describe(page));
const deleting = await logIn({ scope: BOTH }, browser, { code: rightCode });
check('the right code is accepted', same(deleting.steps, ['password', 'code', 'consent']), deleting.steps);
check('the consent page says what is at stake', deleting.consent.includes('Permanently delete your notes'), 'a different page');
let deleteTokens = await redeem(deleting);
const strong = await readToken(deleteTokens);
check('the token has both scopes, only for our server',
  same(strong.scope.split(' ').sort(), ['notes:delete', 'notes:read']) && strong.aud === RESOURCE, JSON.stringify(strong));
check('acr is 2 and amr has otp', strong.acr === '2' && same(strong.amr, ['otp']), loginFacts(strong));
check('auth_time is the time of this login', strong.auth_time > read.auth_time && strong.iat - strong.auth_time < 10, loginFacts(strong));

console.log('\nRefreshing does not count as logging in');
await sleep(2000);
deleteTokens = await refresh(deleteTokens);
const refreshed = await readToken(deleteTokens);
check('auth_time stays the same in a newer token',
  refreshed.iat > strong.iat && refreshed.auth_time === strong.auth_time, loginFacts(refreshed));
const wider = await refresh(readTokens, { scope: BOTH });
check('a reading login cannot be refreshed into a deleting one',
  !wider.access_token || (await readToken(wider)).scope === 'notes:read', wider.scope ?? wider.error);

console.log('\nWays around the code that must not work');
const asks = async (name, changes, expected) => {
  const got = describe(await browser.open(authorizationRequest(changes).url));
  check(name, got.startsWith(expected), got);
};
await asks('asking to delete right after a full login', { scope: BOTH }, 'password page');
await asks('asking for a weak login (acr_values=1)', { scope: BOTH, acr_values: '1' }, 'password page');
await asks('asking for no login page (prompt=none)', { scope: BOTH, prompt: 'none' }, 'login_required');
const hidden = authorizationRequest({ scope: BOTH }).params;
const part = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
await asks('hiding the scope in a request object',
  { request: `${part({ alg: 'none' })}.${part(hidden)}.`, state: hidden.state }, 'password page');
await asks('adding another code device with only the password', { kc_action: 'CONFIGURE_TOTP' }, 'code page');
page = await browser.open(authorizationRequest({ scope: BOTH }).url);
page = await browser.open(Browser.formAction(page), { username: 'demo', password: NOTES_DEMO_PASSWORD });
page = await browser.open(Browser.formAction(page), { otp: rightCode });
check('using the same code twice', pageKind(page) === 'code', describe(page));

console.log('\nWhy the server must check amr as well');
await sleep(1100);
const other = await logIn({ client_id: CLIENT_ID.replace('client.json', 'second-client.json'), prompt: 'login' }, browser);
check('another client logs in with only the password', same(other.steps.filter((s) => s !== 'consent'), ['password']), other.steps);
const misleading = await readToken(await refresh(deleteTokens));
check('the first client now has acr 2 and a newer auth_time, without a new code',
  misleading.acr === '2' && misleading.auth_time > strong.auth_time, loginFacts(misleading));
check('only the missing otp in amr shows it', !misleading.amr?.includes('otp'), loginFacts(misleading));

finish();

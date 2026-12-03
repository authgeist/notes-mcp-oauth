// Shows how to log in as the demo user, including a one-time code, as an
// authenticator app would. Only for this local demo: a real second factor must
// not be on the same computer as the password.
import { readSecrets } from './lib/local.mjs';
import { nextCode } from './lib/otp.mjs';

const { NOTES_DEMO_PASSWORD, NOTES_DEMO_OTP_SECRET } = readSecrets();
console.log(`User name:      demo\nPassword:       ${NOTES_DEMO_PASSWORD}`);
console.log(`One-time code:  ${await nextCode(NOTES_DEMO_OTP_SECRET)}  (works once, for about 30 seconds)`);

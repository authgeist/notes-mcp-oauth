// The rule for destructive tools: the user entered a one-time code, recently.

// How the user logged in, as the token says.
export interface Login {
  acr: string;
  amr: string[];
  authTime: number;
}

export const STRONG = '2';
export const MAX_AGE = 300;

// All three are needed. Keycloak can send acr 2 with a new auth_time although
// no new code was entered. Then amr has no otp. See docs/plan.md.
export function isFresh(login: Login | undefined, now = Date.now() / 1000): boolean {
  if (!login) return false;
  const age = now - login.authTime;
  // A login slightly in the future is only a clock difference.
  return login.acr === STRONG && login.amr.includes('otp') && age <= MAX_AGE && age >= -5;
}

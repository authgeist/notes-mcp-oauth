# Project plan

Status: **plan approved, steps 0 to 10 done**. Everything in the plan works and is tested. Only the optional step 11 is left.

The rules behind these choices, with links and MUST/SHOULD levels, are in [spec-notes.md](spec-notes.md).

## Goal

Build a small personal notes server for AI assistants that shows, end to end, how to protect an MCP server with OAuth under the 2026-07-28 specification:

- A client that has never seen the server can find out how to log in.
- The client identifies itself with a Client ID Metadata Document (CIMD), not Dynamic Client Registration (DCR).
- The server accepts only tokens made for it.
- Each tool needs its own permission.
- Deleting needs an extra permission and a fresh second factor.

## Scope

**Included**

- An MCP server over Streamable HTTP, protocol version 2026-07-28 only
- Keycloak in Docker, configured from files in the repository
- A small command-line client that shows every step of the flow
- Automated tests, including attacks that must fail

**Not included**

- Public hosting or production use. Two Keycloak features used here are experimental
- DCR, in any form
- Older MCP protocol versions
- Sharing notes between users, attachments, or a web interface for notes
- Calling other services on the user's behalf
- Sender-bound tokens (DPoP or mutual TLS). A stolen token works until it expires

## Stack

| Part | Choice | Why |
| --- | --- | --- |
| Language | TypeScript on Node.js 24 | The official MCP TypeScript SDK v2 implements the 2026-07-28 spec, for both server and client |
| MCP | `@modelcontextprotocol/server`, `/client`, `/express`, `/node` | Official packages. They already cover protocol details, `Host` and `Origin` checks and 403 scope challenges. The 401 answer is our own, see below |
| Token checks | `jose` | A well-known JWT library. No cryptography of our own |
| Storage | `node:sqlite` | Built into Node, so nothing to compile on Windows. It is a release candidate in Node 24, and sits behind a small interface |
| Authorization server | Keycloak 26.8.2 in Docker, version pinned | First release line where CIMD and resource indicators work together |
| Tests | `vitest` | Fast, works with TypeScript |

Exact package versions get pinned when they are first installed. Node 24 runs the TypeScript files directly, so there is no build step.

## Local addresses

Everything uses HTTPS, because the specs require it. A script will create a throwaway local certificate authority in `.local/`, which git ignores.

| What | Address | Reachable from |
| --- | --- | --- |
| MCP server, also the token audience | `https://localhost:3443/mcp` | This computer only |
| Keycloak realm, also the token issuer | `https://localhost:8443/realms/notes` | This computer only |
| Client metadata document, also the demo client's ID | `https://client.notes.test:9443/client.json` | Keycloak, inside the Docker network |
| Demo client callback | `http://127.0.0.1/callback`, on any free port | This computer only |

Only Keycloak reads the client document, so it can live on a small static web server inside the Docker network. `.test` is a name reserved for testing. A document on a public HTTPS site would be more realistic, and can replace it if the project is published.

## Tools and scopes

| Tool | What it does | Scope | Destructive | Fresh second factor |
| --- | --- | --- | --- | --- |
| `list_notes` | List titles and dates | `notes:read` | No | No |
| `search_notes` | Find notes by text | `notes:read` | No | No |
| `read_note` | Read one note | `notes:read` | No | No |
| `create_note` | Add a note | `notes:write` | No | No |
| `update_note` | Change a note, keeping the old version | `notes:write` | No, the old version is kept | No |
| `restore_note_version` | Bring back an earlier version | `notes:write` | No | No |
| `delete_note` | Permanently delete a note and its versions | `notes:delete` | **Yes** | **Yes** |
| `delete_all_notes` | Permanently delete all the user's notes | `notes:delete` | **Yes** | **Yes** |

- **Definition used here:** an action is destructive if the user cannot undo it with another tool.
- Scopes are flat. `notes:delete` does not include `notes:read`. The writing tools return only the note's ID and version, so `notes:write` alone cannot be used to read notes.
- Every request needs a valid token with at least one `notes:` scope. `tools/list` shows all tools, so a client can discover that deleting exists and then ask for permission.
- A tool without a declared scope must stop the server from starting. Forgetting one cannot open a hole.
- The metadata lists only `notes:read`, the minimum to begin. Other scopes are requested when needed.
- A title has at most 200 characters and a note at most 100,000. The number of notes and old versions is not limited: removing old versions automatically would make `update_note` destructive. That is fine on your own computer, but a public server would need a limit.
- A note belongs to the token's issuer and subject (`iss` + `sub`). Asking for someone else's note gives the same "not found" answer as a note that does not exist.

## Token checks

On every request, in this order. Any failure means no access.

1. There is one `Authorization: Bearer` header. Tokens in the URL are ignored.
2. The signature is valid, with a key from the configured Keycloak address and an allowed algorithm (`RS256`). Addresses inside the token are never followed.
3. `iss` is exactly our realm.
4. `aud` is exactly `https://localhost:3443/mcp`, and nothing else. The spec only asks that we are included. One audience is stricter, and means a token cannot also be used elsewhere.
5. `exp` is present and in the future, and `nbf`, if present, has passed. `nbf` allows a clock difference of 5 seconds. An expired token gets no extra time.
6. It is an access token (`typ` claim `Bearer`), not an ID or refresh token. It names a user (`sub`) and a client (`azp`), and it has an `auth_time`. Step 6 showed that a program can get a token for our server without any person, and that `auth_time` is what such a token lacks.
7. It has the scope for the tool named in the request **body**.
8. For destructive tools: `acr` is `2`, `auth_time` is at most 5 minutes old, and `amr` contains `otp`. Step 3 showed that the first two are not enough (see below).

If Keycloak's keys cannot be fetched, the answer is 500 and nobody gets in. It is not reported as a bad token, because that would make clients ask the user to log in again for nothing.

Two choices made in step 5:

- **Our own 401 answer.** The SDK's version can suggest `notes:read` to a new client only by also demanding it on every request. That would lock out a token with only `notes:write`. Ours also leaves out the error when no token was sent, as RFC 6750 asks.
- **No web pages.** Every request to `/mcp` with an `Origin` header is refused, even from `localhost`. So MCP clients that run inside a browser page cannot use this server.

## How step-up works

MCP's own step-up only adds a scope. That proves the client asked for more, not that the user is present. So destructive tools check two things:

| What the token lacks | Answer |
| --- | --- |
| The scope `notes:delete` | `403`, `error="insufficient_scope"`, `scope="notes:delete"` (MCP spec) |
| A strong or recent enough login | `401`, `error="insufficient_user_authentication"`, `acr_values="2"`, `max_age="300"`, `scope="notes:delete"` (RFC 9470) |

In Keycloak, requesting `notes:delete` always triggers a login flow that asks for the password and a one-time code (OTP), even if the user is already logged in. A client that understands only the first answer still goes through the second factor. A client that understands RFC 9470 can also react to the second answer.

The server checks the login in two places. A check in front of the tools sends the second answer, because the MCP SDK cannot. The delete tools then check again themselves, so a mistake in the first check cannot delete anything.

After step-up the user can delete for up to 5 minutes. Then the server asks again, even if the client refreshed its token, because refreshing does not count as logging in. A token refreshed more than 2 minutes after the code no longer has `otp` in `amr`, so a client that refreshes early is asked again sooner.

**The client decides by itself what to do after each refusal.** The MCP SDK can do a whole login, but step 9 showed two things that do not fit here. After the second answer it only refreshes the token, which is not a new login, and so it fails. And if the login server does not support client metadata documents, it tries to register the client (DCR). So the demo client uses the SDK's separate steps and decides between them in `client/login.ts`. Other MCP clients built on this SDK version will probably stop with an error at the second answer. This has not been tried.

**Honest limit:** step-up proves the user was there recently. It does not prove they meant to delete *this* note. Within those 5 minutes a misled assistant could delete more than intended. A confirmation for each deletion could be a later addition.

**Proven in step 3** with `scripts/check-stepup.mjs`:

- the OTP is asked for even when the user is already logged in
- `acr` and `auth_time` reach the access token with the right values
- `auth_time` does not move forward when a token is refreshed

**Found in step 3: `acr` and `auth_time` together can mislead.** Keycloak keeps `auth_time` per browser session but `acr` per client. If the user steps up in client A and later types only the password for client B, A's refreshed token says `acr` 2 with a new `auth_time`, although no new code was entered. `amr` shows the truth, because Keycloak lists `otp` only for 2 minutes after a code was really used. So the server checks all three. In the worst case, a code is 7 minutes old when it counts: 2 minutes plus the 5-minute life of the token.

## Threats

| Threat | Protection | Remaining risk |
| --- | --- | --- |
| Token made for another service is used here | Exact audience and issuer check | None known |
| Forged or altered token, or an ID token used as an access token | Signature, algorithm and type checks | None known |
| Token stolen from a client or a log | Access tokens last 5 minutes, refresh tokens rotate, tokens are never logged | Works until it expires |
| An assistant is tricked by text inside a note (prompt injection) | Separate scopes, step-up for deletion, old versions kept | Reading, writing, and deleting within the 5 minutes |
| One user reads another's notes | Every database query filters by owner | None known |
| Headers name a harmless tool while the body names `delete_note` | The scope is chosen from the body, and mismatches are rejected | None known |
| `acr_values` removed in the browser | The server checks the token, not the request | None known |
| An attacker who knows the password registers their own OTP device | New users must set up the device at first login, before any notes exist. Adding another one needs a code from the first | Whoever logs in first |
| A password-only login in another client makes an old step-up look new | The server also checks `amr` | A code up to 7 minutes old |
| A fake client uses someone else's metadata document and a localhost callback | Trusted domain list, consent screen, PKCE | Known CIMD limit: a local program can pretend to be another one. Keycloak remembers consent, so after the first time such a program could get read and write access without any question, if the user is logged in. Deleting always needs the password and a code. Keycloak's consent screen does not show the callback address either |
| A malicious client ID makes Keycloak call internal addresses (SSRF) | Short trusted domain list, size limit | Wider blocking arrives in a later Keycloak version |
| Stolen authorization code, or a mix-up between servers | PKCE, `state`, `iss` check | None known |
| A website calls the local server (DNS rebinding) | `Origin` and `Host` checks, listening on `127.0.0.1` only | None known |
| Secrets end up in git | Generated locally in `.local/`, ignored by git, checked before each commit | Human error |

Most of these are tried against the real Keycloak by `npm run check`. Not tried there: prompt injection, which has no automatic test, and a token that expires, which is tested with locally made tokens.

## Build steps

Each step ends with a stop for review. The riskiest part, Keycloak's experimental features, comes first, before code depends on it.

| # | Step | Checked by |
| --- | --- | --- |
| 0 | This plan, the spec notes and the README draft | Your review |
| 1 | **Keycloak starts.** Docker Compose, local certificates, a `notes` realm with the three scopes, and a demo user with a generated password. *Needs Docker, which will only be installed after you agree* | The metadata address answers over HTTPS, shows the right issuer, PKCE `S256` and CIMD support |
| 2 | **CIMD and audience.** Client document, client policies, PKCE rule, resource allow list | A script logs in and gets a token whose `aud` is only our server. These must fail: no PKCE, unknown domain, wrong redirect, wrong `resource`, a DCR attempt |
| 3 | **Step-up login in Keycloak.** OTP flow tied to `notes:delete` | The three points under "Proven in step 3". **Decision point:** if steps 2 or 3 fail, we choose a fallback from the spec notes together |
| 4 | **Notes storage.** Project setup and database, no network | Unit tests: create, edit, restore, delete, and one user cannot reach another's notes |
| 5 | **A server that refuses everyone.** HTTPS, metadata document, 401 challenge, `Origin` and `Host` checks | Tests compare the metadata and headers with the spec. No request gets in |
| 6 | **Token checks.** | Tests with locally signed tokens: one good token passes. Wrong key, algorithm, issuer, audience, extra audience, type, and expired or missing claims all fail |
| 7 | **Read and write tools with scopes** | Every tool is tried with every scope. Header and body mismatch fails. A tool without a scope stops startup |
| 8 | **Delete tools with step-up** | Tests for missing scope, weak login, old login, missing `acr`, missing `otp` in `amr`, and success |
| 9 | **Demo client.** Discovery, login in the browser, tool calls, step-up | A full run against the real Keycloak: read, try to delete, enter the OTP, delete |
| 10 | **End-to-end and attack tests, final README** | One command runs everything. A fresh copy works by following the README only |
| 11 | *Optional:* connect a real MCP client that supports CIMD | Read a note and delete one through it |

Steps 4 to 8 do not need Docker. They can go first if you prefer to install it later, at the cost of learning about Keycloak problems later.

## Decisions

The recommendations below were followed. The licence is still open.

1. **Experimental Keycloak features.** Recommended: use them, pinned to 26.8.2, and say so clearly in the README. They are the only way to do CIMD with automatic fetching in Keycloak today.
2. **Docker.** Needed from step 1. Recommended: Docker Desktop, which is free for personal use. Nothing is installed until you say yes.
3. **Local certificates.** Recommended: do not add the throwaway certificate authority to Windows. Your browser shows a warning for `localhost` that you accept once, and nothing on your system changes.
4. **Project name.** `notes-mcp-oauth` for now. Easy to change before the first commit.
5. **Licence.** None added yet. MIT is a common choice for a portfolio project.

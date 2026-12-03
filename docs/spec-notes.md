# Spec and Keycloak notes

What the specifications actually require, and what Keycloak can do today.
Read on 2026-12-03 from the documents linked below. If a spec and this file disagree, the spec wins.

Who each rule applies to: **RS** = this MCP server (resource server), **AS** = Keycloak (authorization server), **Client** = the MCP client.

## 1. MCP authorization, revision 2026-07-28

Sources: [Overview][mcp-auth], [Discovery][mcp-disc], [Client registration][mcp-reg], [Security considerations][mcp-sec], [Streamable HTTP][mcp-http].

Authorization as a whole is OPTIONAL in MCP. Once a server offers it over HTTP, it SHOULD follow this spec, and the rules below apply.

### Discovery

| Level | Who | Rule | Source |
| --- | --- | --- | --- |
| MUST | RS | Implement Protected Resource Metadata (RFC 9728), with at least one entry in `authorization_servers` | [Location][mcp-disc-loc] |
| MUST | RS | Tell clients where that metadata is: either `resource_metadata` in the 401 `WWW-Authenticate` header, or a well-known URL. We do both | [Requirements][mcp-disc-req] |
| MUST | Client | Support both ways, and use the header when present | [Requirements][mcp-disc-req] |
| MUST | AS | Publish RFC 8414 metadata or OpenID Connect Discovery | [Overview][mcp-auth] |
| MUST | Client | Try the well-known URLs in the given order, and reject metadata whose `issuer` is not the expected one | [AS metadata][mcp-disc-as] |
| SHOULD | RS | Put the needed `scope` in the 401 challenge | [Scope selection][mcp-scope] |

### Client registration

| Level | Who | Rule | Source |
| --- | --- | --- | --- |
| SHOULD | AS, Client | Support Client ID Metadata Documents (CIMD) | [Registration][mcp-cimd] |
| MAY | AS, Client | Support Dynamic Client Registration (DCR). **Deprecated** in this revision | [DCR][mcp-dcr] |
| MUST | Client | Host the document at an `https` URL with a path. It needs `client_id`, `client_name` and `redirect_uris`, and `client_id` must equal the URL exactly | [Registration][mcp-cimd] |
| MUST | AS | Check that `client_id` matches the URL, that the JSON is valid, and that the redirect URI is listed in the document | [Registration][mcp-cimd] |
| SHOULD | AS | Cache documents following HTTP cache headers, and consider server-side request forgery (SSRF) when fetching | [Registration][mcp-cimd], [Security][mcp-sec] |
| MUST | AS | Clearly show the redirect URI hostname during authorization | [Localhost risks][mcp-localhost] |

CIMD is a SHOULD, not a MUST. This project treats it as required because it is the replacement for DCR.

### Tokens and audience

| Level | Who | Rule | Source |
| --- | --- | --- | --- |
| MUST | Client | Send `resource` (RFC 8707) in **both** the authorization and the token request, even if the AS ignores it | [Resource parameter][mcp-resource] |
| MUST | RS | Accept only tokens issued for this server, and reject tokens without it in the audience | [Token handling][mcp-token], [Security][mcp-priv] |
| MUST NOT | RS | Pass the client's token on to another service | [Security][mcp-priv] |
| MUST | RS | Answer an invalid or expired token with 401 | [Token handling][mcp-token] |
| MUST | Client | Send the token in the `Authorization` header on every request, never in the URL | [Token requirements][mcp-tokenreq] |
| MUST | Client | Use PKCE, with `S256` when capable, and stop if the AS metadata does not advertise PKCE | [Code protection][mcp-pkce] |
| MUST | AS | Rotate refresh tokens for public clients | [Token theft][mcp-theft] |
| SHOULD | AS | Issue short-lived access tokens | [Token theft][mcp-theft] |
| SHOULD | AS | Return `iss` in the authorization response (RFC 9207). If it does, it MUST advertise that | [Response validation][mcp-iss] |
| MUST | Client | Check `iss` before sending the code anywhere | [Response validation][mcp-iss] |
| SHOULD NOT | RS | List `offline_access` in its challenge or metadata | [Refresh tokens][mcp-refresh] |
| MUST | All | Serve all AS endpoints over HTTPS. Redirect URIs are HTTPS or localhost | [Communication][mcp-tls] |

### Missing scopes and step-up

| Level | Who | Rule | Source |
| --- | --- | --- | --- |
| SHOULD | RS | Answer a missing scope with 403, `error="insufficient_scope"`, `scope` and `resource_metadata` | [Insufficient scope][mcp-403] |
| SHOULD | RS | Name **all** scopes the operation needs in one challenge | [Insufficient scope][mcp-403] |
| SHOULD | Client | Re-authorize with the previous scopes plus the new ones, then retry a few times at most | [Step-up flow][mcp-stepup] |
| MUST | RS | Take scope hierarchies into account. Ours are flat: no scope implies another | [Step-up flow][mcp-stepup] |

**Important:** "step-up" in the MCP spec means *asking for more scopes*. It does not require the user to prove who they are again. Asking for a stronger or more recent login is a separate standard, [RFC 9470][rfc9470], which the MCP spec does not mention. This project uses both, so a destructive action needs an extra permission **and** a fresh second factor.

### Transport rules that affect security

| Level | Who | Rule | Source |
| --- | --- | --- | --- |
| MUST | RS | Validate `Origin` and answer 403 if it is present and invalid | [Streamable HTTP][mcp-http] |
| SHOULD | RS | Listen only on `127.0.0.1` when running locally | [Streamable HTTP][mcp-http] |
| MUST | RS | Reject a request whose `MCP-Protocol-Version` header and body disagree | [Streamable HTTP][mcp-http] |

This revision also copies the method and tool name into `Mcp-Method` and `Mcp-Name` headers. We choose the required scope from the **body**, because that is what gets executed.

## 2. The documents MCP relies on

### RFC 9728, Protected Resource Metadata ([text][rfc9728])

- `resource` is REQUIRED and is an `https` URL without a fragment ([section 1.2][rfc9728-12], [section 2][rfc9728-2]).
- MUST be served from the URL made by inserting `/.well-known/oauth-protected-resource` between host and path ([section 3][rfc9728-3]). For `https://localhost:3443/mcp` that is `https://localhost:3443/.well-known/oauth-protected-resource/mcp`.
- A successful answer MUST be 200 with `application/json`. Empty lists MUST be left out ([section 3.2][rfc9728-32]).
- The client MUST discard the document if `resource` is not identical to the URL it is calling ([section 3.3][rfc9728-33]).
- `scopes_supported` and `resource_name` are RECOMMENDED. A server MAY leave out some scopes ([section 2][rfc9728-2]).
- `authorization_servers` is optional here, but MCP makes it a MUST.

### RFC 8707, Resource Indicators ([text][rfc8707])

- `resource` MUST be an absolute URI and MUST NOT contain a fragment. It SHOULD NOT contain a query ([section 2][rfc8707-2]).
- The AS SHOULD limit the token's audience to the requested resource ([section 2][rfc8707-2]). This is only a SHOULD for the AS, so the check in our server is what really protects it.
- An unacceptable resource should produce the error `invalid_target` ([section 2][rfc8707-2]).

### Client ID Metadata Documents ([draft-00][cimd00], [draft-03][cimd03])

This is still an IETF draft, and three versions are in play:

| Version | Who uses it |
| --- | --- |
| draft-00 | The version the MCP 2026-07-28 spec points to |
| draft-01 | The version the Keycloak 26.8 guide links to |
| draft-03 (November 2026) | The latest version |

Rules shared by draft-00 and draft-03:

- The URL MUST be `https`, have a path, and contain no fragment, user name, password or dot segments. It SHOULD NOT have a query.
- The document's `client_id` MUST match its URL by simple string comparison.
- No shared secrets: `client_secret` MUST NOT be used.
- The AS SHOULD show the client ID's hostname and SHOULD limit the document size (5 KB recommended).
- The AS MUST NOT cache errors or invalid documents.

Changes in draft-03 that matter here:

- The AS **MUST NOT** fetch URLs that resolve to special-use addresses such as private networks ([section 10.7][cimd03-ssrf]). In draft-00 this was a SHOULD. A development exception exists only for loopback.
- The authorization response MUST include `iss` ([section 7][cimd03-iss]).
- The document MUST be served with status 200, and redirects MUST NOT be followed ([section 6][cimd03-6]).
- An AS MAY pre-register a client ID URL instead of fetching it on demand ([section 9.2][cimd03-prereg]). This is our fallback.

### RFC 9470, Step-Up Authentication ([text][rfc9470])

- The server answers 401 with `error="insufficient_user_authentication"`, plus `acr_values` (which login strength) and/or `max_age` (how recent, in seconds) ([section 3][rfc9470-3]).
- It MAY add `scope` to the same challenge when a scope is missing too ([section 3][rfc9470-3]).
- The client SHOULD copy those values into a new authorization request ([section 4][rfc9470-4]).
- In a JWT access token, the `acr` and `auth_time` claims carry the answer ([section 6.1][rfc9470-61]).

## 3. What Keycloak supports

Checked against Keycloak **26.8.2**, the latest release (2026-11-05): the [MCP guide][kc-mcp], the [step-up documentation][kc-stepup] and the source code at that tag. Steps 1 and 2 confirmed by running it that CIMD, resource indicators, the audience and PKCE rules work together. Step 3 confirmed the step-up part.

| Need | Status in 26.8.2 | Since | How to turn it on |
| --- | --- | --- | --- |
| CIMD | **Experimental** | [26.6.0][kc-266] | `--features=cimd`, plus a client policy |
| Resource indicators (RFC 8707) | **Experimental** | [26.6.0][kc-ri] | `--features=resource-indicators` |
| Both together | **Experimental** | [26.8.0][kc-ri-cimd] | Both flags, plus the *Resource indicator allow list* |
| Audience set through a scope mapper | Supported | Long-standing | An `Audience` mapper on each client scope |
| Step-up by login level (ACR / LoA) | Supported, on by default | Long-standing | Login flow with level conditions |
| Choose a login flow by requested scope | Supported | Long-standing | Client policy: `client-scopes` condition + `auth-flow-enforcer` executor |
| `iss` in the response, RFC 8414 metadata | Supported | Already present | On by default |

"Experimental" is Keycloak's own label. It warns that the feature may change in breaking ways. Keycloak also rates its overall MCP 2026-07-28 support as experimental. So this is fine for a learning project with a pinned version, but not something to present as production-ready.

### How Keycloak handles step-up

1. **By level.** The client sends `acr_values` (or the `claims` parameter). Keycloak runs the part of the login flow for that level, for example a one-time code (OTP), and writes the level in the `acr` claim. Each level has a maximum age.
2. **By scope.** A client policy notices that a certain scope is requested and forces a chosen login flow.

We plan to use the second as the main way. A normal MCP client understands "you need the scope `notes:delete`", but may know nothing about `acr_values`.

Keycloak warns that a user can edit `acr_values` in the browser's address bar. So the MCP server must check `acr` and `auth_time` in the token itself, whatever was requested.

### What step 2 showed

Run with `scripts/check-login.mjs` against 26.8.2:

- Keycloak fetched the client document, accepted any port on the `127.0.0.1` callback, and issued a token whose `aud` is only our server.
- Refreshing kept the same audience and scope.
- If a client leaves out `resource`, the allow list is not checked, but the audience does not get wider. The token is for our server only or, if this is the first login Keycloak sees from that client, has no `aud` at all. The MCP server must refuse a token without `aud`.
- PKCE is enforced from the very first request of an unknown client.
- Using a code or a refresh token twice fails, and also ends the refresh tokens already issued from that login.

### What step 3 showed

Run with `scripts/check-stepup.mjs` against 26.8.2:

- The policy `client-scopes` + `auth-flow-enforcer` forces our delete login flow. `acr_values=1`, `prompt=none`, a request object, or an existing login do not avoid it.
- `auth-flow-loa` only *labels* the result as level 2. It does not ask for level 2. A forced flow that contains the cookie step would therefore accept an existing login and still say `acr` 2 (read in the source code). Ours has no cookie step.
- `auth_time` belongs to the browser session, and `acr` to the client within it. A password-only login in another client can make an old step-up look new. The `amr` claim, with a maximum age on the code step, reveals it.
- A one-time code works once.
- A new user without a code device has to set one up at first login. Adding another device needs a code from the first one.

### Known gaps that affect this design

| Gap | Effect here | What we do |
| --- | --- | --- |
| [#52795][kc-52795]: a PKCE rule placed in the CIMD profile never runs | Codes could be issued without PKCE | Put PKCE in a separate policy, and test that a request without it fails |
| [#55130][kc-55130]: a client document can name any realm scope | A client could attach scopes we did not intend for it | Keep the realm small, trust only listed domains, and require consent |
| [#55106][kc-55106]: a client document can create a client with a service account | Tokens without a human behind them | Trust only listed domains, and reject service-account tokens in the server. They have no `auth_time`, confirmed in step 6 |
| [#55298][kc-55298]: an allowed resource stays on the client after it is removed from the allow list | Stale audiences | Recreate the local realm when the allow list changes |
| [#53261][kc-53261]: refreshing an *offline* token widens its audience | The server could receive a token valid elsewhere too | Disable `offline_access`: the realm file declares it but gives it to nobody, because Keycloak creates its own version when it is missing. Accept only tokens with exactly one audience |
| [#54392][kc-54392]: blocking of private addresses follows the newer drafts only in an open change | 26.8.2 relies on the trusted domain list against SSRF | Keep that list short. Expect a setting change when upgrading |
| [#55594][kc-55594]: a loopback redirect registered with a port accepts only that port | Some clients fail if their port is busy | Our own client registers its loopback address without a port |
| Keycloak remembers consent for each client, and then skips the page (seen in step 9) | Another program on the same computer could use the client's ID without the user noticing | Listed as a known limit. `notes:delete` is not affected, because it always asks for the password and a code |
| The consent page shows the hostname of the client ID but not of the redirect URI (seen in step 2) | The MCP spec says the AS MUST show the redirect hostname. **Not met** | Listed as a known limit. A custom consent page might fix it, not tried yet |
| If a client document has a `scope` field, the default scopes are replaced by `basic` (seen in the source code) | The `acr` claim could be missing | Attach the `acr` mapper to `notes:delete`. The server refuses when `acr` is missing |

### Options if an experimental feature does not work

DCR is not one of them, and none of these is a silent switch. Each would be brought up for review first.

| Option | Gives up | Verdict |
| --- | --- | --- |
| **A. Use both experimental features, pinned to 26.8.2** | Stability across upgrades | **Recommended** |
| B. Pre-register the client ID *URL* by hand | Automatic fetching. Draft-03 allows this, and the client ID stays portable | Fallback for CIMD |
| C. Set the audience with a mapper on each `notes:*` scope | Keycloak ignores `resource`, but `aud` is still correct and our check is unchanged | Fallback for resource indicators. Fully supported |
| D. Use another authorization server | The Keycloak requirement | Only if A and B both fail |

[mcp-auth]: https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization
[mcp-disc]: https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/authorization-server-discovery
[mcp-disc-loc]: https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/authorization-server-discovery#authorization-server-location
[mcp-disc-req]: https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/authorization-server-discovery#protected-resource-metadata-discovery-requirements
[mcp-disc-as]: https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/authorization-server-discovery#authorization-server-metadata-discovery
[mcp-reg]: https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/client-registration
[mcp-cimd]: https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/client-registration#implementation-requirements
[mcp-dcr]: https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/client-registration#dynamic-client-registration
[mcp-sec]: https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/security-considerations
[mcp-localhost]: https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/security-considerations#localhost-redirect-uri-risks
[mcp-priv]: https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/security-considerations#access-token-privilege-restriction
[mcp-pkce]: https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/security-considerations#authorization-code-protection
[mcp-theft]: https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/security-considerations#token-theft
[mcp-tls]: https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/security-considerations#communication-security
[mcp-scope]: https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization#scope-selection-strategy
[mcp-resource]: https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization#resource-parameter-implementation
[mcp-token]: https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization#token-handling
[mcp-tokenreq]: https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization#token-requirements
[mcp-iss]: https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization#authorization-response-validation
[mcp-refresh]: https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization#refresh-tokens
[mcp-403]: https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization#runtime-insufficient-scope-errors
[mcp-stepup]: https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization#step-up-authorization-flow
[mcp-http]: https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http
[rfc9728]: https://www.rfc-editor.org/rfc/rfc9728.html
[rfc9728-12]: https://www.rfc-editor.org/rfc/rfc9728.html#section-1.2
[rfc9728-2]: https://www.rfc-editor.org/rfc/rfc9728.html#section-2
[rfc9728-3]: https://www.rfc-editor.org/rfc/rfc9728.html#section-3
[rfc9728-32]: https://www.rfc-editor.org/rfc/rfc9728.html#section-3.2
[rfc9728-33]: https://www.rfc-editor.org/rfc/rfc9728.html#section-3.3
[rfc8707]: https://www.rfc-editor.org/rfc/rfc8707.html
[rfc8707-2]: https://www.rfc-editor.org/rfc/rfc8707.html#section-2
[rfc9470]: https://www.rfc-editor.org/rfc/rfc9470.html
[rfc9470-3]: https://www.rfc-editor.org/rfc/rfc9470.html#section-3
[rfc9470-4]: https://www.rfc-editor.org/rfc/rfc9470.html#section-4
[rfc9470-61]: https://www.rfc-editor.org/rfc/rfc9470.html#section-6.1
[cimd00]: https://www.ietf.org/archive/id/draft-ietf-oauth-client-id-metadata-document-00.html
[cimd03]: https://www.ietf.org/archive/id/draft-ietf-oauth-client-id-metadata-document-03.html
[cimd03-6]: https://www.ietf.org/archive/id/draft-ietf-oauth-client-id-metadata-document-03.html#section-6
[cimd03-iss]: https://www.ietf.org/archive/id/draft-ietf-oauth-client-id-metadata-document-03.html#section-7
[cimd03-prereg]: https://www.ietf.org/archive/id/draft-ietf-oauth-client-id-metadata-document-03.html#section-9.2
[cimd03-ssrf]: https://www.ietf.org/archive/id/draft-ietf-oauth-client-id-metadata-document-03.html#section-10.7
[kc-mcp]: https://www.keycloak.org/securing-apps/mcp-authz-server
[kc-stepup]: https://www.keycloak.org/docs/26.8.2/server_admin/#_step-up-flow
[kc-266]: https://github.com/keycloak/keycloak/blob/26.8.2/docs/documentation/release_notes/topics/26_6_0.adoc
[kc-ri]: https://github.com/keycloak/keycloak/issues/47040
[kc-ri-cimd]: https://github.com/keycloak/keycloak/issues/51413
[kc-52795]: https://github.com/keycloak/keycloak/issues/52795
[kc-55130]: https://github.com/keycloak/keycloak/issues/55130
[kc-55106]: https://github.com/keycloak/keycloak/issues/55106
[kc-55298]: https://github.com/keycloak/keycloak/pull/55298
[kc-53261]: https://github.com/keycloak/keycloak/issues/53261
[kc-54392]: https://github.com/keycloak/keycloak/pull/54392
[kc-55594]: https://github.com/keycloak/keycloak/issues/55594

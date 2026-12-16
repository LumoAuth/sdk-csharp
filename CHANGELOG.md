# Changelog

## Unreleased

## 2.0.0 — 2026-12-16

- **Security:** the return address of a sign-in (`returnTo`) is refused when it contains a backslash, a tab
  or a line break. A browser reads such a path as the address of another site, so a link to your
  login route could send the person there after the sign-in.
- **Security (`LumoAuth.AspNetCore`):** a sign-out revokes the refresh token of the session, and with it the
  access tokens issued with it. Before, the app only deleted its cookie, and the tokens stayed valid until
  they expired. A sign-out of the app's cookie alone does it too. When LumoAuth cannot be reached, the
  person is signed out all the same.
- **Fixed (`LumoAuth.AspNetCore`):** in an application with cookie sign-in and bearer tokens,
  `[RequirePermission]`, `[RequireAbac]`, `[RequireRelation]` and `ILumoAuthorization` check each request
  with the token of the scheme that signed it in. They read the token of the default scheme, so a bearer
  call got 403, or was checked with the token of a browser session that came along.
- **Changed (`LumoAuth.AspNetCore`):** a token in the `Authorization` header that no authentication scheme
  verified is never used. ABAC checks took it when the scheme had saved none. An authentication scheme of
  your own that verifies a token must save it: `properties.StoreTokens(...)` with the name `access_token`
  (`SaveToken` with `AddJwtBearer`, on by default). Without a saved token an ABAC check is denied, and a
  warning is logged. `AddLumoAuthBearer(o => o.SaveToken = false)` needs no change.
- **Fixed (`LumoAuth.AspNetCore`):** the bearer scheme answers 503 (`Cache-Control: no-store`) when LumoAuth
  cannot be asked about a token. It answered 401. No token is accepted meanwhile, and the cause is in the log.

- **New:** Workload Authorization Grant (draft-carleton-workload-authz-grant-02).
  `agent.RequestWorkloadGrantAsync(audience)` asks LumoAuth for a grant that names the agent at another
  authorization server, and `agent.RedeemWorkloadGrantAsync(grant, resource, tokenEndpoint: ...)`
  presents it there for an access token. The same calls are on `lumo.Auth`
  (`RequestWorkloadGrantAsync`, `RedeemWorkloadGrantAsync`). A grant is valid for a few minutes and
  works once. The grant is the only credential of the redeem call: the SDK sends no client ID, no
  secret and no API key with it, and it follows no redirect. New record `WorkloadGrant` and constants
  `AuthResource.WorkloadGrantTokenType`, `WorkloadGrantAssertionType`, `WorkloadGrantProfile` and
  `JwtBearerGrant`. See "Get tokens from another authorization server" in the README.

## 1.8.0 — 2026-11-28

- **New:** device authorization grant (RFC 8628): `lumo.Auth.DeviceAuthorizationAsync` and
  `PollDeviceTokenAsync`. Polling waits the server's interval (5 seconds by default), adds 5 seconds
  on `slow_down`, keeps polling on `authorization_pending` and stops at the deadline; `access_denied`
  raises `LumoAuthApprovalDeniedException` and `expired_token` (or the deadline)
  `LumoAuthApprovalTimeoutException`, both with the new `OAuthError`. New `TokenPollOptions`
  (`Interval`, `ExpiresIn`, `ClientId`, `Client`, `TimeProvider`).
- **New:** pushed authorization requests (RFC 9126): `PushAuthorizationRequestAsync` (the parameters,
  or a signed request object) and `AuthorizationUrl(clientId, requestUri)`. A DPoP signer binds the
  code to its key.
- **New (`LumoAuth.AspNetCore`):** `LumoAuth:Login:UsePushedAuthorization`. With the OpenID Connect
  handler of ASP.NET Core 9 and newer it sets the handler's `PushedAuthorizationBehavior` to
  `Require`; with the ASP.NET Core 8 handler the integration pushes the request itself. Either way the
  browser carries only `client_id` and `request_uri`.
- **New (`LumoAuth.AspNetCore`):** FAPI 2 sign-in end to end. `LumoAuth:Login:PrivateKey`, `KeyId` and
  `SigningAlgorithm` (or `ClientAssertionSigner`) give `private_key_jwt` on the pushed request, the code
  exchange and every refresh, with a new assertion each; `UseSignedRequestObject` pushes a signed request
  object; `ResponseMode = "jwt"` (or `query.jwt`, `form_post.jwt`) makes the integration verify the signed
  answer (JARM) before the code is used and refuse an unsigned one; `UseDpop` (and `DpopPrivateKey`)
  binds the tokens with DPoP proofs on PAR, the code exchange, the refresh and UserInfo. An `iss` answer
  parameter must name the organization's issuer (RFC 9207). New `LumoAuthSessionTokens` (renews the
  session's token with the same client authentication and DPoP key, and keeps the ID token, so the
  sign-out keeps `id_token_hint`) and `IHttpClientBuilder.AddLumoAuthUserToken()`; `ILumoAuthorization`
  uses the same token. On ASP.NET Core 8 the pushed request is sent in the redirect event, so it works
  with `AuthenticationMethod = FormPost` too, and the redirect carries only `client_id` and
  `request_uri`; with pushed requests the handler's telemetry parameters are off. New
  `ServerSideStateDataFormat.ReserveForPushedRequest` and `LumoAuthClient.WithAccessToken(token, dpop)`.
- **New:** FAPI 2 sign-in with the framework-neutral `AuthorizationCodeFlow`. New `Client` (for example
  `private_key_jwt`, with a new assertion for each request), `UsePushedAuthorization`, `RequestObjectKey`
  (a signed request object), `ResponseMode` (`jwt`, `query.jwt` or `form_post.jwt`: `CompleteAsync`
  verifies the signed answer before it uses the code and the state, and refuses an unsigned one), `Dpop`
  (proofs on the pushed request, the code exchange, the refresh and UserInfo; a `use_dpop_nonce` answer
  is retried once with a new assertion) and `StartAsync`. `ClientFor` sends a DPoP-bound token with the
  DPoP scheme and a proof; `RevokeAsync` authenticates with `Client`. `Start` throws
  `LumoAuthConfigException` for a flow that pushes its requests. New `RevokeRequest.Client`.
- **Changed:** `AuthorizationCodeFlow.CompleteAsync` refuses an `iss` answer parameter that names another
  issuer (RFC 9207), and `RefreshAsync` keeps the ID token when the refresh answer has none, so a later
  sign-out still sends `id_token_hint`.
- **New:** `authorization_details` (RFC 9396) in every call that starts a user authorization:
  `AuthorizationUrlRequest` and `DeviceAuthorizationRequest` take `AuthorizationDetails` (a list of objects
  with a `type`); the SDK sends it as JSON text in query and form
  parameters and as a JSON array claim in a signed request object. `AuthorizationCodeFlow.AuthorizationDetails`
  and `StartAsync(returnTo, authorizationDetails)` set it for the sign-in. The SDK checks only that each entry
  is an object with a non-empty string `type` (`LumoAuthValidationException`). `TokenResponse` and
  `TokenIntrospection` expose `AuthorizationDetails` (every field kept), like the access-token verifier's
  claims. `RefreshTokenRequest.AuthorizationDetails`, `CodeExchangeRequest.AuthorizationDetails` and
  `AuthorizationCodeFlow.RefreshAsync(session, authorizationDetails)` ask for part of the approval (null: all
  of it; an empty list: none). New `AuthorizationDetails.ToJson` and `ToParameter`.
- **New (`LumoAuth.AspNetCore`):** `LumoAuth:Login` `AuthorizationDetails` (set in code) for every sign-in,
  and `AuthenticationProperties.SetAuthorizationDetails(...)` for one challenge; a pushed request object
  carries them as a JSON array claim. The log line of a refused pushed request now names the OAuth error
  code (for example `invalid_authorization_details`).
- **New (`LumoAuth.AspNetCore`):** `MapLumoAuthSignOut()`, a sign-out route (GET and POST, `/logout` by
  default) that another site cannot trigger. A GET signs out at once only when `Sec-Fetch-Site` is
  `same-origin` or `none`; otherwise it answers a confirmation page whose button posts to the same route. A
  POST needs ASP.NET Core's antiforgery token, or an `Origin` in `LumoAuthSignOutOptions.AllowedOrigins`
  (empty by default); anything else gets 403. The sign-out ends LumoAuth's session too, with
  `id_token_hint`. `AddLumoAuthOpenIdConnect` registers the antiforgery services.
- **Docs:** the README's ASP.NET Core sign-out example used `app.MapPost("/logout", …)` without an
  antiforgery check, so another site could sign the person out with a form. It now uses
  `MapLumoAuthSignOut()`.
- **Changed:** an application's CIBA request (`BackchannelAuthorizeAsync`) refuses `authorization_details` in
  `BackchannelAuthenticationRequest.Extra` with `LumoAuthValidationException`. LumoAuth reads it only on an
  agent's approval request, so on an application's request it was ignored without an error; use
  `LumoAgent.Approvals.RequireAsync` to ask a person to approve an agent's action.
- **New:** OpenID CIBA for an application (poll mode): `BackchannelAuthorizeAsync` and
  `PollBackchannelTokenAsync` (grant `urn:openid:params:grant-type:ciba`, the polling rules of the
  device grant).
- **New:** token introspection (RFC 7662): `IntrospectAsync(token, client)`; `Active == false` is a
  result. New `TokenIntrospection` (`Aud` reads a string or a list).
- **New:** dynamic client registration (RFC 7591) and its read (RFC 7592): `RegisterClientAsync`
  (with an initial access token, or the client's own credential) and `GetClientConfigurationAsync`.
  New `ClientMetadata` and `ClientRegistration` (the secret and the registration access token never
  print).
- **New:** signed request objects (JAR, RFC 9101): `CreateRequestObject` (`typ: oauth-authz-req+jwt`,
  `iss`, `aud`, `iat`, `nbf`, `exp` at most 10 minutes later, `jti`). Signed authorization responses
  (JARM): `VerifyAuthorizationResponseAsync` checks the signature against the issuer's keys, `iss`,
  `aud`, `exp` and the state. `AuthorizationUrlRequest` gains `ResponseMode`, `Nonce` and `Resource`.
- **New:** client authentication with a key or an attestation. `ClientAuthentication.PrivateKeyJwt(clientId,
  ClientAssertionSigner)`, `ClientAuthentication.Attestation(attestation, instanceKey)` (the two
  `OAuth-Client-Attestation` headers, a new proof with `exp` for each attempt, `client_id` in the
  body), `ClientAuthentication.PublicClient(clientId)`, `ClientCredentialsAsync(ClientAuthentication)`,
  `Client` on `CodeExchangeRequest` and `RefreshTokenRequest`, and `lumo.Auth.ClientAttestationHeaders`.
  An assertion and an attestation proof are signed again for the retry after `use_dpop_nonce`.
- **New:** JOSE signers on the platform crypto (`LumoAuth.Jose`): `JwtSigningKey` (ES256, ES384,
  ES512, EdDSA, RS256 to RS512, PS256 to PS512; PEM in PKCS#8, SEC 1 or PKCS#1), `ClientAssertionSigner`
  (`private_key_jwt`, `typ: client-authentication+jwt`), `DpopProofSigner` (RFC 9449, nonce memory
  per origin) and `Jws`. No new dependency.
- **New:** `LumoAgent` authenticates with a private key (`LumoAgentOptions.PrivateKey`, `KeyId`,
  `ClientAssertionSigner`, `Issuer`; `AGENT_PRIVATE_KEY`, `AGENT_KEY_ID`) and binds its tokens to a
  DPoP key (`LumoAgentOptions.Dpop`, `TokenType`); `CreateClientAssertion()`. For a private key
  agent `ClientSecret` is empty, and a leftover `AGENT_CLIENT_SECRET` is not read.
- **New:** `LumoAuthOptions.Dpop`: the bearer token travels as `Authorization: DPoP` with a proof,
  the token calls of `lumo.Auth` carry a proof, and a `use_dpop_nonce` answer is retried once.
  `lumo.Mcp.TokenDetailedAsync` gets a DPoP-bound token when the client has a signer.
- **New:** token vault for agents: `Agents.ListConnectionsAsync` and `GetConnectionTokenAsync`
  (also on `LumoAgent`), with `AgentConnections`, `AgentConnection` and `ConnectionToken`.
- **New:** `traceparent` on `AskAsync`, `IsAllowedAsync` and `AuthorizeMcpToolAsync`
  (`AgentCallOptions.Traceparent`; a malformed value is refused before any request).
- **New:** workload attestation: `Agents.AttestAsync(WorkloadAttestationRequest)` (no client
  credential, optional `Scopes`, DPoP with one nonce retry). The route `agents.attest` is now in the
  registry.
- **New:** local verification of access tokens (`LumoAuth.Tokens.AccessTokenVerifier`: `at+jwt`, the
  issuer's keys from discovery, `iss`, `aud`, `exp`/`nbf`, `token_use=test` refused, and the DPoP
  proof of a bound token with a replay cache), JIT tokens (`JitTokenVerifier`, the rules of the other
  SDKs) and the issuer's keys (`IssuerKeySet`). Refusals are the new `LumoAuthTokenException` (a
  `LumoAuthValidationException`) with `Reason` and `OAuthError`.
- **New:** `LumoAuth.Mcp.McpAuthHandler`, a `DelegatingHandler` for the official MCP SDK for .NET
  (`ModelContextProtocol`): it adds the agent's MCP token, renews it, signs DPoP proofs for a bound
  token, and after a 401 that names `resource_metadata` reads that document once from the server's
  own origin and gets a new token only when the document names the same resource.
- **Changed:** a body code now chooses the exception class whatever the status, as the contract's
  `body_code_map` says: `invalid_client` gives `LumoAuthAuthenticationException` (also on 400),
  `unauthorized_client` and `access_denied` give `LumoAuthPermissionDeniedException` (also on 400,
  and on 401 for `access_denied`). Code that caught `LumoAuthApiException` keeps working.
- **Changed:** `Routes.cs` has the 56 routes of the contract (new: `oauth.deviceAuthorization`,
  `oauth.par`, `oauth.backchannelAuthorize`, `oauth.introspect`, `oauth.registerClient`,
  `oauth.getClientConfiguration`, `agents.listConnections`, `agents.getConnectionToken`,
  `agents.attest`).

- **Fixed:** `ToString()` of the types that hold a credential no longer prints it. A record prints
  every member, so a log line or an exception message with a request, a token answer or a key pair
  carried its secrets. `CodeExchangeRequest`, `RefreshTokenRequest`, `RevokeRequest`,
  `TokenExchangeRequest`, `TokenResponse`, `McpToken`, `ApprovalResult`, `PoppyRequest`,
  `AAuthTokenResponse`, `SignOptions`, `Keypair`, `Pkce.Pair`,
  `AuthorizationCodeFlow.PendingLogin`, `HttpTransport.Config`, `LumoAuthClient.ApiClientConfig` and
  (in `LumoAuth.AspNetCore`) `LumoAuthPrincipal` show each secret as `present` or `absent`, header
  maps by name only, and an authorization URL without its query. Members that are not secret stay
  readable; properties and equality are unchanged. New `ModelHelpers.Presence` and
  `ModelHelpers.HeaderNames`.
- **Fixed:** the consent flow of `DelegationChain`. It built the authorization URL with the agent's
  client ID, which LumoAuth refuses ("Unknown Application"), and redeemed the code, refreshed and
  revoked with the agent's credentials. New `DelegationChain(agent, ConsentApplication)`: the URL
  uses the application's client ID and redirect URI, `openid`, the scopes, `offline_access` (unless
  `OfflineAccess = false`), PKCE (S256) and a random `state`;
  `HandleConsentCallbackAsync(sessionId, code, state)` checks the state, and the application
  redeems the code (with its secret when it is confidential), refreshes the person's token and
  revokes it. `RevokeAsync` ends the grant at LumoAuth as the application; without an application
  it only forgets local state (`RevokesAtServer(sessionId)` says which). `DelegationChain(agent)`
  is new for `SetUserToken`. `DelegationChain(agent, redirectUri)` is obsolete, and its
  `ConsentUrl` throws `LumoAuthConfigException`. A call `new DelegationChain(agent, null)` no
  longer compiles (two constructors match): pass a typed value.
- **Fixed (`LumoAuth.AspNetCore`):** role claims. LumoAuth names each role in the `roles` claim by
  an identifier such as `ROLE_TENANT_ROLE_ACCOUNT-MANAGER`, so `[Authorize(Roles = "account-manager")]`
  never matched. The bearer scheme and the OpenID Connect sign-in now add the role's slug in lower
  case (`account-manager`) next to the identifier, which they keep. `ROLE_USER` and
  `ROLE_TENANT_ADMIN` are unchanged. New `LumoAuthRoles` does the same mapping for your own code.
- **Fixed (`LumoAuth.AspNetCore`):** `UsePoppySessions()` answered 500 when LumoAuth could not
  verify a request (LumoAuth unreachable, an answer of an unexpected shape, or a 401, 403, 404 or
  429 about the application's own call; LumoAuth answers 404 while the Personal Agent Protocol is
  switched off). It now answers `503` with the fixed body
  `{"error":"temporarily_unavailable",…}`, relays nothing of LumoAuth's answer and logs the reason
  as an error. New `HttpResponse.WritePoppyUnavailableAsync()` gives the same answer in your own
  code. A configuration error is still thrown.
- **New:** `DelegationChain.ExchangeForResourceAsync(sessionId, resource, scopes)` and
  `DelegateToSubAgentForResourceAsync(sessionId, subAgentToken, resource, scopes)` bind the
  delegated token to an API (RFC 8707 `resource`, the token's `aud`), as the other SDKs do. The
  session's token for the agent stays as it is.
- **Fixed:** `DelegationResource.MaxDelegationDepth` is 5, the number of actors that LumoAuth
  allows (it said 3). `DelegationChain` now recognises LumoAuth's answer for a chain that is too
  deep (400 `invalid_request`, "Delegation chain too deep: act nesting depth 6 exceeds the maximum
  of 5") and throws `LumoAuthValidationException` with the limit, as it did for the older
  `delegation_depth_exceeded` code.
- **New:** client authentication for a token exchange of a confidential application:
  `TokenExchangeRequest.Client` with `ClientAuthentication.SecretBasic(...)`, `SecretPost(...)` or
  `PrivateKeyJwt(clientId, assertionFunction)` (the application signs the assertion; the SDK asks
  for a new one for each request). Until now the exchange sent no client authentication, so only
  an agent with its actor token could use it.
- **Fixed (`LumoAuth.AspNetCore`):** `AddLumoAuthWebAppAuthentication` and `AddLumoAuthOpenIdConnect`
  could not sign anybody in. ASP.NET Core's OpenID Connect handler sent its encrypted sign-in data
  as `state` (300 to 900 characters), and LumoAuth refuses a `state` longer than 255 characters.
  The handler now keeps that data on the server (`ServerSideStateDataFormat`: encrypted with data
  protection, in the app's `IDistributedCache`, one use per key, for at most
  `RemoteAuthenticationTimeout`) and sends a 32-character `state`. An in-memory cache is added
  when the app registers none; an app on more than one server registers a shared one. A
  `StateDataFormat` set in the `configure` callback is used instead.
- **Fixed (`LumoAuth.AspNetCore`):** a sign-out through the OpenID Connect scheme, which is the
  default sign-out scheme of `AddLumoAuthWebAppAuthentication` (`HttpContext.SignOutAsync()`), ended
  the LumoAuth session but kept the app's cookie, so the person stayed signed in to the app. It now
  also signs out of the handler's sign-in scheme (the cookie). An event handler of the app for
  `OnRedirectToIdentityProviderForSignOut` still runs. The README says that a sign-in-only app sets
  `CredentialOptional = true`.
- **Fixed:** a 429 answer with the body code `budget_exceeded` (a spent agent budget) now throws
  `LumoAuthBudgetExceededException`. It extends `LumoAuthRateLimitException`, so `RetryAfter`
  works and code that catches the rate-limit error keeps working; `Code` is `budget_exceeded`,
  `StatusCode` 429 and `Budget` null (`Budget` is now `AgentBudget?`). `CheckBudgetAsync` throws
  the same class as before (`BUDGET_EXCEEDED`, status 0, with the budget). Until now the server's
  refusal was a plain `LumoAuthRateLimitException`.
- **New:** `AgentAskResult.DecidedBy` (`capability`, `pdp` or `deny_override`, with constants).
- **New:** `AgentBudget` has every limit and counter that LumoAuth sends: `MaxApiCallsPerHour`,
  `MaxApiCallsPerDay`, `MaxTokensPerHour`, `MaxCostPerDayUsd`, `MaxCostPerMonthUsd`, `HardLimitUsd`
  (null when not set), `ApiCallsThisHour`, `ApiCallsToday`, `TokensUsedThisHour`, `CostTodayUsd`,
  `CostThisMonthUsd`, and the settings `MaxSteps` and `TimeoutSeconds`. It is read leniently, `Raw`
  now holds the whole object also inside UserInfo, a limit beyond the `int` range no longer breaks
  UserInfo, and `Exhausted` without the server's verdict compares every limit with its window.
- **Tests:** the routes contract test leaves out the routes that `features.json` lists under
  `known_missing_routes` (`agents.attest`).
- **Fixed:** `Abac.CheckAsync` no longer throws `LumoAuthValidationException` for a decision that a
  policy made, and `Abac.AttributeDefinitionsAsync` no longer throws for any definition. LumoAuth
  sends the IDs of matched policies and attribute definitions as numbers; `AbacMatchedPolicy.Id` and
  `AbacAttributeDefinition.Id` read them as text (`81` reads as `"81"`).
- **New:** `AbacAttributeDefinition` has the fields that LumoAuth sends: `DefaultValue`,
  `IsRequired`, `IsSystem`, `BuiltIn`, `CreatedAt` and `UpdatedAt`. `IsActive` is obsolete: LumoAuth
  does not send it, so it is always false.
- **Docs:** `Abac.MyAttributesAsync` and `Abac.ResourceAttributesAsync` return the answer as LumoAuth
  sends it, with the values under `attributes`. The README example shows it.

## 1.7.0 — 2026-11-26

- **New:** custom domains. Set `CustomDomain` on `LumoAuthOptions`, `LumoAgentOptions` or
  `AAuthClientOptions`, or set `LUMOAUTH_CUSTOM_DOMAIN`, when your organization serves LumoAuth on
  its own domain, such as `auth.acme.com`. Every request then goes to that domain, and no path
  carries the `/orgs/{orgId}` segment. The organization ID is not needed, the OAuth and OpenID Connect issuer is
  the bare domain (`lumo.Issuer`), and the base URL is not used. Before this change, an SDK that pointed at
  a custom domain got 404 on every organization route. `LumoAuth.AspNetCore` reads
  `LumoAuth:CustomDomain` for the bearer scheme, the OpenID Connect sign-in (authority, issuer and
  discovery document), the authorization checks, the health check and the routes for personal
  agents. `lumo.OrgPath("/x")` returns `/api/v1/x` on a custom domain. A value with a path, a
  query, a fragment or credentials throws `LumoAuthConfigException` when the client is created.
  Nothing changes for a client without a custom domain.
- **New:** `AAuthClient.GetIssuerAsync()` returns the AAuth issuer in every configuration. The
  AAuth issuer keeps the platform form (`https://app.lumoauth.dev/orgs/acme-corp/api/v1`) on a
  custom domain, so the client reads it there from the issuer metadata document of the domain and
  keeps it. `AAuthClientOptions.Issuer` sets it without a request, and
  `AAuthVerifier.DiscoverIssuerAsync(customDomain)` reads it for a resource server. On a custom
  domain the `AAuthClient.Issuer` property throws `LumoAuthConfigException` until the issuer is
  configured or read. Without a custom domain it returns the same value as before.
- **New:** `lumo.Poppy` verifies the requests that personal agents send to your own API (Personal
  Agent Protocol). `VerifyRequestAsync` forwards the method, the public URL and the protocol's
  headers of a request, and returns a `PoppyVerification`. A verified result says which personal
  agent, user and Session the request is from. A refusal carries the response to relay unchanged.
  `GetSessionStatusAsync` returns the state of a Session and `EndSessionAsync` ends one.
  `PoppyResource.BuildVerifyBody` builds the request body without sending it. A status other than
  200 throws the usual API exception, and a 200 answer of any other shape throws
  `LumoAuthValidationException`. It is never returned as verified.
- **New:** `LumoAuthOptions.ClientId` and `ClientSecret` hold the credentials of a confidential
  application whose allowed scopes include `poppy:verify`. Only the `lumo.Poppy` calls use them,
  over HTTP Basic, and those calls never send the API key or a bearer token. A client that has
  both values needs no other credential.
- **New (`LumoAuth.AspNetCore`):** `app.UsePoppySessions()` protects the routes that personal
  agents call. Mark them with `[RequirePoppySession("orders:read")]` on controllers and actions,
  or with `.RequirePoppySession("orders:read")` on minimal API endpoints and route groups. A
  verified request reaches the handler, which reads the result with
  `HttpContext.GetPoppyVerification()`. A refusal is relayed unchanged, and an SDK error becomes a
  500 that carries nothing of the error. The URL is built from `LumoAuth:Poppy:PublicOrigin`
  (`LumoAuthPoppyOptions`) and the raw path of the request, never from the `Host` header.
  `HttpResponse.WritePoppyRefusalAsync` relays a refusal from your own code.

## 1.6.0 — 2026-11-18

- **Changed:** capability matching (`AgentCapability`, `LumoAgent.HasCapabilityAsync` /
  `RequireCapabilityAsync` and the ASP.NET Core `ClaimsPrincipal.HasCapability` extension) follows
  the server's `<resource>:<action>` form, such as `invoices:read` and `invoices:*`. LumoAuth
  refuses the dot form (`invoices.read`) when you register a capability, request a scope for its
  API or call `AskAsync` as an agent; the matcher reads a `.` as `:` only when it compares, for
  example with a dotted permission slug. A `-` is now part of a name: `invoices-read` no longer
  matches `invoices:read`, and `invoices:*` no longer covers `invoices-archive:read`.
- **Changed:** `ConsentUrlRequest.DefaultScopes` (the delegation consent scope when none is given)
  is now `documents:read` (was `read:documents`), resource first like every other scope.

## 1.5.0 — 2026-11-13

- **Fixed:** the route `web.magicLink` (`Routes.WebMagicLink`) now points to
  `POST /orgs/{orgId}/api/v1/oauth/magic-link`, the endpoint for applications that render their
  own sign-in form. It used to point to `POST /orgs/{orgId}/magic-link`. That path is the form
  endpoint of the hosted login page, and it accepts a request only from the hosted page itself, so
  the server refused every request that came from your own code. No SDK method calls this route.
  The change matters only to code that reads the route table (`Routes.Get`, `Routes.All`,
  `lumo.Transport.Resolve`) or sends the route with `lumo.Transport.CallAsync(...)`. The new
  endpoint takes a JSON body with `email` and `client_id`, plus the optional `return_to` and
  `captcha_token`. Send it with no credential (`ApiRequest.Json(...).NoAuth()`): the server refuses
  a request that carries a token or an API key. It answers `{"status": "sent"}` whether or not the
  address belongs to an account. When sign-in links are off for the organization, it answers 404
  with `magic_link_disabled`. `web.checkEmail` did not change.

## 1.4.0 — 2026-11-06

- **New:** `LumoAgent.ReportUsageAsync(tokens, costUsd)` and `Agents.ReportUsageAsync(...)`
  (`POST /agents/me/usage`) report the model tokens and cost that the agent used, returning a
  `UsageReportResult` (`Recorded`, `Budget`). LumoAuth does not see model calls, so token and cost
  limits count only reported usage. The returned budget also refreshes `CheckBudgetAsync()`.
- **Fixed:** `LumoAgent.CheckBudgetAsync()` and `AgentBudget.Exhausted` use the server's own verdict
  when UserInfo reports `exhausted` (any limit, any window: calls, tokens or cost per hour, day or
  month); the new `AgentBudget.ReportedExhausted` carries it. Without it (older servers), the daily
  token cap is compared with today's usage, as before.
- **Fixed:** `LumoAgent.HasCapabilityAsync` / `RequireCapabilityAsync` and
  `ClaimsPrincipal.HasCapability` match capability names the way the server does. The server stores
  capabilities in lower case with `.` between the parts, so a check for `tool:search_web` used to
  fail against the stored `tool.search_web`, and a held wildcard such as `invoices.*` never matched
  `invoices.read`. The new static `AgentCapability` class (`Normalize`, `Covers`, `AnyCovers`) holds
  the rules, tested against `sdk-contract/vectors/agent-capabilities.json`.

## 1.3.0 — 2026-11-05

- **Changed:** aligned the `LumoAuth` and `LumoAuth.AspNetCore` NuGet packages (`LumoAuthVersion` in
  `Directory.Build.props` and `SdkVersion.Version`) with the LumoAuth `1.3.0` SDK release train.

## 1.2.0 — 2026-10-30

- **New:** per-tool MCP checks. `Mcp.AuthorizeToolAsync(serverId, subjectType, subjectId, tool)` lets
  an MCP server ask whether a user or agent may run one tool. The MCP server calls it with its own
  client-credentials token (scope `mcp:authorize`) and never forwards the caller's token.
  `Agents.AuthorizeMcpToolAsync(serverId, tool)` (also on `LumoAgent`) lets an agent ask about
  itself. Both take the registered MCP server ID, not its Resource URI. A deny returns a decision
  with `Allowed` set to false and does not throw. New models: `McpToolDecision`,
  `AgentMcpToolDecision`, `McpSubject`, `McpToolResource` and the `McpSubjectType` constants.
- MCP token docs now say that the token works only at the one MCP server that it names. LumoAuth's
  own API rejects it, and a server that requires DPoP needs a DPoP-bound exchange.

## 1.1.0 — 2026-10-26

- **Fix:** an approval prompt that reaches no device is no longer an error with no detail. When the
  user has no enrolled push device, the server answers 202 `email_fallback_sent` without an approval
  token. `Approvals.CreateAsync` now returns that result (`IsEmailFallbackSent`, a null `Token`, the
  server's `Message`) instead of throwing `LumoAuthValidationException`. `RequireAsync` throws the
  new `LumoAuthApprovalNotDeliveredException` (code `APPROVAL_NOT_DELIVERED`) with the `Reason`
  `email_fallback_sent` and does not poll. A 428 `no_enrolled_device` reply throws the same exception
  with the `Reason` `no_enrolled_device` from both calls. The exception also carries `TaskId`.
- **Fix:** MCP tokens are now bound to the MCP server. `Mcp.TokenAsync`, `TokenDetailedAsync` and
  `LumoAgent.McpTokenAsync` send the server ID as the RFC 8707 `resource` parameter (and still as
  `audience`). LumoAuth sets `aud` from `resource` only, so the old tokens were not bound. The server
  ID must now be the server's absolute http(s) URL, for example `https://mcp.example.com/mcp`;
  other IDs such as `urn:mcp:…` throw `LumoAuthValidationException`.
- **Fix:** `Jit.PendingAsync` reads the `data` field of the server reply. It used to look for
  `requests`, so it threw on every real reply.
- **ASP.NET Core fix:** ABAC checks (`[RequireAbac]`, `ILumoAuthorization.AbacAsync`) never use the
  API key, which the ABAC routes refuse with 401. They use the saved user token, or else the
  incoming `Authorization: Bearer` token. Without either, the check is denied and a warning names
  the cause. `LumoAuthPrincipal` gains `UserAccessToken`.
- `Approver` docs note that the status reply sends only `user_id`; `ApprovalResult` gains `Message`.
- **Fix:** checks about another subject now work. `CheckOptions.ForUser` used to send `user_id`,
  which the server ignores, so every such check answered for the API key's owner. The SDK now sends
  `"subject": {"type": "user", "id": …}`. The new `CheckOptions.ForAgent` names an agent. Check
  responses expose `SubjectType` and `SubjectId`.
- **Fix:** ABAC checks now reach the policy engine. The SDK used to send `resource_type`,
  `resource_id` and `context`, so every check failed with 400. It now sends `resourceType`,
  `resourceId` and `environment`. A bulk check sends `checks` with one shared `environment`; the
  new `CheckBulkAsync(checks, environment)` overload sets it, and checks with different `Context`
  values throw `LumoAuthValidationException`. `AbacDecision` gains `ResourceType`, `Action`,
  `ResourceId`, `UserId`, `Index` and `Error`, and `AbacMatchedPolicy.Priority` is nullable.
- **ASP.NET Core:** when no token was saved, `ILumoAuthorization` and the policy handler check a
  LumoAuth agent subject (`agent_<id>`) as that agent, instead of as a user.
- `LumoAuthPermissionDeniedException.RequiredScopes` lists the OAuth scopes that a 403 scope
  refusal names in `details.required_scopes`. It is empty for a plain denial.
- XML docs and README describe the scopes that user access tokens need: `authz:read` for
  `Permissions.ListAsync` / `ListSlugsAsync` (also for roles in `Agents.MeAsync`), `abac:read` /
  `abac:write` for `Abac`, and `jit:approve` for `Jit.PendingAsync`. Organization API keys cannot
  hold these scopes.
- Docs note server behaviour from 2026-10: `Agents.AskAsync` context keys `ip`, `userAgent`,
  `requestMethod` and `requestPath` are server-owned (yours move to `pep`); approvals refuse portal
  test tokens and the no-device email no longer carries a sign-in link; token exchange refuses
  inactive subjects and JIT task tokens.

## 1.0.0 — 2026-10-08

First release of the hand-written .NET SDK and the ASP.NET Core integration.

- `LumoAuth`: `LumoAuthClient` with the `Auth`, `Permissions`, `Zanzibar`,
  `Abac`, `Agents`, `Approvals`, `Jit`, `Delegation` and `Mcp` namespaces;
  `LumoAgent`, `JitContext`, `DelegationChain`; AAuth RFC 9421 signing, token
  flows and resource-side verification (`AAuthClient`, `AAuthVerifier`,
  `JwksCache`); framework-neutral authorization-code + PKCE sign-in
  (`AuthorizationCodeFlow`); the twelve-class error taxonomy.
- `LumoAuth.AspNetCore`: `AddLumoAuth(configuration)` with `LumoAuth:*`
  binding, `LumoAuthClient` / `LumoAgent` / `AAuthClient` singletons, the
  `LumoAuthBearer` authentication scheme, `AddLumoAuthWebAppAuthentication`
  (cookie + OpenID Connect), `[RequirePermission]` / `[RequireRelation]` /
  `[RequireAbac]` with a policy provider, `ILumoAuthorization`, a health check
  and `HttpRequest.ToIncomingRequestAsync()` for proof-of-possession checks.

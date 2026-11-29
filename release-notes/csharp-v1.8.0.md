# LumoAuth .NET SDK v1.8.0 (`csharp-v1.8.0`)

**Release Date:** November 28, 2026  
**Tag:** `csharp-v1.8.0`

## Packages Updated

| Package | Version |
| :--- | :--- |
| `LumoAuth` | `1.8.0` |
| `LumoAuth.AspNetCore` | `1.8.0` |

Both packages have code changes.

The new OAuth, CIBA, dynamic registration, workload attestation and token vault calls need a LumoAuth server that serves these endpoints:

- `POST /orgs/{orgId}/api/v1/oauth/par`
- `POST /orgs/{orgId}/api/v1/oauth/device_authorization`
- `POST /orgs/{orgId}/api/v1/oauth/bc-authorize`
- `POST /orgs/{orgId}/api/v1/oauth/introspect`
- `POST /orgs/{orgId}/api/v1/connect/register` and `GET /orgs/{orgId}/api/v1/connect/register/{clientId}`
- `POST /orgs/{orgId}/api/v1/agents/{agentId}/attest`
- `GET /orgs/{orgId}/api/v1/agents/me/connections` and `POST /orgs/{orgId}/api/v1/agents/me/connections/{connectionId}/token`

---

## Highlights & New Features

### 1. Rich Authorization Requests (`AuthorizationDetails`, RFC 9396) (`LumoAuth`, `LumoAuth.AspNetCore`)

A scope names a broad kind of access. Authorization details describe one exact action, such as paying one order. The SDK now supports `AuthorizationDetails` across OAuth sign-in, token redemption, verification and ASP.NET Core challenges.

- **Where you pass it:** `AuthorizationUrlRequest`, `DeviceAuthorizationRequest`, `AuthorizationCodeFlow.AuthorizationDetails` / `StartAsync(returnTo, authorizationDetails)`, `LumoAuthLoginOptions.AuthorizationDetails` (for every sign-in), and `AuthenticationProperties.SetAuthorizationDetails(...)` (for a single ASP.NET Core challenge).
- **Encoding and validation:** sent as JSON text in query and form parameters, or as a JSON array claim inside a signed request object. Each item must be an object with a non-empty string `type` (`LumoAuthValidationException`). New `AuthorizationDetails.ToJson` and `ToParameter` helpers format the values.
- **Granted details and narrowing:** `TokenResponse`, `TokenIntrospection` and verified access-token claims expose `AuthorizationDetails` with all fields preserved. `CodeExchangeRequest.AuthorizationDetails`, `RefreshTokenRequest.AuthorizationDetails` and `AuthorizationCodeFlow.RefreshAsync(session, authorizationDetails)` request a subset of the approval (`null` keeps all; an empty list asks for none).
- **CIBA validation:** `BackchannelAuthorizeAsync` rejects `authorization_details` in `BackchannelAuthenticationRequest.Extra` with `LumoAuthValidationException`. Use `LumoAgent.Approvals.RequireAsync` for agent action approvals.

### 2. Confidential OAuth 2.0 Flows, PAR, JAR, JARM, DPoP and Platform JOSE (`LumoAuth`)

`lumo.Auth` now supports the full set of LumoAuth application OAuth 2.0 and FAPI 2.0 flows using platform .NET cryptography (`LumoAuth.Jose`), with no new NuGet dependency.

- **Platform JOSE signers (`LumoAuth.Jose`):** new `JwtSigningKey` (ES256–ES512, EdDSA, RS256–RS512, PS256–PS512; PKCS#8, SEC 1 or PKCS#1 PEM), `ClientAssertionSigner` (`private_key_jwt`, `typ: client-authentication+jwt`), `DpopProofSigner` (RFC 9449, with per-origin nonce memory) and `Jws`.
- **Client authentication (`ClientAuthentication`):** `SecretBasic`, `SecretPost`, `PrivateKeyJwt` (with a `ClientAssertionSigner` or assertion callback), `Attestation` (`OAuth-Client-Attestation` headers with a fresh proof per attempt), and `PublicClient`. Supported on `ClientCredentialsAsync`, `TokenExchangeRequest.Client`, `CodeExchangeRequest.Client`, `RefreshTokenRequest.Client`, `RevokeRequest.Client` and the new OAuth calls. `lumo.Auth.ClientAttestationHeaders` builds the header pair directly.
- **DPoP on `LumoAuthClient`:** `LumoAuthOptions.Dpop` and `LumoAuthClient.WithAccessToken(token, dpop)` send bearer tokens as `Authorization: DPoP` with a proof and add proofs to `lumo.Auth` token calls and `lumo.Mcp.TokenDetailedAsync`. A `use_dpop_nonce` answer is retried once with a fresh DPoP proof and a newly signed client assertion or attestation proof.
- **PAR (RFC 9126), JAR (RFC 9101) and JARM:** `PushAuthorizationRequestAsync` and `AuthorizationUrl(clientId, requestUri)` push parameters directly. `CreateRequestObject` signs `typ: oauth-authz-req+jwt` request objects. `VerifyAuthorizationResponseAsync` verifies signed JARM responses against the issuer's keys, `iss`, `aud`, `exp` and `state`. `AuthorizationUrlRequest` adds `ResponseMode`, `Nonce` and `Resource`.
- **Device authorization (RFC 8628) and OpenID CIBA (poll mode):** added `DeviceAuthorizationAsync` / `PollDeviceTokenAsync` and `BackchannelAuthorizeAsync` / `PollBackchannelTokenAsync`. Polling waits the server's interval (5 seconds default), adds 5 seconds on `slow_down`, and respects `TokenPollOptions` (`TimeProvider` included). Refusals throw `LumoAuthApprovalDeniedException` or `LumoAuthApprovalTimeoutException`, both with `OAuthError`.
- **Token introspection (RFC 7662) and dynamic registration (RFC 7591 / 7592):** `IntrospectAsync(token, client)` returns `TokenIntrospection` (`Active == false` is a result, not an error; `Aud` reads either a string or list). `RegisterClientAsync` and `GetClientConfigurationAsync` return `ClientRegistration` (whose secrets never print in `ToString()`).

### 3. ASP.NET Core OpenID Connect Fixes, Logout CSRF Protection and FAPI 2.0 (`LumoAuth.AspNetCore`, `AuthorizationCodeFlow`)

- **Fixed OpenID Connect sign-in state length (`ServerSideStateDataFormat`):** ASP.NET Core's OpenID Connect handler previously sent 300–900 character encrypted `state` values, which LumoAuth rejects past 255 characters. The integration now stores encrypted state on the server in `IDistributedCache` (registering an in-memory cache if none exists) and sends a 32-character `state`.
- **Fixed OpenID Connect sign-out and added `MapLumoAuthSignOut()`:** `HttpContext.SignOutAsync()` through the OpenID Connect scheme now clears the app's cookie scheme as well as ending the LumoAuth session. New `MapLumoAuthSignOut()` registers a CSRF-protected `/logout` endpoint (GET and POST):
  - `GET` signs out immediately only when `Sec-Fetch-Site` is `same-origin` or `none`; otherwise it renders a confirmation page whose button posts to the same route.
  - `POST` requires ASP.NET Core's antiforgery token or an `Origin` in `LumoAuthSignOutOptions.AllowedOrigins`, returning `403` otherwise. `AddLumoAuthOpenIdConnect` registers antiforgery services automatically.
- **Fixed role claims (`LumoAuthRoles`):** the bearer scheme and OpenID Connect sign-in now add lower-case role slugs (such as `account-manager`) alongside LumoAuth's `ROLE_TENANT_ROLE_ACCOUNT-MANAGER` identifiers so `[Authorize(Roles = "account-manager")]` matches. `ROLE_USER` and `ROLE_TENANT_ADMIN` stay unchanged.
- **End-to-end FAPI 2.0 in `LumoAuth.AspNetCore`:** `LumoAuth:Login` adds `UsePushedAuthorization`, `PrivateKey`, `KeyId`, `SigningAlgorithm` / `ClientAssertionSigner`, `UseSignedRequestObject`, `ResponseMode` (`"jwt"`, `"query.jwt"`, `"form_post.jwt"`), `UseDpop` and `DpopPrivateKey`. PAR uses `PushedAuthorizationBehavior.Require` on ASP.NET Core 9+ and a built-in push on ASP.NET Core 8. `iss` response parameters are validated against the organization's issuer (RFC 9207). New `LumoAuthSessionTokens` and `IHttpClientBuilder.AddLumoAuthUserToken()` renew user tokens with the same client authentication and DPoP key while preserving the ID token for sign-out.
- **End-to-end FAPI 2.0 in `AuthorizationCodeFlow`:** adds `Client`, `UsePushedAuthorization`, `RequestObjectKey`, `ResponseMode`, `Dpop` and `StartAsync`. `CompleteAsync` verifies JARM responses and checks RFC 9207 `iss`; `RefreshAsync` keeps the ID token when refresh returns none; `ClientFor` sends DPoP proofs; `RevokeAsync` authenticates with `Client`.

```csharp
// ASP.NET Core: register a CSRF-protected sign-out endpoint
app.MapLumoAuthSignOut();
```

### 4. Local Token Verification, `McpAuthHandler`, Private-Key Agents, Token Vault and Workload Attestation (`LumoAuth`)

- **Local verification (`LumoAuth.Tokens`):** `AccessTokenVerifier` checks `at+jwt` signatures against `IssuerKeySet` (loaded from discovery), `iss`, `aud`, `exp`/`nbf`, rejects `token_use=test`, and verifies DPoP proofs with a replay cache. `JitTokenVerifier` verifies JIT approval tokens locally and checks binding to the caller. Failures throw `LumoAuthTokenException` (a `LumoAuthValidationException`) with `Reason` and `OAuthError`.
- **MCP HTTP handler (`LumoAuth.Mcp.McpAuthHandler`):** a `DelegatingHandler` for the official MCP SDK for .NET (`ModelContextProtocol`). It attaches and renews the agent's MCP token, signs DPoP proofs for bound tokens, and reads RFC 9728 `resource_metadata` once on `401` from the server's own origin.
- **Private-key and DPoP agents (`LumoAgent`):** `LumoAgentOptions` adds `PrivateKey`, `KeyId`, `ClientAssertionSigner`, `Issuer` (`AGENT_PRIVATE_KEY`, `AGENT_KEY_ID`) and `Dpop` (`TokenType`, `CreateClientAssertion()`). When using a private key, `AGENT_CLIENT_SECRET` is ignored.
- **Token vault and workload attestation (`AgentsResource`, `LumoAgent`):** `ListConnectionsAsync` and `GetConnectionTokenAsync` return `AgentConnections`, `AgentConnection` and `ConnectionToken`. `Agents.AttestAsync(WorkloadAttestationRequest)` exchanges a platform OIDC token without client credentials (`Routes.AgentsAttest`), supporting `Scopes` and DPoP with one nonce retry.
- **Ask tracing, decision source and typed budgets:** `AskAsync`, `IsAllowedAsync` and `AuthorizeMcpToolAsync` accept `AgentCallOptions.Traceparent` (rejecting malformed W3C values before sending). `AgentAskResult.DecidedBy` adds `capability`, `pdp` and `deny_override` constants. `AgentBudget` now types every limit and counter in `budget_policy` plus `MaxSteps` and `TimeoutSeconds`, reads values leniently (avoiding `int` overflow in UserInfo), and checks every limit in `Exhausted`.

### 5. Delegation Consent Redesign and Depth Limit (`DelegationChain`, `DelegationResource`)

A person consents to an **application** of the organization, never to the agent itself.

- **Application consent constructor:** new `DelegationChain(agent, ConsentApplication)` builds consent URLs with the application's `ClientId` and `RedirectUri`, `openid`, requested scopes, `offline_access` (unless `OfflineAccess = false`), PKCE (S256) and a random `state`. `HandleConsentCallbackAsync(sessionId, code, state)` validates `state` and redeems the code as the application.
- **Deprecated agent-ID constructor:** `DelegationChain(agent, redirectUri)` is now `[Obsolete]`, and calling `ConsentUrl` on it throws `LumoAuthConfigException`. New `DelegationChain(agent)` is provided for `SetUserToken` flows.
- **Resource-bound delegation and server revocation:** new `ExchangeForResourceAsync` and `DelegateToSubAgentForResourceAsync` bind delegated tokens to an API (`resource` / `aud`). `RevokeAsync` ends the grant at LumoAuth as the application (new `RevokesAtServer(sessionId)` reports whether server revocation will run).
- **Delegation depth moves to 5:** `DelegationResource.MaxDelegationDepth` increases from `3` to `5`, and `DelegationChain` recognizes LumoAuth's `400 invalid_request` depth-exceeded response and throws `LumoAuthValidationException`.

### 6. Redacted `ToString()`, Error Mapping, ABAC Fixes, Poppy `503` and CI Publishing (`LumoAuth`, `LumoAuth.AspNetCore`)

- **Credentials redacted in `ToString()`:** records holding secrets, tokens, keys or header maps now print secrets as `present` or `absent` and strip URL queries, while keeping properties and equality unchanged. This covers `CodeExchangeRequest`, `RefreshTokenRequest`, `RevokeRequest`, `TokenExchangeRequest`, `TokenResponse`, `McpToken`, `ApprovalResult`, `PoppyRequest`, `AAuthTokenResponse`, `SignOptions`, `Keypair`, `Pkce.Pair`, `AuthorizationCodeFlow.PendingLogin`, `HttpTransport.Config`, `LumoAuthClient.ApiClientConfig`, `ClientRegistration`, `ConnectionToken` and `LumoAuthPrincipal`. New `ModelHelpers.Presence` and `ModelHelpers.HeaderNames`.
- **Body-code error mapping and `LumoAuthBudgetExceededException`:** body codes now determine the exception class regardless of HTTP status: `invalid_client` throws `LumoAuthAuthenticationException`, `unauthorized_client` and `access_denied` throw `LumoAuthPermissionDeniedException`, and `budget_exceeded` throws `LumoAuthBudgetExceededException`. `LumoAuthBudgetExceededException` now extends `LumoAuthRateLimitException` (with `RetryAfter`, `StatusCode` 429, `Code` `budget_exceeded`, and typed `AgentBudget? Budget`).
- **ABAC numeric ID decoding:** `AbacMatchedPolicy.Id` and `AbacAttributeDefinition.Id` now read numeric IDs from LumoAuth as strings (`81` → `"81"`), preventing `LumoAuthValidationException`. `AbacAttributeDefinition` adds `DefaultValue`, `IsRequired`, `IsSystem`, `BuiltIn`, `CreatedAt` and `UpdatedAt`; `IsActive` is `[Obsolete]`.
- **Poppy `503` unavailable responses:** `UsePoppySessions()` now returns `503` `temporarily_unavailable` (and logs the reason as an error) instead of `500` when LumoAuth is unreachable or rejects your application. New `HttpResponse.WritePoppyUnavailableAsync()` provides the same response in custom code. Configuration errors still throw.
- **CI release workflow:** added `.github/workflows/release.yml` for publishing to nuget.org through NuGet Trusted Publishing (OIDC) with SourceLink checks.

---

## Upgrade Notes

- **Switch `DelegationChain` to `ConsentApplication` or the single-argument constructor.** `DelegationChain(agent, redirectUri)` is obsolete and its `ConsentUrl` throws `LumoAuthConfigException`. Note that `new DelegationChain(agent, null)` no longer compiles because two constructors match—pass a typed value or call `new DelegationChain(agent)`.
- **Use `MapLumoAuthSignOut()` for ASP.NET Core logout.** Replace unguarded `app.MapPost("/logout", …)` endpoints so cross-site forms cannot sign users out. Add trusted cross-origin callers to `LumoAuthSignOutOptions.AllowedOrigins`.
- **Register a shared `IDistributedCache` for multi-server ASP.NET Core apps.** `ServerSideStateDataFormat` stores OpenID Connect sign-in state in `IDistributedCache` (falling back to in-memory cache on single-server apps).
- **Use `AuthorizationCodeFlow.StartAsync` when PAR is enabled.** Synchronous `Start` throws `LumoAuthConfigException` if `UsePushedAuthorization` is `true`.
- **Update Poppy error expectations in ASP.NET Core.** `UsePoppySessions()` now returns `503` `temporarily_unavailable` on verification failures instead of throwing to the `500` handler.
- **Check `LumoAuthBudgetExceededException` before `LumoAuthRateLimitException`.** `LumoAuthBudgetExceededException` now inherits from `LumoAuthRateLimitException`, and its `Budget` property is now typed as `AgentBudget?`.
- **Review OAuth `catch` blocks.** `400` responses with `unauthorized_client` or `access_denied` now throw `LumoAuthPermissionDeniedException`, and `invalid_client` throws `LumoAuthAuthenticationException` on any HTTP status.
- **Stop reading `AbacAttributeDefinition.IsActive`.** It is marked `[Obsolete]` because LumoAuth never sends it.
- **Do not parse secrets out of `ToString()` output.** Credential-bearing records now print `present`/`absent` instead of raw secret values.
- **Sign-in-only ASP.NET Core apps** that hold no API key should set `LumoAuthOptions.CredentialOptional = true`.
- No dependency changes in this release. Both packages still target `net8.0`.

---

## Documentation & Tests

- Added a dated `1.8.0` section to `CHANGELOG.md`.
- Updated `README.md`, `src/LumoAuth/README.md` and `src/LumoAuth.AspNetCore/README.md` with guides and configuration examples for the new OAuth 2.0, FAPI 2.0, ASP.NET Core sign-out, local verification, MCP, agent and Poppy `503` features.
- Bumped `<LumoAuthVersion>` in `Directory.Build.props` to `1.8.0`.
- Added 11 new test files:
  - `LumoAuth.Tests`: `AccessTokenVerifierTests`, `AgentFeaturesTests`, `JitTokenVerifierTests`, `Jose/JoseSignersTests`, `McpAuthHandlerTests`, `OAuthFlowsTests`, `Web/AuthorizationCodeFlowFapiTests` (plus `Support/ManualTimeProvider.cs` and `Support/Tokens.cs`).
  - `LumoAuth.AspNetCore.Tests`: `FapiSignInTests`, `PushedAuthorizationTests`, `SecretsNeverPrintTests`, `SignOutEndpointTests`.
- Expanded `BearerAndAuthorizationTests`, `ContractTests`, `CustomDomainTests`, `DelegationChainTests`, `LumoAgentTests`, `OpenIdConnectTests`, `PoppySessionTests`, `ResourcesTests` and `RoutesTests`.
- `Routes.cs` now carries all 56 routes of `sdk-contract/routes.json`.
- `dotnet test` passes: 262 tests in `LumoAuth.Tests` and 127 in `LumoAuth.AspNetCore.Tests` (389 total). None is skipped.
- Added the release notes for 1.7.0 (`release-notes/csharp-v1.7.0.md`).

---

## Commit Log (`csharp-v1.7.0..csharp-v1.8.0`)

- `9cbc813` — `release: LumoAuth@1.8.0`
- `5d989c1` — `feat: Enhance Authorization Code Flow for FAPI 2 Compliance`
- `8304daf` — `Add comprehensive tests for MCP authentication and OAuth flows`
- `a20632c` — `Refactor tests and enhance error handling`
- `4425505` — `Merge branch 'main' of github.com:LumoAuth/sdk-csharp`
- `7855b2a` — `release: add release notes for LumoAuth .NET SDK v1.7.0 with new features and updates`
- `7a3b201` — `Merge pull request #7 from LumoAuth/release/csharp-1.7.0`

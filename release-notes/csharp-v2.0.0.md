# LumoAuth .NET SDK v2.0.0 (`csharp-v2.0.0`)

**Release Date:** December 16, 2026  
**Tag:** `csharp-v2.0.0`

## Packages Updated

| Package | Version |
| :--- | :--- |
| `LumoAuth` | `2.0.0` |
| `LumoAuth.AspNetCore` | `2.0.0` |

Both packages have code changes.

This is a major version because `LumoAuth.AspNetCore` changes behavior that an application can depend on. ABAC checks no longer take a token from the `Authorization` header that no authentication scheme verified. The bearer scheme answers `503` instead of `401` when LumoAuth cannot be reached. The public API has no removals, so most applications build without changes. Read the [Upgrade Notes](#upgrade-notes) before you upgrade.

The Workload Authorization Grant calls use the existing token endpoint (`POST /orgs/{orgId}/api/v1/oauth/token`). They need a LumoAuth server with Workload Authorization Grants, and an organization that lists the other authorization server under **AI Agents → Agents → Agent platforms**.

---

## Highlights & New Features

### 1. Workload Authorization Grant (`LumoAuth`)

An agent often needs a token from an authorization server that is not its own, for example the one in front of a partner's MCP server. With a Workload Authorization Grant (draft-carleton-workload-authz-grant-02), the agent needs no client registration and no secret there. LumoAuth signs a short statement that names the agent: the grant. The other authorization server trusts your organization and gives the agent an access token for the grant.

```csharp
using var agent = LumoAgent.FromEnvironment();

// 1. Ask LumoAuth for a grant for that authorization server
WorkloadGrant grant = await agent.RequestWorkloadGrantAsync("https://auth.tickets.example");

// 2. Present the grant there and get an access token for one resource
TokenResponse token = await agent.RedeemWorkloadGrantAsync(
    grant,
    "https://tickets.example/mcp",
    tokenEndpoint: "https://auth.tickets.example/oauth/token");
```

- **Two calls on `LumoAgent`:** `RequestWorkloadGrantAsync(audience, scopes)` and `RedeemWorkloadGrantAsync(grant, resource, scopes, tokenEndpoint)`. The same calls are on `lumo.Auth`. There, `RequestWorkloadGrantAsync(subjectToken, audience, ...)` takes the agent's access token.
- **The audience:** the first argument is the issuer identifier of the other authorization server. Pass it exactly as it is listed in the portal. A trailing slash counts. `scopes` asks for some of the listed scopes; without it, the grant carries all of them.
- **New record `WorkloadGrant`:** `Grant`, `ExpiresIn`, `Scope`, `Scopes` and `Audience`. Its `ToString()` shows only whether the grant is present, never its value. A grant is valid for a few minutes and works once, and the SDK never keeps one.
- **The grant is the only credential of the redeem call.** The SDK sends no client ID, no secret, no client assertion and no API key with it. The client's `DefaultHeaders` named `Authorization` and `X-API-Key` are left out, and a `tokenEndpoint` that you name gets none of the default headers.
- **Safe token endpoints:** `tokenEndpoint` must be an absolute URL that starts with `https://` in lower case (`http://` only for `localhost`, `127.0.0.1` and `[::1]`). It must not have a fragment, user information or white space. Any other value throws `LumoAuthValidationException`, and no request is sent. Without `tokenEndpoint`, the grant goes to your own organization's token endpoint.
- **No redirects:** the SDK does not follow a redirect of the redeem call, so a grant never goes to another address. If you pass your own `HttpClient`, set `AllowAutoRedirect = false` on its handler.
- **DPoP:** an agent with a DPoP signer (`LumoAgentOptions.Dpop`) sends a proof with both calls. The access token is then bound to the agent's key when the other server supports DPoP. Check `token.TokenType`; when it is `DPoP`, send the token with the DPoP scheme and a proof.
- **Errors:** LumoAuth answers `invalid_target` when the authorization server is not listed or the agent is not named for it, and `invalid_scope` for a scope that is not listed. Both throw `LumoAuthApiException` with that `Code`. LumoAuth refuses a grant request that comes with a scope-narrowed agent token, so use the agent's normal token.
- **Your organization as the authorization server:** when your organization accepts the agents of another platform, an agent of that platform redeems its grant at your token endpoint. With this SDK, that is `lumo.Auth.RedeemWorkloadGrantAsync(grant, resource)` without `tokenEndpoint`.
- **New constants on `AuthResource`:** `WorkloadGrantTokenType` (`urn:ietf:params:oauth:token-type:wag`), `WorkloadGrantAssertionType` (`oauth-wag+jwt`), `WorkloadGrantProfile` (`urn:ietf:params:oauth:grant-profile:wag`) and `JwtBearerGrant` (`urn:ietf:params:oauth:grant-type:jwt-bearer`).
- **New `ApiRequest.WithoutDefaultHeaders(all)`** for your own requests through the generic request API. It leaves out the client's default credential headers, or with `all: true` every default header.

See "Get tokens from another authorization server (Workload Authorization Grant)" in the README.

### 2. Sign-out revokes the session's tokens (`LumoAuth.AspNetCore`)

Before, a sign-out only deleted the app's cookie. The session's refresh token and access tokens stayed valid until they expired.

- Every sign-out now revokes the refresh token of the session (RFC 7009), and with it the access tokens issued with it. When the session has no refresh token, the access token is revoked.
- This includes a sign-out of the app's cookie alone (`SignOutAsync(LumoAuthDefaults.CookieScheme)`), which leaves the LumoAuth session open, and LumoAuth's front-channel logout.
- Only a session that the LumoAuth OpenID Connect scheme started is revoked. A token of another sign-in provider is never sent to LumoAuth.
- If LumoAuth cannot be reached within 5 seconds, the person is signed out all the same. A message is in the `LumoAuth.AspNetCore.SignOut` log.
- With `SaveTokens = false`, the app holds no token, so there is nothing to revoke.

### 3. Authorization checks use the token of the scheme that signed the request in (`LumoAuth.AspNetCore`)

An application can have several authentication schemes, for example a cookie for its pages and bearer tokens for its API. A request can carry the credentials of more than one.

- **Fixed:** `[RequirePermission]`, `[RequireAbac]`, `[RequireRelation]` and `ILumoAuthorization` now check each request with the token of the scheme that signed it in. Before, they read the token of the default scheme. So a bearer call got `403`, or was checked with the token of a browser session that came along.
- This works for the schemes of `UseAuthentication` and for a policy with its own authentication schemes. Only a scheme whose principal has the same subject (`sub`) as the request's user is used.
- **Changed:** a token in the `Authorization` header that no authentication scheme verified is never used. ABAC checks took it when the scheme had saved no token. An authentication scheme of your own that verifies a token must now save it (see the [Upgrade Notes](#upgrade-notes)).
- `AddLumoAuthBearer(o => o.SaveToken = false)` keeps working for ABAC checks. The verified token is kept for the current request only, and it is not stored with the saved tokens.

### 4. The bearer scheme answers `503` when LumoAuth cannot be reached (`LumoAuth.AspNetCore`)

- When the bearer scheme cannot ask LumoAuth about a token, a protected endpoint now answers `503` with `Cache-Control: no-store`. It answered `401`, which told the client to drop a good token.
- No token is accepted meanwhile, and the handler logs the cause as a warning.
- With `PermissionsAsClaims = true`, a failure to load the permissions also gives `503`, unless LumoAuth answered `401` or `403`.

### 5. Stricter return addresses (`LumoAuth`)

- **Security:** `AuthorizationCodeFlow.SanitizeReturnTo` now refuses a return address (`returnTo`) that contains a backslash, a tab, a line break or any other control character, and returns the fallback. A browser reads `/\evil.example` or `/<tab>/evil.example` as the address of another site. So a link to your login route could send the person there after the sign-in.

---

## Upgrade Notes

- **Save the token in your own authentication schemes.** If an authentication scheme of your own verifies tokens and ABAC checks (`[RequireAbac]`, `AbacAsync`) depend on it, save the token with `properties.StoreTokens(...)` under the name `access_token`. With `AddJwtBearer`, keep `SaveToken` on (the default). Without a saved token, an ABAC check is now denied, and a warning is logged.
- **Do not rely on a bare `Authorization` header for ABAC.** A token that no scheme verified is never used, also when the request has a cookie session.
- **Handle `503` from bearer-protected endpoints.** Clients and health checks that treated `401` as "LumoAuth is down" now get `503` with `Cache-Control: no-store`. Retry a `503` later; keep the token.
- **Expect tokens to stop working after a sign-out.** A refresh token or access token that you copied out of the session (for a background job, for example) is revoked when the person signs out. If a job must keep running after a sign-out, give it its own credential, such as the client credentials grant.
- **Check `returnTo` values with control characters.** `SanitizeReturnTo` now returns the fallback for a return address with a backslash or a control character.
- **Use the agent's normal token for Workload Authorization Grants.** LumoAuth refuses a grant request with a scope-narrowed agent token (`LumoAgentOptions.Scopes`, or `AuthenticateAsync` with scopes).
- No dependency changes in this release. Both packages still target `net8.0`.

---

## Documentation & Tests

- Added a dated `2.0.0` section to `CHANGELOG.md`.
- `README.md`: new section "Get tokens from another authorization server (Workload Authorization Grant)", the two new `lumo.Auth` methods in the reference table, and updated text on sign-out revocation, the bearer scheme's `503` and the token that ABAC checks use. Updated the troubleshooting row for `[RequireAbac]`.
- `src/LumoAuth/README.md` lists Workload Authorization Grants. `src/LumoAuth.AspNetCore/README.md` explains which token ABAC checks use.
- Bumped `<LumoAuthVersion>` in `Directory.Build.props` to `2.0.0`.
- Added 2 new test files:
  - `LumoAuth.Tests`: `WorkloadGrantTests` (request and redeem, credentials that are never sent, token endpoint checks, redirects, DPoP).
  - `LumoAuth.AspNetCore.Tests`: `SeveralSchemesTests` (cookie sign-in next to bearer tokens).
- Expanded `AbacUserTokenTests`, `BearerAndAuthorizationTests`, `FapiSignInTests` (sign-out revocation) and `Web/AuthorizationCodeFlowTests`.
- `Routes.cs` is unchanged and carries all 56 routes of `sdk-contract/routes.json`.
- `dotnet test` passes at the tag: 327 tests in `LumoAuth.Tests` and 142 in `LumoAuth.AspNetCore.Tests` (469 total). None is skipped when `LUMO_SDK_CONTRACT` points at `sdk-contract`.
- Added the release notes for 1.8.0 (`release-notes/csharp-v1.8.0.md`).

---

## Commit Log (`csharp-v1.8.0..csharp-v2.0.0`)

- `7e1b430`: `release: LumoAuth@2.0.0`
- `ad4290f`: `Enhance LumoAuth ASP.NET Core integration with improved error handling and token management`
- `17266bc`: `Add WorkloadGrantTests to validate workload authorization grant functionality`
- `36dea07`: `Merge branch 'main' of github.com:LumoAuth/sdk-csharp`
- `398ecaa`: `release: add release notes for LumoAuth .NET SDK v1.8.0 with new features and updates`

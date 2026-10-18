<div align="center">

# LumoAuth .NET SDK

**Authorization, agent identity and sign-in for .NET services, ASP.NET Core apps and AI agents.**

[![LumoAuth on NuGet](https://img.shields.io/nuget/v/LumoAuth.svg?label=LumoAuth)](https://www.nuget.org/packages/LumoAuth)
[![LumoAuth.AspNetCore on NuGet](https://img.shields.io/nuget/v/LumoAuth.AspNetCore.svg?label=LumoAuth.AspNetCore)](https://www.nuget.org/packages/LumoAuth.AspNetCore)
[![CI](https://github.com/lumoauth/sdk-csharp/actions/workflows/ci.yml/badge.svg)](https://github.com/lumoauth/sdk-csharp/actions/workflows/ci.yml)
[![.NET 8+](https://img.shields.io/badge/.NET-8.0%2B-512BD4.svg)](#compatibility)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](./LICENSE)

[Install](#install) · [Choose your path](#choose-your-path) · [Apps & services](#apps-and-services) · [AI agents](#ai-agents) · [ASP.NET Core](#aspnet-core) · [Docs](https://docs.lumoauth.dev/quickstarts/aspnetcore)

</div>

---

[LumoAuth](https://lumoauth.dev) is the authorization layer for humans *and* AI agents: RBAC, relationship-based (Zanzibar) and attribute-based (ABAC) checks, OAuth 2.1 / OIDC sign-in, agent identities with capabilities and budgets, human-in-the-loop approvals, Just-in-Time permissions, delegation chains and AAuth cryptographic identity with RFC 9421 request signing.

This SDK brings all of that to .NET the way .NET developers expect it: `async`/`await` with `CancellationToken` everywhere, records with `init` properties, `System.Text.Json`, `IOptions<T>` configuration, dependency injection, and an exception hierarchy you can `catch` by type. On ASP.NET Core, three lines in `Program.cs` give you authentication, `[RequirePermission]` and a health check.

```csharp
var lumo = LumoAuthClient.FromEnvironment();        // LUMOAUTH_URL, LUMOAUTH_ORG_ID, LUMOAUTH_API_KEY

if (await lumo.Permissions.CheckAsync("invoice.approve", CheckOptions.ForUser(userId)))
{
    await ApproveAsync(invoice);
}
```

## Why teams pick this SDK

- **Idiomatic .NET 8.** Every I/O call is a `Task` with a `CancellationToken`. Requests are records you build with object initializers; responses are immutable records that keep the complete server payload in `Raw`, so a new server field is never lost.
- **Agents are first-class.** `LumoAgent` owns its token and refreshes it for you. Approvals block until a human answers. JIT tasks are `IAsyncDisposable`, so `await using` is all the cleanup you need.
- **Cryptography that matches the other SDKs.** Ed25519 and RSA-PSS signing, JWK thumbprints and JWS verification reproduce the shared RFC 9421 conformance vector byte for byte.
- **ASP.NET Core that gets out of your way.** `AddLumoAuth(configuration)` registers the clients from `appsettings.json`; `AddLumoAuthBearer()` resolves LumoAuth tokens to a `ClaimsPrincipal`; `AddLumoAuthWebAppAuthentication()` signs browsers in through OpenID Connect; `[RequirePermission]`, `[RequireRelation]` and `[RequireAbac]` enforce decisions server-side; `ILumoAuthorization` runs checks as the current user; a health check reports the instance.
- **Same contract as every other LumoAuth SDK.** The [JS](../sdk-js), [Python](../sdk-python), [Go](../sdk-go), [PHP](../sdk-php) and [Java](../sdk-java) SDKs share the same [`sdk-contract`](../sdk-contract): identical namespaces, error codes, environment variables and signatures. Switching languages never means relearning the API.
- **Escape hatches, not dead ends.** Any endpoint the curated namespaces do not wrap is one `lumo.RequestAsync(...)` away, and the generated `LumoAuth.ApiClient` plugs into the same credentials.

## Install

Both packages are on NuGet.

```bash
dotnet add package LumoAuth                 # any .NET 8+ project
dotnet add package LumoAuth.AspNetCore      # ASP.NET Core apps: brings LumoAuth with it
```

| Package | Use it when |
|---|---|
| [`LumoAuth`](src/LumoAuth) | Any .NET 8+ code: services, workers, console apps, Azure Functions, MAUI back ends, AI agents. Depends on the BCL and `BouncyCastle.Cryptography` (for Ed25519). |
| [`LumoAuth.AspNetCore`](src/LumoAuth.AspNetCore) | ASP.NET Core 8+ apps and APIs. Dependency injection from configuration, authentication schemes, authorization attributes, health check. |

## Choose your path

| I am building… | Start with | Read |
|---|---|---|
| An ASP.NET Core API or web app | `AddLumoAuth`, `AddLumoAuthBearer`, `[RequirePermission]` | [ASP.NET Core](#aspnet-core) |
| A backend service that checks what users may do | `LumoAuthClient` | [Apps and services](#apps-and-services) |
| An AI agent that acts under its own identity | `LumoAgent` | [AI agents](#ai-agents) |
| An agent with a signing key, or an MCP server | `AAuthClient` / `AAuthVerifier` | [AAuth](#aauth-cryptographic-agent-identity) |
| A web app that signs users in without the OpenID Connect handler | `AuthorizationCodeFlow` | [Sign-in by hand](#sign-in-by-hand) |

### 60 seconds: an ASP.NET Core API

```json
// appsettings.json
{
  "LumoAuth": {
    "OrgId": "acme-corp",
    "ApiKey": "lmk_..."          // or the LUMOAUTH_API_KEY environment variable
  }
}
```

```csharp
// Program.cs
builder.Services.AddLumoAuth(builder.Configuration);
builder.Services.AddAuthentication(LumoAuthDefaults.BearerScheme).AddLumoAuthBearer();
builder.Services.AddAuthorization();

var app = builder.Build();
app.UseAuthentication();
app.UseAuthorization();

app.MapPost("/invoices/{id}/approve", (string id, InvoiceService invoices) => invoices.Approve(id))
   .RequirePermission("invoice.approve");          // 403 unless the caller holds the permission
```

Requests carrying a LumoAuth `Authorization: Bearer …` token arrive with a principal whose roles and capabilities are claims. Add `AddLumoAuthWebAppAuthentication` and browsers are sent to LumoAuth to sign in. Details in [ASP.NET Core](#aspnet-core).

### 60 seconds: an agent that asks before it acts

```csharp
var agent = LumoAgent.FromEnvironment();         // AGENT_CLIENT_ID, AGENT_CLIENT_SECRET

await agent.RequireCapabilityAsync("tool:send_email");   // throws if the agent was never granted it
await agent.CheckBudgetAsync();                           // throws when today's budget is spent

if (!await agent.IsAllowedAsync("send_email", new { to = "cfo@acme.com" }))
{
    return;                                      // policy said no; the decision is audited server-side
}

ApprovalResult ok = await agent.Approvals.RequireAsync(new ApprovalRequest   // blocks until a human taps approve or deny
{
    TaskId = "wire-7741",
    Reason = "Wire $4,500 to vendor INV-7741",
    OnBehalfOf = "ada@acme.com",
    Impact = ApprovalImpact.High,
});

await SendWireAsync(ok.Token);
```

---

## Apps and services

### Configure the client

```csharp
var lumo = new LumoAuthClient(new LumoAuthOptions
{
    BaseUrl = "https://app.lumoauth.dev",   // default; self-hosted instances set their own
    OrgId = "acme-corp",
    ApiKey = Environment.GetEnvironmentVariable("LUMOAUTH_API_KEY"),
    Timeout = TimeSpan.FromSeconds(10),
});
```

Every option falls back to an environment variable, so `LumoAuthClient.FromEnvironment()` is enough in a configured deployment, and `new LumoAuthClient(apiKey, orgId)` covers the common case.

| Option | Purpose |
|---|---|
| `ApiKey` | Service credential, sent as `X-API-Key`. The usual choice for backends. |
| `AccessToken` | A fixed bearer token, for example a user's token inside one request. |
| `TokenProvider` | Resolve a bearer token per request (`ct => ...`). A returned token always wins over the API key; the two are never sent together. |
| `HttpClient` | Bring your own `HttpClient` for proxies, custom TLS, resilience handlers or instrumentation. The SDK never disposes it. |
| `DefaultHeaders` | Headers added to every request, such as a tenant or trace header. |
| `UserAgent` | Replace the default `lumoauth-dotnet/<version>` user agent. |
| `SkipCertValidation` | Trust any certificate. Local development only. |
| `CredentialOptional` | Only unauthenticated endpoints will be called, so do not require a credential at construction. |

`LumoAuthClient` is immutable and thread-safe. Build one per credential and share it (a singleton in DI). `lumo.WithAccessToken(token)` derives a client that runs checks as a specific user over the same connection settings.

### Check permissions three ways

```csharp
// RBAC: does this user hold the permission?
bool canEdit = await lumo.Permissions.CheckAsync("document.edit", CheckOptions.ForUser(userId));
bool canPublish = await lumo.Permissions.CheckAllAsync(["document.edit", "document.publish"], CheckOptions.ForUser(userId));
PermissionCheck detail = await lumo.Permissions.CheckDetailedAsync("document.edit", CheckOptions.ForUser(userId));

// ReBAC (Zanzibar): is there a relationship between a subject and an object?
bool canView = await lumo.Zanzibar.IsViewerAsync("document:readme", "user:bob");
bool related = await lumo.Zanzibar.CheckAsync("folder:q4", "member", "group:finance#member");
ZanzibarUsersetNode tree = await lumo.Zanzibar.ExpandAsync("document:readme", "viewer");

// ABAC: does policy allow this action given attributes and context?
// ip / userAgent / requestMethod / requestPath describe the request LumoAuth received;
// forward the end user's values under "pep" (policies read pep.ip).
AbacDecision decision = await lumo.Abac.CheckAsync(new AbacCheck("document", "read", "doc-123") { Context = new { pep = new { ip = clientIp } } });
if (!decision.Allowed)
{
    logger.LogInformation("denied: {Reason} ({Policies})", decision.Reason, decision.MatchedPolicies);
}
```

Need more than one answer at a time? `CheckBulkAsync`, `CheckAnyAsync`, `CheckAllAsync` and `Abac.CheckBulkAsync` take lists and make a single round trip.

### Users and tokens

```csharp
UserInfo me = await lumo.Auth.UserInfoAsync(userAccessToken);
me.Sub; me.Email; me.Roles;                     // typed where the shape is stable
me.Claim("department")?.GetString();           // JsonElement? for anything else
me.Raw;                                         // every field the server sent

TokenResponse svc = await lumo.Auth.ClientCredentialsAsync(clientId, clientSecret, ["read:documents"]);
TokenResponse fresh = await lumo.Auth.RefreshTokenAsync(new RefreshTokenRequest(refreshToken, clientId, clientSecret));
await lumo.Auth.RevokeAsync(new RevokeRequest(token) { ClientId = clientId, ClientSecret = clientSecret });
```

### Handle errors

Every exception extends `LumoAuthException` and carries the same stable `Code` as the other SDKs. Catch the base class for "anything went wrong", or a subclass for a decision you want to make.

```
LumoAuthException
├── LumoAuthApiException                  any non-2xx: StatusCode, Body (JsonElement?), BodyField(name)
│   ├── LumoAuthAuthenticationException   401  bad or missing credential
│   ├── LumoAuthPermissionDeniedException 403  the caller may not do this
│   ├── LumoAuthNotFoundException         404
│   └── LumoAuthRateLimitException        429  RetryAfter is a TimeSpan?
├── LumoAuthValidationException           bad input, or a response the SDK cannot use (Issues)
├── LumoAuthConfigException               missing or invalid configuration
├── LumoAuthNetworkException              transport failure or timeout (InnerException is the HttpRequestException)
├── LumoAuthApprovalDeniedException       a human said no (Approval)
├── LumoAuthApprovalTimeoutException      nobody answered in time
└── LumoAuthBudgetExceededException       the agent's budget is spent (Budget)
```

```csharp
try
{
    await lumo.Permissions.CheckAsync("document.edit", CheckOptions.ForUser(userId), ct);
}
catch (LumoAuthRateLimitException e) when (e.RetryAfter is { } delay)
{
    scheduler.RetryIn(delay);
}
catch (LumoAuthApiException e)
{
    logger.LogWarning("LumoAuth returned {Status}: {Message}", e.StatusCode, e.Message);
}
```

Cancelling the `CancellationToken` you pass surfaces as the usual `OperationCanceledException`; a timeout the SDK imposed is a `LumoAuthNetworkException`.

### Reach any endpoint

The namespaces cover the everyday surface. Everything else is one call away, with the same credentials, base URL and error mapping.

```csharp
JsonElement? page = await lumo.RequestJsonAsync("GET", lumo.OrgPath("/admin/users?page=2"));
Invite? invite = await lumo.RequestAsync<Invite>("POST", lumo.OrgPath("/admin/invites"), new { email = "new@acme.com" });
using HttpResponseMessage raw = await lumo.RequestRawAsync("GET", "/orgs/acme-corp/api/v1/export");

// Prefer typed models for the whole REST API? Hand the generated client the same configuration.
var cfg = await lumo.ApiClientConfigAsync();
var apiConfig = new LumoAuth.ApiClient.Client.Configuration { BasePath = cfg.BasePath };
foreach (var (name, value) in cfg.DefaultHeaders) apiConfig.DefaultHeaders[name] = value;
var agents = new LumoAuth.ApiClient.Api.AgentsApi(cfg.HttpClient, apiConfig);
```

---

## AI agents

### `LumoAgent`: an identity that looks after itself

An agent authenticates with OAuth client credentials. `LumoAgent` fetches the token on first use, refreshes it a minute before it expires, and lets concurrent callers share a single refresh. You never see the token unless you ask for it.

```csharp
var agent = new LumoAgent(new LumoAgentOptions
{
    ClientId = Environment.GetEnvironmentVariable("AGENT_CLIENT_ID"),
    ClientSecret = Environment.GetEnvironmentVariable("AGENT_CLIENT_SECRET"),
    OrgId = "acme-corp",
    Scopes = ["agent:act", "read:documents"],
});

AgentIdentity who = await agent.IdentityAsync();                 // cached; IdentityAsync(refresh: true) refreshes
IReadOnlyList<string> caps = await agent.CapabilitiesAsync();
bool canSearch = await agent.HasCapabilityAsync("tool:search_web");

AgentAskResult verdict = await agent.AskAsync("delete_file", new { path = "/finance/q4.xlsx" });
verdict.Allowed; verdict.Reason; verdict.AuditId;

string bearer = await agent.GetAccessTokenAsync();                // for calls you make yourself
```

Guard rails read as statements of intent and throw the matching exception when they fail:

```csharp
await agent.RequireCapabilityAsync("tool:send_email");   // LumoAuthPermissionDeniedException
await agent.CheckBudgetAsync();                          // LumoAuthBudgetExceededException
```

### Human-in-the-loop approvals

Some actions should wait for a person. `RequireAsync` creates the approval, pushes it to the approver, polls until it is answered, and returns the result or throws.

```csharp
try
{
    ApprovalResult approval = await agent.Approvals.RequireAsync(new ApprovalRequest
    {
        TaskId = "wire-2026-10-08-001",
        Reason = "Wire $4,500 to vendor INV-7741",
        OnBehalfOf = "ada@acme.com",
        Impact = ApprovalImpact.High,
        Meta = new { amount = 4500, vendor = "INV-7741" },
    }, new WaitOptions(TimeSpan.FromSeconds(2), TimeSpan.FromMinutes(3)), ct);

    await WireAsync(approval.Token);              // the approval token authorises the side effect
}
catch (LumoAuthApprovalDeniedException e)
{
    Notify($"Ada declined: {e.Approval.Reason}");
}
catch (LumoAuthApprovalTimeoutException)
{
    Notify("No answer within 3 minutes; the wire was not sent.");
}
```

Prefer to poll yourself? `CreateAsync` returns immediately and `StatusAsync` / `WaitForAsync` pick the approval up by token later, even from a different process.

### Just-in-Time permissions

A JIT task scopes permissions to one unit of work. Closing the task revokes every token issued under it, so `JitContext` is `IAsyncDisposable` and an `await using` block is the whole lifecycle.

```csharp
await using var jit = new JitContext(agent);
await jit.CreateTaskAsync(CreateTaskRequest.Named("Analyse the Q4 report").OnBehalfOfUser("ada@acme.com"));

JitRequest grant = await jit.RequestPermissionAsync(
    new { type = "file_access", actions = new[] { "read" }, identifier = "report_q4.pdf" },
    new JitContext.RequestOptions { Justification = "The user asked for a Q4 summary", Ttl = 300 });

if (grant.IsApproved)
{
    string token = await jit.TokenAsync(grant.RequestId);
    using HttpResponseMessage file = await jit.CallAsync(token, "GET", "https://files.acme.com/report_q4.pdf");
}
```

`CallWithEscalationAsync` goes one step further: it makes the call, and if the resource answers 403 with an `Insufficient-Authorization-Details` challenge, it requests exactly those permissions, waits for the decision and retries.

### Delegation: act on behalf of a user

Chain of agency over RFC 8693 token exchange. The user consents once; the agent then holds a token that says who it is *and* who it acts for, and can hand a narrower token to a sub-agent.

The lower-level `lumo.Auth.TokenExchangeAsync(new TokenExchangeRequest(...))` declares what it exchanges through `SubjectTokenType` / `ActorTokenType`: `AuthResource.TokenTypeAccessToken` (the default), `TokenTypeJwt` (an at+jwt access token or an external workload JWT), `TokenTypeIdToken` (an OpenID Connect ID token) or `TokenTypeRefreshToken` (not accepted as the subject when an agent acts on a user's behalf). The server refuses a token that does not match its declared type. `Resource` (or `lumo.Delegation.ExchangeForResourceAsync(...)`) sets the RFC 8707 resource indicator, an https URL that becomes the token's `aud`; without it an on-behalf-of token is bound to the agent's own id, and LumoAuth does not bind `aud` from `Audience`.

```csharp
var chain = new DelegationChain(agent, "https://agent.example.com/callback");

string consentUrl = chain.ConsentUrl("session-1", ["read:documents"]);
// … send the user there; your callback receives ?code=… …
await chain.HandleConsentCallbackAsync("session-1", code);

JsonElement? docs = await chain.RequestJsonAsync("session-1", "GET", "/orgs/acme-corp/api/v1/documents");
string childToken = await chain.DelegateToSubAgentAsync("session-1", summariserToken, ["read:documents"]);
IReadOnlyList<string> actors = DelegationChain.ActorChain(childToken);   // ["agent:summariser", "agent:assistant"]

await chain.RevokeAsync("session-1");
```

### Calling MCP servers

```csharp
string token = await agent.McpTokenAsync("server_123");                      // audience-scoped to that MCP server
McpToken detail = await agent.Mcp.TokenDetailedAsync("server_123", await agent.GetAccessTokenAsync());
```

### AAuth: cryptographic agent identity

AAuth gives an agent a key pair instead of a shared secret. Every request is signed (RFC 9421), tokens are bound to the key (proof of possession), and anyone can discover the agent's public key from its identifier.

```csharp
Keypair keypair = AAuthKeys.GenerateKeypair("key-1");
// publish keypair.Jwks at https://my-agent.example.com/.well-known/jwks.json
// keep keypair.PrivateKeyPem in your secret store

using var client = new AAuthClient(new AAuthClientOptions
{
    AgentIdentifier = "https://my-agent.example.com",
    PrivateKeyPem = Environment.GetEnvironmentVariable("AGENT_PRIVATE_KEY"),
    OrgId = "acme-corp",
});

AAuthTokenResponse grant = await client.RequestAuthTokenAsync(resourceToken, "read write", agentToken);
if (grant.AuthorizationRequired)
{
    Redirect(grant.AuthorizationUri!);                              // a human consents in the browser
    grant = await client.ExchangeCodeAsync(code, redirectUri, agentToken);
}

using HttpResponseMessage res = await client.SignedRequestAsync("POST", "https://api.example.com/v1/items", grant.AuthToken!, body);
```

Signing lower-level requests yourself? `client.SignRequest(method, url, options)` returns the `Signature`, `Signature-Input` and `Content-Digest` headers to attach. Keys from a store or HSM plug in through `AAuthPrivateKey.FromRsa(rsa)`.

### Verifying AAuth tokens on a resource server

The other side of the handshake: an API or MCP server that accepts agent tokens. Verification is local against the issuer's JWKS, which `JwksCache` fetches once and refreshes on key rotation.

```csharp
var keys = new JwksCache("https://app.lumoauth.dev/orgs/acme-corp/api/v1");

AAuthClaims claims = await AAuthVerifier.VerifyAuthTokenAsync(bearer, await keys.VerifyOptionsAsync("https://api.example.com"));
claims.VerifyProofOfPossession(new IncomingRequest(method, uri, headers, body));   // signed by the key the token is bound to

if (!claims.HasScope("write"))
{
    return Results.Forbid();
}
```

On ASP.NET Core, `await Request.ToIncomingRequestAsync()` builds the `IncomingRequest` from the current `HttpRequest`.

---

## Sign-in by hand

A framework-neutral authorization-code flow with PKCE, for apps that do not use the ASP.NET Core OpenID Connect handler: minimal APIs with their own session store, Blazor Server, desktop apps with a loopback listener. Store `PendingLogin` between the two steps; store `SignedIn` once the user is back.

```csharp
var flow = new AuthorizationCodeFlow(lumo, clientId, "https://app.example.com/callback")
{
    ClientSecret = clientSecret,             // omit for public clients
    Scope = "openid profile email",
};

// GET /login
AuthorizationCodeFlow.PendingLogin pending = flow.Start(returnTo);
session.Set("login", pending);
return Results.Redirect(pending.AuthorizationUrl);

// GET /callback?code=…&state=…
AuthorizationCodeFlow.SignedIn user = await flow.CompleteAsync(session.Get<PendingLogin>("login"), QueryAsDictionary(Request.Query));
session.Set("user", user);
return Results.Redirect(AuthorizationCodeFlow.SanitizeReturnTo(pending.ReturnTo, "/"));

// later
user.User.Email;
LumoAuthClient asUser = flow.ClientFor(user);      // calls LumoAuth with the user's own token
if (await flow.RefreshAsync(user) is { } renewed) session.Set("user", renewed);
```

---

## ASP.NET Core

`LumoAuth.AspNetCore` turns the SDK into services and plugs it into ASP.NET Core authentication and authorization. It targets .NET 8 and works with any ASP.NET Core 8+ app: controllers, minimal APIs, Razor Pages and Blazor Server.

### Configure

```json
{
  "LumoAuth": {
    "BaseUrl": "https://app.lumoauth.dev",       // or LUMOAUTH_URL
    "OrgId": "acme-corp",                         // or LUMOAUTH_ORG_ID
    "ApiKey": "lmk_...",                          // or LUMOAUTH_API_KEY
    "Timeout": "00:00:10",

    "Login": {                                    // browser sign-in (AddLumoAuthWebAppAuthentication)
      "ClientId": "lumo_abc123",
      "ClientSecret": "...",                      // omit for a public client (PKCE only)
      "Scopes": ["openid", "profile", "email"],
      "CallbackPath": "/signin-lumoauth"
    },

    "Agent": {                                    // LumoAgent singleton
      "ClientId": "...",                          // or AGENT_CLIENT_ID
      "ClientSecret": "..."                       // or AGENT_CLIENT_SECRET
    },

    "AAuth": {                                    // AAuthClient singleton
      "AgentIdentifier": "https://my-agent.example.com",
      "PrivateKeyPem": "-----BEGIN PRIVATE KEY-----\n..."
    }
  }
}
```

```csharp
builder.Services.AddLumoAuth(builder.Configuration);
```

Every setting also works in code (`AddLumoAuth(o => { ... }).AddAgent(o => { ... })`), and the same `LUMOAUTH_*` / `AGENT_*` environment variables fill in whatever the configuration leaves out, so one `.env` serves a polyglot stack.

### What you get

| Feature | Provided by | Switches on when |
|---|---|---|
| `LumoAuthClient` singleton | `AddLumoAuth` | always |
| `LumoAgent` singleton | `AddLumoAuth` / `.AddAgent()` | `LumoAuth:Agent:ClientId` or `AGENT_CLIENT_ID` is set |
| `AAuthClient` singleton | `AddLumoAuth` / `.AddAAuthClient()` | `LumoAuth:AAuth:AgentIdentifier` is set |
| `ILumoAuthorization` (scoped) | `AddLumoAuth` | always |
| `[RequirePermission]`, `[RequireRelation]`, `[RequireAbac]`, `.RequirePermission(...)` on endpoints | `AddLumoAuth` | always (the policy provider wraps the default one) |
| Bearer tokens resolved to a principal | `AddAuthentication().AddLumoAuthBearer()` | you add it |
| OpenID Connect sign-in with a cookie session | `AddLumoAuthWebAppAuthentication()` | you add it and set `LumoAuth:Login:ClientId` |
| `/health` entry | `AddHealthChecks().AddLumoAuth()` | you add it |

The SDK's requests go through the named `HttpClient` `LumoAuth`, so `services.AddHttpClient(LumoAuthDefaults.HttpClientName).AddStandardResilienceHandler()` adds retries and circuit breaking without touching the SDK.

### Protect an API with bearer tokens

```csharp
builder.Services.AddAuthentication(LumoAuthDefaults.BearerScheme).AddLumoAuthBearer();
builder.Services.AddAuthorization();
```

Requests with a LumoAuth access token get an authenticated principal whose name is the subject and whose claims are `roles` (one per role), `capability` (one per agent capability) and every other UserInfo claim under its own name, so plain ASP.NET Core authorization works unchanged:

```csharp
app.MapGet("/admin", () => "…").RequireAuthorization(new AuthorizeAttribute { Roles = "admin" });
app.MapGet("/tools/search", () => "…").RequireAuthorization(p => p.RequireClaim(LumoAuthDefaults.CapabilityClaimType, "tool:search_web"));

app.MapGet("/api/me", (ClaimsPrincipal user) => new { sub = user.GetLumoAuthSubject(), agent = user.IsLumoAgent(), caps = user.GetCapabilities() })
   .RequireAuthorization();
```

Set `o.PermissionsAsClaims = true` in `AddLumoAuthBearer(o => …)` to also issue a `permission` claim per granted permission (one extra request per token).

### Sign users in with LumoAuth

```csharp
builder.Services.AddLumoAuth(builder.Configuration);
builder.Services.AddLumoAuthWebAppAuthentication(builder.Configuration);   // reads LumoAuth:Login
```

That registers a cookie session as the default scheme and LumoAuth as the OpenID Connect challenge (authorization code + PKCE, discovery from your organization's issuer, tokens saved for later checks). Register `https://your-app/signin-lumoauth` as a redirect URI on the OAuth client. An unauthenticated request to an `[Authorize]` endpoint redirects to LumoAuth; `HttpContext.SignOutAsync()` ends both the cookie and the LumoAuth session.

Already have `AddAuthentication` and a cookie scheme? Use the lower-level `.AddLumoAuthOpenIdConnect()` on the `AuthenticationBuilder` instead.

### Authorize endpoints and controllers

All three styles are backed by live LumoAuth checks. Checks run under the caller's own token when the authentication scheme saved one (both LumoAuth schemes do), otherwise with the API key on behalf of the signed-in principal.

```csharp
[RequirePermission("document.edit")]                                      // RBAC, one permission
public IActionResult Edit(string id) { … }

[RequirePermission("document.edit", "document.publish", Mode = RequirementMode.Any)]
public IActionResult Publish(string id) { … }

[RequireRelation("editor", "document:{id}")]                              // Zanzibar relation; {id} comes from the route
public IActionResult Rename(string id, string title) { … }

[RequireAbac("document", "delete", "{id}")]                               // ABAC decision
public IActionResult Delete(string id) { … }

// Minimal APIs
app.MapGet("/documents/{id}", GetDocument).RequireRelation("viewer", "document:{id}");

// Named policies, for [Authorize(Policy = "CanPublish")]
builder.Services.AddAuthorization(o => o.AddLumoAuthPermissionPolicy("CanPublish", RequirementMode.Any, "document.publish", "document.admin"));
```

A missing permission is a 403; no signed-in principal is a 401; a LumoAuth outage denies (403) and logs a warning rather than failing the request with a 500.

For decisions inside handlers, inject `ILumoAuthorization`:

```csharp
app.MapDelete("/documents/{id}", async (string id, ILumoAuthorization authz) =>
    await authz.IsOwnerAsync($"document:{id}") ? Results.NoContent() : Results.Forbid());
```

It exposes `CanAsync`, `CanAllAsync`, `CanAnyAsync`, `HasRelationAsync`, `IsViewerAsync`, `IsEditorAsync`, `IsOwnerAsync`, `AbacAsync` and `GetPrincipalAsync` (the resolved name plus a `LumoAuthClient` credentialed as that user).

### Verify AAuth tokens in an endpoint

```csharp
app.MapPost("/v1/items", async (HttpRequest request, JwksCache keys) =>
{
    var claims = await AAuthVerifier.VerifyAuthTokenAsync(request.GetBearerToken()!, await keys.VerifyOptionsAsync("https://api.example.com"));
    claims.VerifyProofOfPossession(await request.ToIncomingRequestAsync());
    …
});
```

### Health

```csharp
builder.Services.AddHealthChecks().AddLumoAuth();
app.MapHealthChecks("/health");
```

The `lumoauth` entry reports whether the configured instance answers, and surfaces maintenance or authentication problems with their error code in the health report data.

---

## Configuration reference

| Environment variable | Configuration key | Meaning | Default |
|---|---|---|---|
| `LUMOAUTH_URL` | `LumoAuth:BaseUrl` | LumoAuth instance URL | `https://app.lumoauth.dev` |
| `LUMOAUTH_ORG_ID` | `LumoAuth:OrgId` | Organization slug | required for org-scoped calls |
| `LUMOAUTH_API_KEY` | `LumoAuth:ApiKey` | API key for `LumoAuthClient`, sent as `X-API-Key` | none |
| `AGENT_CLIENT_ID` | `LumoAuth:Agent:ClientId` | Agent OAuth client ID | required for `LumoAgent` |
| `AGENT_CLIENT_SECRET` | `LumoAuth:Agent:ClientSecret` | Agent OAuth client secret | required for `LumoAgent` |

The same variables configure every LumoAuth SDK.

## Compatibility

| | Supported |
|---|---|
| .NET | 8.0 and newer (built against .NET 8 LTS; consumable from .NET 8, 9 and 10 apps) |
| ASP.NET Core | 8.0 and newer |
| LumoAuth server API | 1.0.0 and newer |
| Runtime dependencies | `LumoAuth`: `BouncyCastle.Cryptography` (Ed25519 only; RSA and EC use the BCL). `LumoAuth.AspNetCore`: the ASP.NET Core shared framework and `Microsoft.AspNetCore.Authentication.OpenIdConnect`. |
| Serialization | `System.Text.Json`; no Newtonsoft dependency |

## Design notes

A few choices worth knowing before you build on the SDK.

- **Records everywhere.** Request parameters are records with `required`/`init` members (`new AbacCheck("document", "read", "doc-1") { Context = … }`). Responses are records; the open-ended ones implement `IRawPayload<T>` and keep every field the server sent in `Raw`, so a new server field is never lost. Null collections from the server read as empty, so model properties never need a null check.
- **Async only.** Every network call returns a `Task` and accepts a `CancellationToken`; there are no sync wrappers to deadlock on. Authorization failures are not exceptional control flow in most apps, so boolean helpers (`CheckAsync`, `IsAllowedAsync`, `HasCapabilityAsync`) answer yes or no, and `Require…` helpers throw.
- **No hidden globals.** Clients are explicit objects. Build them once, register them as singletons, share them across requests.
- **Credentials never collide.** A bearer token and an API key are never sent on the same request. Token endpoints are called without either.
- **Generated routes.** `Routes.cs` is generated from the shared contract and checked in CI, so the SDK cannot drift from the server's API without the build noticing.
- **Your `HttpClient` is yours.** Supply one and the SDK never disposes it; supply none and the SDK creates a `SocketsHttpHandler` with pooled-connection rotation, the recommended pattern for long-lived clients.

## Development

.NET 8 SDK:

```bash
dotnet test                                                 # unit + conformance tests (the contract tests skip when ../sdk-contract is absent)
python3 ../sdk-contract/scripts/gen-csharp-routes.py        # regenerate src/LumoAuth/Routes.cs
python3 ../sdk-contract/scripts/parity-report.py            # the cross-SDK release gate
dotnet pack LumoAuth.sln -c Release -o out/                 # LumoAuth.<version>.nupkg + LumoAuth.AspNetCore.<version>.nupkg (+ .snupkg)
```

No .NET on the machine? Every command runs unchanged in `mcr.microsoft.com/dotnet/sdk:8.0` with the repository mounted.

Releases follow [`playbooks/sdk-publish-nuget.md`](../playbooks/sdk-publish-nuget.md). Changes are tracked in [CHANGELOG.md](CHANGELOG.md).

## Repository layout

```
sdk-csharp/
├── LumoAuth.sln
├── Directory.Build.props             # version, target framework, package metadata shared by every project
├── src/
│   ├── LumoAuth/                     # the SDK: client, namespaces, agent, JIT, delegation, AAuth, web flow
│   └── LumoAuth.AspNetCore/          # DI, authentication schemes, authorization attributes, health check
└── tests/
    ├── LumoAuth.Tests/               # xunit; FakeServer stands in for LumoAuth, contract tests read ../sdk-contract
    └── LumoAuth.AspNetCore.Tests/    # TestServer integration tests
```

## Resources

- [ASP.NET Core quickstart](https://docs.lumoauth.dev/quickstarts/aspnetcore) and the [SDK overview](https://docs.lumoauth.dev/developer/sdks)
- [AI agent + MCP in five minutes](https://docs.lumoauth.dev/quickstarts/ai-agent-mcp-5min) and [Agent security](https://docs.lumoauth.dev/quickstarts/ai-agent-security)
- [`sdk-contract`](../sdk-contract): the routes, errors, features and signing vectors every SDK is built from
- Sibling SDKs: [JS/TS](../sdk-js), [Python](../sdk-python), [Go](../sdk-go), [PHP](../sdk-php), [Java](../sdk-java)

## License

[MIT](LICENSE).

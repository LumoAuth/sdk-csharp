<div align="center">

# LumoAuth .NET SDK

**Authorization, agent identity and sign-in for .NET services, ASP.NET Core apps and AI agents.**

[![LumoAuth on NuGet](https://img.shields.io/nuget/v/LumoAuth.svg?label=LumoAuth)](https://www.nuget.org/packages/LumoAuth)
[![LumoAuth.AspNetCore on NuGet](https://img.shields.io/nuget/v/LumoAuth.AspNetCore.svg?label=LumoAuth.AspNetCore)](https://www.nuget.org/packages/LumoAuth.AspNetCore)
[![CI](https://github.com/lumoauth/sdk-csharp/actions/workflows/ci.yml/badge.svg)](https://github.com/lumoauth/sdk-csharp/actions/workflows/ci.yml)
[![.NET 8+](https://img.shields.io/badge/.NET-8.0%2B-512BD4.svg)](#versioning-and-compatibility)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](./LICENSE)

</div>

---

[LumoAuth](https://lumoauth.dev) answers the question "may this user or this agent do this?" for your application. This SDK lets .NET code ask that question and act on the answer. It covers three kinds of work:

- **Authorization checks.** Role-based (RBAC), relationship-based (Zanzibar) and attribute-based (ABAC) decisions.
- **Sign-in.** OAuth 2.1 and OpenID Connect for web apps, APIs and desktop apps.
- **AI agents.** Agent identities with capabilities and budgets, human approvals, Just-in-Time (JIT) permissions, delegation, MCP tokens, MCP tool checks and AAuth request signing. Your own API can also verify the requests that personal agents send it.

Every call is `async` and accepts a `CancellationToken`. Requests and responses are records, JSON goes through `System.Text.Json`, and every failure is an exception that you can catch by type. The `LumoAuth.AspNetCore` package adds dependency injection, authentication schemes, authorization attributes and a health check.

## Contents

- [Requirements](#requirements)
- [Install](#install)
- [Quick start](#quick-start)
- [Core concepts](#core-concepts)
- [Configuration](#configuration)
- [Guides](#guides)
  - [Check permissions](#check-permissions)
  - [Check relationships (Zanzibar)](#check-relationships-zanzibar)
  - [Check attribute-based policies (ABAC)](#check-attribute-based-policies-abac)
  - [Sign users in](#sign-users-in)
  - [Use LumoAuth in ASP.NET Core](#use-lumoauth-in-aspnet-core)
  - [Build an AI agent](#build-an-ai-agent)
  - [Ask a human for approval](#ask-a-human-for-approval)
  - [Request Just-in-Time permissions](#request-just-in-time-permissions)
  - [Act on behalf of a user](#act-on-behalf-of-a-user)
  - [Get tokens for MCP servers](#get-tokens-for-mcp-servers)
  - [Authorize MCP tool calls](#authorize-mcp-tool-calls)
  - [Verify requests from personal agents](#verify-requests-from-personal-agents)
  - [Give an agent a signing key (AAuth)](#give-an-agent-a-signing-key-aauth)
  - [Verify AAuth tokens on a resource server](#verify-aauth-tokens-on-a-resource-server)
  - [Call any other endpoint](#call-any-other-endpoint)
- [Errors](#errors)
- [API reference](#api-reference)
- [Troubleshooting](#troubleshooting)
- [Versioning and compatibility](#versioning-and-compatibility)
- [Development](#development)
- [Licence](#licence)

## Requirements

| | Supported |
|---|---|
| .NET | 8.0 and newer. The packages target .NET 8 LTS, and apps on .NET 8, 9 and 10 can use them. |
| ASP.NET Core | 8.0 and newer, for `LumoAuth.AspNetCore` |
| LumoAuth server API | 1.0.0 and newer |
| Runtime dependencies | `LumoAuth` depends on `BouncyCastle.Cryptography`, which is used for Ed25519 only. RSA and EC keys use the base class library. `LumoAuth.AspNetCore` depends on the ASP.NET Core shared framework and `Microsoft.AspNetCore.Authentication.OpenIdConnect`. |
| JSON | `System.Text.Json`. There is no Newtonsoft dependency. |

## Install

Both packages are on NuGet.

```bash
dotnet add package LumoAuth                 # any .NET 8+ project
dotnet add package LumoAuth.AspNetCore      # ASP.NET Core apps; it brings LumoAuth with it
```

| Package | Use it for |
|---|---|
| [`LumoAuth`](src/LumoAuth) | Any .NET 8+ code: services, workers, console apps, Azure Functions, MAUI back ends and AI agents. |
| [`LumoAuth.AspNetCore`](src/LumoAuth.AspNetCore) | ASP.NET Core 8+ apps and APIs. It adds dependency injection from configuration, authentication schemes, authorization attributes and a health check. |

## Quick start

### Check a permission from a backend service

Set three environment variables:

```bash
export LUMOAUTH_URL=https://app.lumoauth.dev     # the default; the EU region is https://eu.app.lumoauth.dev
export LUMOAUTH_ORG_ID=acme-corp                  # your organization's slug
export LUMOAUTH_API_KEY=lmk_...                   # an organization API key
```

Then ask whether the key's owner holds a permission:

```csharp
using LumoAuth;

using var lumo = LumoAuthClient.FromEnvironment();

if (await lumo.Permissions.CheckAsync("invoice.approve"))
{
    Console.WriteLine("Allowed");
}
```

To ask about a different user, pass `CheckOptions.ForUser(userId)`. The API key then needs the `authz:check` scope (see [Core concepts](#core-concepts)).

### Run an agent that asks before it acts

```bash
export LUMOAUTH_ORG_ID=acme-corp
export AGENT_CLIENT_ID=...
export AGENT_CLIENT_SECRET=...
```

```csharp
using LumoAuth;
using LumoAuth.Models;

using var agent = LumoAgent.FromEnvironment();

await agent.RequireCapabilityAsync("email:send");         // throws if the agent was never granted it
await agent.CheckBudgetAsync();                            // throws when today's budget is spent

if (!await agent.IsAllowedAsync("email:send", new { to = "cfo@acme.com" }))
{
    return;                                                // policy said no; LumoAuth recorded the decision
}

ApprovalResult ok = await agent.Approvals.RequireAsync(new ApprovalRequest
{
    TaskId = "wire-7741",
    Reason = "Wire $4,500 to vendor INV-7741",
    OnBehalfOf = "ada@acme.com",
    Impact = ApprovalImpact.High,
});                                                        // waits until Ada approves or denies

await SendWireAsync(ok.Token);
```

### Protect an ASP.NET Core API

```json
// appsettings.json
{
  "LumoAuth": {
    "OrgId": "acme-corp",
    "ApiKey": "lmk_..."
  }
}
```

```csharp
// Program.cs
using LumoAuth.AspNetCore;
using LumoAuth.AspNetCore.Authentication;
using LumoAuth.AspNetCore.Authorization;

builder.Services.AddLumoAuth(builder.Configuration);
builder.Services.AddAuthentication(LumoAuthDefaults.BearerScheme).AddLumoAuthBearer();
builder.Services.AddAuthorization();

var app = builder.Build();
app.UseAuthentication();
app.UseAuthorization();

app.MapPost("/invoices/{id}/approve", (string id) => Results.Ok())
   .RequirePermission("invoice.approve");                  // 403 unless the caller holds the permission

app.Run();
```

## Core concepts

### Organization and base URL

Every LumoAuth customer has an **organization**, identified by a short slug such as `acme-corp`. Most API paths start with `/orgs/{orgId}/api/v1/`, so the SDK needs the slug for most calls. Set it with `OrgId` or `LUMOAUTH_ORG_ID`.

The **base URL** is the LumoAuth region that hosts your organization. The default is `https://app.lumoauth.dev`. Organizations in the EU region use `https://eu.app.lumoauth.dev`.

### Use a custom domain

An organization can serve LumoAuth on its own domain, for example `https://auth.acme.com`. Set `CustomDomain` or `LUMOAUTH_CUSTOM_DOMAIN`, and the SDK sends every request to that domain:

```csharp
using LumoAuth;
using LumoAuth.Models;

using var lumo = new LumoAuthClient(new LumoAuthOptions
{
    CustomDomain = "auth.acme.com",
    ApiKey = Environment.GetEnvironmentVariable("LUMOAUTH_API_KEY"),
});

bool canEdit = await lumo.Permissions.CheckAsync("document.edit", CheckOptions.ForUser(userId));
// POST https://auth.acme.com/api/v1/authz/check

string signIn = lumo.Auth.AuthorizationUrl(new AuthorizationUrlRequest(clientId, "https://app.acme.com/callback"));
// https://auth.acme.com/api/v1/oauth/authorize?...

Console.WriteLine(lumo.Issuer);   // https://auth.acme.com
```

On a custom domain these rules apply:

- **The organization ID is not needed.** The domain already names the organization. If you set `OrgId` too, the SDK never puts it in a path.
- **Paths have no `/orgs/...` segment.** `/orgs/acme-corp/api/v1/oauth/token` becomes `/api/v1/oauth/token`. A path without that segment, such as `/api/v1/authz/check`, stays the same.
- **The issuer is the bare domain.** `lumo.Issuer` returns `https://auth.acme.com`. OAuth and OpenID Connect tokens from the domain carry that issuer. The OpenID Connect sign-in of `LumoAuth.AspNetCore` accepts exactly that issuer and not the platform form.
- **The custom domain wins over the base URL.** The SDK does not use `BaseUrl` or `LUMOAUTH_URL` for any request.
- **AAuth keeps its issuer.** AAuth requests go to the custom domain like every other request. The AAuth issuer is the exception: it keeps the platform form, such as `https://app.lumoauth.dev/orgs/acme-corp/api/v1`, and is never the bare domain. `AAuthClient.GetIssuerAsync()` reads it from the domain. See [Verify AAuth tokens on a resource server](#verify-aauth-tokens-on-a-resource-server).

The value is a host name or an `https://` origin. The SDK normalizes it to `https://<host>[:port]` in lower case. Plain `http://` works only for `localhost`, `127.0.0.1` and `[::1]`. A value with a path, a query, a fragment or credentials throws `LumoAuthConfigException` when you create the client.

`LumoAgentOptions` and `AAuthClientOptions` have the same option. In ASP.NET Core, set `LumoAuth:CustomDomain`. The bearer scheme, the OpenID Connect sign-in, the authorization checks, the health check and the routes for personal agents then all use the domain:

```json
{
  "LumoAuth": {
    "CustomDomain": "auth.acme.com",
    "ApiKey": "lmk_..."
  }
}
```

The generated OpenAPI client (`LumoAuth.ApiClient`) is the exception. It builds every path with `/orgs/{orgId}`, and a custom domain answers 404 on those paths. Use it with the platform URL and the organization ID.

### Credentials

LumoAuth accepts three kinds of credential. Each one is allowed on a different set of endpoints.

| Credential | How the SDK sends it | Where the server accepts it |
|---|---|---|
| **Organization API key** (`lmk_…`) | `X-API-Key` header. Set `ApiKey`. | The admin API, client registration and the authorization check family: permission checks and Zanzibar check and expand. It is **not** accepted on the ABAC, agent or JIT routes. |
| **User access token** | `Authorization: Bearer`. Set `AccessToken` or `TokenProvider`, or call `WithAccessToken(token)`. | Every route that acts for the signed-in user. Some routes also need an OAuth scope (see the next section). |
| **Agent credential** (client-credentials token or `agk_…` key) | `Authorization: Bearer`. `LumoAgent` fetches and refreshes the token for you. | The agent, approval and JIT routes, and the permission checks. The agent's capabilities determine what it may do. |

The SDK never sends an API key and a bearer token on the same request. When both are configured, the bearer token wins. Calls to the token endpoint carry neither, because the OAuth grant authenticates in the request body.

The Personal Agent Protocol calls (`lumo.Poppy`) use a fourth credential: the client ID and secret of a confidential application, sent with HTTP Basic. Set `ClientId` and `ClientSecret`. These calls carry neither the API key nor a bearer token. See [Verify requests from personal agents](#verify-requests-from-personal-agents).

### Scopes

Some routes need an OAuth scope when you call them with a **user access token**. Request the scope during sign-in, and allow it on the OAuth client in the LumoAuth portal.

| Call | Scope that a user access token needs |
|---|---|
| `Permissions.ListAsync`, `Permissions.ListSlugsAsync` | `authz:read` |
| `Abac.CheckAsync`, `Abac.CheckBulkAsync`, `Abac.IsAllowedAsync`, `Abac.MyAttributesAsync`, `Abac.ResourceAttributesAsync`, `Abac.AttributeDefinitionsAsync` | `abac:read` |
| `Abac.SetUserAttributeAsync`, `Abac.SetResourceAttributeAsync` | `abac:write` |
| `Jit.PendingAsync` (human review of JIT requests) | `jit:approve` |
| `Agents.RegisterAsync` | `admin:agents:write`. Only a user access token works here; an organization API key gets 401. |
| Permission checks, Zanzibar check and expand, `Agents.AskAsync`, `Agents.MeAsync`, `Auth.UserInfoAsync` | none |

Some more rules apply:

- The blanket `admin` scope satisfies every row in the table.
- A check about another subject, such as `CheckOptions.ForUser(userId)` or a Zanzibar subject other than the caller, needs the `authz:check` scope. That scope works on a user token or an API key.
- Organization API keys can never hold the user scopes in the table.
- Agent credentials use the agent's capabilities instead of scopes.
- `Agents.MeAsync` returns an empty `Capabilities` list to a user token that lacks `authz:read`.

A missing scope makes the server answer 403. The SDK throws `LumoAuthPermissionDeniedException`, and its `RequiredScopes` property lists the scopes that the server named. See [Errors](#errors).

## Configuration

### `LumoAuthClient` options

```csharp
using var lumo = new LumoAuthClient(new LumoAuthOptions
{
    BaseUrl = "https://app.lumoauth.dev",
    OrgId = "acme-corp",
    ApiKey = Environment.GetEnvironmentVariable("LUMOAUTH_API_KEY"),
    Timeout = TimeSpan.FromSeconds(10),
});
```

| Option | What it does | Default |
|---|---|---|
| `BaseUrl` | The LumoAuth region URL. | `LUMOAUTH_URL`, then `https://app.lumoauth.dev` |
| `OrgId` | The organization slug. Not needed with `CustomDomain`. | `LUMOAUTH_ORG_ID` |
| `CustomDomain` | The organization's own domain, such as `auth.acme.com`. When it is set, every request goes there, no path has an `/orgs/...` segment, and `BaseUrl` is not used. See [Use a custom domain](#use-a-custom-domain). | `LUMOAUTH_CUSTOM_DOMAIN` |
| `ApiKey` | An organization API key, sent as `X-API-Key`. | `LUMOAUTH_API_KEY` |
| `AccessToken` | A fixed bearer token, for example a user's token for the length of one request. | none |
| `TokenProvider` | A delegate (`ct => ...`) that returns a bearer token for each request. A non-empty token wins over the API key. | none |
| `ClientId`, `ClientSecret` | The client ID and secret of a confidential application. Only the `lumo.Poppy` calls use them. The application's allowed scopes must include `poppy:verify`. | none |
| `Timeout` | The timeout for each request. | 30 seconds |
| `HttpClient` | Your own `HttpClient`, for proxies, custom TLS, resilience handlers or instrumentation. The SDK never disposes it. | an internal client with pooled connections |
| `DefaultHeaders` | Headers that are added to every request, such as a trace header. | none |
| `UserAgent` | Replaces the default `lumoauth-dotnet/<version>` user agent. | |
| `SkipCertValidation` | Trusts any TLS certificate. Use it for local development only. | `false` |
| `CredentialOptional` | Lets you build a client without a credential, when you only call endpoints that need none. | `false` |

The constructor throws `LumoAuthConfigException` when no credential is configured and `CredentialOptional` is false. A `ClientId` with a `ClientSecret` counts as a credential. Two shortcuts cover the common cases: `LumoAuthClient.FromEnvironment()` and `new LumoAuthClient(apiKey, orgId)`.

A `LumoAuthClient` is immutable and safe to share between threads. Build one for each credential and register it as a singleton. `lumo.WithAccessToken(token)` returns a client that has the same connection settings and the given user token.

### `LumoAgent` options

| Option | What it does | Default |
|---|---|---|
| `ClientId`, `ClientSecret` | The agent's OAuth client credentials. Both are required. | `AGENT_CLIENT_ID`, `AGENT_CLIENT_SECRET` |
| `OrgId`, `BaseUrl`, `CustomDomain` | The same as for `LumoAuthClient`. | `LUMOAUTH_ORG_ID`, `LUMOAUTH_URL`, `LUMOAUTH_CUSTOM_DOMAIN` |
| `Scopes` | The scopes to request in the client-credentials grant. Leave it empty to get the agent's registered defaults. | empty |
| `RedirectUri` | The callback URL that `DelegationChain` uses for user consent. | none |
| `Timeout`, `HttpClient`, `SkipCertValidation`, `UserAgent` | The same as for `LumoAuthClient`. | |

### Environment variables

| Variable | ASP.NET Core configuration key | Meaning | Default |
|---|---|---|---|
| `LUMOAUTH_URL` | `LumoAuth:BaseUrl` | LumoAuth region URL | `https://app.lumoauth.dev` |
| `LUMOAUTH_ORG_ID` | `LumoAuth:OrgId` | Organization slug | required for calls under `/orgs/{orgId}`, unless a custom domain is set |
| `LUMOAUTH_CUSTOM_DOMAIN` | `LumoAuth:CustomDomain` | The organization's custom domain. It wins over `LUMOAUTH_URL`. | none |
| `LUMOAUTH_API_KEY` | `LumoAuth:ApiKey` | Organization API key | none |
| `AGENT_CLIENT_ID` | `LumoAuth:Agent:ClientId` | Agent OAuth client ID | required for `LumoAgent` |
| `AGENT_CLIENT_SECRET` | `LumoAuth:Agent:ClientSecret` | Agent OAuth client secret | required for `LumoAgent` |

Every LumoAuth SDK reads the same variables, so one `.env` file can serve services that are written in different languages.

`ClientId`, `ClientSecret` and the public origin for personal agents have no `LUMOAUTH_*` variable. Set them in code, or in ASP.NET Core configuration under `LumoAuth:ClientId`, `LumoAuth:ClientSecret` and `LumoAuth:Poppy:PublicOrigin`.

## Guides

### Check permissions

Use permission checks for role-based access control: "does this user hold `document.edit`?" A permission comes from the user's roles, including roles inherited through groups.

```csharp
using LumoAuth.Models;

// One permission, as a yes or no answer
bool canEdit = await lumo.Permissions.CheckAsync("document.edit", CheckOptions.ForUser(userId));

// One permission, with the full answer
PermissionCheck detail = await lumo.Permissions.CheckDetailedAsync("document.edit", CheckOptions.ForUser(userId));

// Several permissions in one round trip
PermissionBulkCheck bulk = await lumo.Permissions.CheckBulkAsync(["document.edit", "document.delete"], CheckOptions.ForUser(userId));
bool canDelete = bulk.Allowed("document.delete");

// Any one of them, or all of them
bool canPublish = await lumo.Permissions.CheckAllAsync(["document.edit", "document.publish"], CheckOptions.ForUser(userId));
bool canSee = await lumo.Permissions.CheckAnyAsync(["document.read", "document.admin"], CheckOptions.ForUser(userId));
```

Leave out `CheckOptions` to ask about the caller, which is the key owner or the token's user. To ask about someone else, pass one of these:

- `CheckOptions.ForUser(userId)` names a user. The value is the user's LumoAuth ID: the UUID that is the `sub` of the user's tokens. An email address or your application's own user ID does not work.
- `CheckOptions.ForAgent(agentId)` names an agent by its `agt_…` ID.

The SDK sends the choice as `"subject": {"type": "user", "id": "…"}`. A check about another subject needs the `authz:check` scope (an API key can hold it) or the `authz.check` permission. Without either one, the server answers 403 with the code `INSUFFICIENT_PERMISSIONS`. An ID that the organization does not have gets a 404 with the code `SUBJECT_NOT_FOUND`. Each answer carries `SubjectType` and `SubjectId`, so you can confirm which subject was checked.

`CheckOptions.WithContext(new { ... })` sends extra context that policies can read.

To list everything that the caller may do, call `ListAsync` or `ListSlugsAsync`. These calls need a user access token that has the `authz:read` scope:

```csharp
using var asUser = lumo.WithAccessToken(userAccessToken);
IReadOnlyList<string> slugs = await asUser.Permissions.ListSlugsAsync();
PermissionList all = await asUser.Permissions.ListAsync();   // each Permission has Slug, Description and Source
```

### Check relationships (Zanzibar)

Use relationship checks when access depends on a link between a subject and an object, such as "Bob is a viewer of this document". Objects and subjects are written as `type:id`, and a set of subjects is written as `type:id#relation`.

```csharp
bool canView = await lumo.Zanzibar.IsViewerAsync("document:readme", "user:bob");
bool related = await lumo.Zanzibar.CheckAsync("folder:q4", "member", "group:finance#member");
ZanzibarCheck detail = await lumo.Zanzibar.CheckDetailedAsync("document:readme", "editor", "user:bob");

// Who has the viewer relation, directly or through other relations?
ZanzibarUsersetNode tree = await lumo.Zanzibar.ExpandAsync("document:readme", "viewer");
IReadOnlyList<string> everyone = tree.AllSubjects();
```

`IsViewerAsync`, `IsEditorAsync`, `IsOwnerAsync`, `IsMemberAsync` and `IsAdminAsync` are shortcuts for `CheckAsync` with that relation. A check about a subject other than the caller needs the `authz:check` scope.

### Check attribute-based policies (ABAC)

Use ABAC when a decision depends on attributes, such as the user's department, the document's classification or the time of day. The ABAC routes need a **user access token** that has `abac:read` for checks and reads, or `abac:write` for writes. They do not accept organization API keys.

```csharp
using var asUser = lumo.WithAccessToken(userAccessToken);

AbacDecision decision = await asUser.Abac.CheckAsync(new AbacCheck("document", "read", "doc-123")
{
    Context = new { pep = new { ip = clientIp } },
});

if (!decision.Allowed)
{
    logger.LogInformation("Denied: {Reason}", decision.Reason);   // MatchedPolicies lists the policies that applied
}
```

LumoAuth fills in `ip`, `userAgent`, `requestMethod` and `requestPath` from the request that it received, which is your server's call. If you send values under those names, LumoAuth keeps them under `pep` instead. To pass the end user's IP address, send it as `pep.ip` and write your policies against `pep.ip`.

`Context` is sent to LumoAuth as the check's environment, which is the set of attributes that your policies read under `environment`.

A bulk check evaluates up to 100 checks in one call. The server applies **one** environment to every check in the call. Pass it as the second argument, or give every check the same `Context`. Checks with different contexts make the SDK throw `LumoAuthValidationException`; send those as separate `CheckAsync` calls instead.

```csharp
IReadOnlyList<AbacDecision> many = await asUser.Abac.CheckBulkAsync(
    [new AbacCheck("document", "read", "doc-1"), new AbacCheck("document", "edit", "doc-1")],
    new { pep = new { ip = clientIp } });                                                   // one environment for both checks

foreach (AbacDecision d in many)
{
    Console.WriteLine($"{d.Index}: {d.Action} → {d.Allowed} {d.Error}");                 // Error is set when the server could not evaluate that entry
}
```

Other ABAC calls:

```csharp
IReadOnlyDictionary<string, JsonElement> mine = await asUser.Abac.MyAttributesAsync();          // { user_id, attributes }
string? department = mine["attributes"].GetProperty("department").GetString();
IReadOnlyDictionary<string, JsonElement> doc = await asUser.Abac.ResourceAttributesAsync("document", "doc-123"); // { resourceType, resourceId, attributes }
IReadOnlyList<AbacAttributeDefinition> defs = await asUser.Abac.AttributeDefinitionsAsync(AttributeType.User);

await asUser.Abac.SetUserAttributeAsync("user_42", "department", "finance");              // abac:write and the abac.manage permission
await asUser.Abac.SetResourceAttributeAsync("document", "doc-123", "classification", "internal");
```

### Sign users in

There are two ways to sign users in. In ASP.NET Core, use the OpenID Connect handler, which is described in [Use LumoAuth in ASP.NET Core](#sign-users-in-with-openid-connect). Anywhere else, use `AuthorizationCodeFlow`. It runs the authorization-code flow with PKCE and does not depend on a web framework. It suits minimal APIs with their own session store, Blazor Server and desktop apps with a loopback listener.

```csharp
using LumoAuth.Web;

var flow = new AuthorizationCodeFlow(lumo, clientId, "https://app.example.com/callback")
{
    ClientSecret = clientSecret,             // leave it out for a public client
    Scope = "openid profile email",          // add authz:read to list the user's permissions
};

// GET /login: remember the pending login, then send the browser to LumoAuth
AuthorizationCodeFlow.PendingLogin pending = flow.Start(returnTo);
session.Set("login", pending);
return Results.Redirect(pending.AuthorizationUrl);

// GET /callback?code=…&state=…: finish the login
AuthorizationCodeFlow.SignedIn user = await flow.CompleteAsync(session.Get<AuthorizationCodeFlow.PendingLogin>("login"), callbackQuery);
session.Set("user", user);
return Results.Redirect(AuthorizationCodeFlow.SanitizeReturnTo(pending.ReturnTo, "/"));
```

`CompleteAsync` checks the `state` value, exchanges the code and loads the user's profile. The `SignedIn` record holds `User` (a `UserInfo`), `Tokens` and `ExpiresAt`. After sign-in:

```csharp
LumoAuthClient asUser = flow.ClientFor(user);                       // calls LumoAuth with the user's own token
if (user.Expired && await flow.RefreshAsync(user) is { } renewed)   // renew with the refresh token
{
    session.Set("user", renewed);
}
await flow.RevokeAsync(user);                                       // on sign-out
```

`SanitizeReturnTo` accepts only local paths, so a `returnTo` value cannot send the user to another site.

The lower-level token calls are on `lumo.Auth`:

```csharp
UserInfo me = await lumo.Auth.UserInfoAsync(userAccessToken);
string? email = me.Email;                                   // typed properties where the shape is stable
string? dept = me.Claim("department")?.GetString();         // any other claim
JsonElement raw = me.Raw;                                   // every field that the server sent

TokenResponse svc = await lumo.Auth.ClientCredentialsAsync(clientId, clientSecret, ["documents:read"]);
TokenResponse fresh = await lumo.Auth.RefreshTokenAsync(new RefreshTokenRequest(refreshToken, clientId, clientSecret));
await lumo.Auth.RevokeAsync(new RevokeRequest(token) { ClientId = clientId, ClientSecret = clientSecret });
```

### Use LumoAuth in ASP.NET Core

`LumoAuth.AspNetCore` registers the SDK as services and connects it to ASP.NET Core authentication and authorization. It works with controllers, minimal APIs, Razor Pages and Blazor Server.

#### Configure the services

```json
{
  "LumoAuth": {
    "BaseUrl": "https://app.lumoauth.dev",
    "OrgId": "acme-corp",
    "ApiKey": "lmk_...",
    "Timeout": "00:00:10",

    "Login": {
      "ClientId": "lumo_abc123",
      "ClientSecret": "...",
      "Scopes": ["openid", "profile", "email", "authz:read"],
      "CallbackPath": "/signin-lumoauth"
    },

    "Agent": {
      "ClientId": "...",
      "ClientSecret": "..."
    },

    "AAuth": {
      "AgentIdentifier": "https://my-agent.example.com",
      "PrivateKeyPem": "-----BEGIN PRIVATE KEY-----\n..."
    },

    "ClientId": "lumo_def456",
    "ClientSecret": "...",
    "Poppy": {
      "PublicOrigin": "https://shop.example.com"
    }
  }
}
```

```csharp
builder.Services.AddLumoAuth(builder.Configuration);
```

The extension methods are in four namespaces. `AddLumoAuth` and `LumoAuthDefaults` are in `LumoAuth.AspNetCore`. The authentication methods are in `LumoAuth.AspNetCore.Authentication`, and the authorization attributes and `ILumoAuthorization` are in `LumoAuth.AspNetCore.Authorization`. The helpers for personal agents are in `LumoAuth.AspNetCore.Poppy`.

`BaseUrl`, `OrgId`, `ApiKey` and the agent credentials fall back to the matching environment variable. You can also configure in code: `AddLumoAuth(o => { ... }).AddAgent(o => { ... })`.

`ClientId`, `ClientSecret` and the `Poppy` section are only for routes that personal agents call. See [Verify requests from personal agents](#verify-requests-from-personal-agents).

| What you get | Registered by | When |
|---|---|---|
| `LumoAuthClient` singleton | `AddLumoAuth` | always |
| `LumoAgent` singleton | `AddLumoAuth` or `.AddAgent()` | when `LumoAuth:Agent` exists or `AGENT_CLIENT_ID` is set |
| `AAuthClient` singleton | `AddLumoAuth` or `.AddAAuthClient()` | when `LumoAuth:AAuth` exists |
| `ILumoAuthorization` (scoped) | `AddLumoAuth` | always |
| `[RequirePermission]`, `[RequireRelation]`, `[RequireAbac]` and the matching endpoint methods | `AddLumoAuth` | always |
| Bearer tokens turned into a `ClaimsPrincipal` | `AddAuthentication().AddLumoAuthBearer()` | when you add it |
| OpenID Connect sign-in with a cookie session | `AddLumoAuthWebAppAuthentication()` | when you add it and set `LumoAuth:Login:ClientId` |
| A `lumoauth` health check entry | `AddHealthChecks().AddLumoAuth()` | when you add it |
| `[RequirePoppySession]` and `.RequirePoppySession()` for routes that personal agents call | `app.UsePoppySessions()` | when you add it and set `LumoAuth:Poppy:PublicOrigin` |

The SDK sends its requests through the named `HttpClient` called `LumoAuth`. To add retries and circuit breaking, configure that client: `services.AddHttpClient(LumoAuthDefaults.HttpClientName).AddStandardResilienceHandler()`.

#### Protect an API with bearer tokens

```csharp
builder.Services.AddAuthentication(LumoAuthDefaults.BearerScheme).AddLumoAuthBearer();
builder.Services.AddAuthorization();
```

For each request with `Authorization: Bearer …`, the handler calls LumoAuth's UserInfo endpoint and builds a principal from the answer. The principal's name is the `sub` claim. Each agent capability becomes a `capability` claim, and every other UserInfo claim keeps its own name.

Roles become `roles` claims. LumoAuth sends them only to an application that turns on **User roles** in its JWT claims (**Applications → your application → Security → Token settings → JWT claims**), and it names each role by an identifier, such as `ROLE_TENANT_ROLE_ACCOUNT-MANAGER` for the role `account-manager`. A role of the organization gives two claims: that identifier, and the role's slug in lower case. So `Roles = "account-manager"` matches. `ROLE_USER` (every signed-in user) and `ROLE_TENANT_ADMIN` (a user who can open the organization portal) keep their names. The OpenID Connect sign-in maps roles the same way. `LumoAuthRoles.ClaimValues(...)` does the same for your own code.

Standard ASP.NET Core authorization then works as usual:

```csharp
app.MapGet("/accounts", () => "…").RequireAuthorization(new AuthorizeAttribute { Roles = "account-manager" });
app.MapGet("/tools/search", () => "…")
   .RequireAuthorization(p => p.RequireClaim(LumoAuthDefaults.CapabilityClaimType, "web:search"));

app.MapGet("/api/me", (ClaimsPrincipal user) => new
{
    sub = user.GetLumoAuthSubject(),
    agent = user.IsLumoAgent(),
    capabilities = user.GetCapabilities(),
}).RequireAuthorization();
```

`AddLumoAuthBearer(o => o.PermissionsAsClaims = true)` also adds a `permission` claim for each granted permission. It makes one extra request per token, and the token needs the `authz:read` scope. A rejected token gives 401. If LumoAuth cannot be reached, authentication fails and the handler logs a warning.

#### Sign users in with OpenID Connect

```csharp
builder.Services.AddLumoAuth(builder.Configuration);
builder.Services.AddLumoAuthWebAppAuthentication(builder.Configuration);   // reads LumoAuth:Login
```

This call registers a cookie session as the default scheme and LumoAuth as the OpenID Connect challenge. The handler uses the authorization-code flow with PKCE, reads the discovery document at `{BaseUrl}/orgs/{OrgId}/api/v1/.well-known/openid-configuration`, and saves the tokens for later checks. Register `https://your-app/signin-lumoauth` as a redirect URI on the OAuth client. A signed-out request to an `[Authorize]` endpoint is redirected to LumoAuth.

LumoAuth accepts a `state` of at most 255 characters. So the handler keeps its sign-in data (the return address, the PKCE verifier and the correlation ID) on the server, encrypted, and sends only a 32-character key as `state`. The data waits in the app's `IDistributedCache` until the person comes back, at most for the handler's `RemoteAuthenticationTimeout` (15 minutes by default), and each key works once. When the app registers no `IDistributedCache`, the SDK adds an in-memory one. An app that runs on more than one server needs a shared cache, such as Redis or SQL Server, and shared data protection keys. To keep the sign-in data some other way, set `StateDataFormat` in the `configure` callback.

To sign out, call `SignOutAsync` with no scheme (or with `LumoAuthDefaults.OpenIdConnectScheme`). It ends both sessions: it removes the app's cookie, then sends the browser to LumoAuth, which ends its own session and sends the browser back to `https://your-app/signout-callback-lumoauth`. Add that address to the application's **Post-logout redirect URIs** in the portal (**Configuration** tab, **Logout** section). Otherwise the person stays on LumoAuth's "You have been logged out" page.

```csharp
app.MapPost("/logout", (HttpContext context) => context.SignOutAsync(new AuthenticationProperties { RedirectUri = "/" }));
```

An app that only signs people in, and calls no API with its own credential, needs no API key. Set `CredentialOptional` to `true` (`LumoAuth:CredentialOptional` in configuration, or `AddLumoAuth(o => o.CredentialOptional = true)`). Without a credential and without that setting, `LumoAuthClient` cannot be created: the first request that needs it (the bearer scheme needs it for each bearer request) throws `LumoAuthConfigException`.

The `Login` section accepts `ClientId`, `ClientSecret`, `Scopes` (default `openid`, `profile`, `email`), `CallbackPath` (default `/signin-lumoauth`), `SignedOutCallbackPath`, `SignedOutRedirectUri`, `GetClaimsFromUserInfoEndpoint` and `SaveTokens`. Add `authz:read` to `Scopes` when the app lists the user's permissions or reads roles from `Agents.MeAsync`. Add `abac:read` when the app uses `[RequireAbac]`.

If your app already calls `AddAuthentication` and registers a cookie scheme, use `.AddLumoAuthOpenIdConnect()` on the `AuthenticationBuilder` instead.

#### Authorize endpoints and controllers

The three attributes, and the matching endpoint methods, run a live LumoAuth check for each request:

```csharp
[RequirePermission("document.edit")]                                      // RBAC: one permission
public IActionResult Edit(string id) { … }

[RequirePermission("document.edit", "document.publish", Mode = RequirementMode.Any)]
public IActionResult Publish(string id) { … }

[RequireRelation("editor", "document:{id}")]                              // Zanzibar; {id} comes from the route
public IActionResult Rename(string id, string title) { … }

[RequireAbac("document", "delete", "{id}")]                               // ABAC decision
public IActionResult Delete(string id) { … }

// Minimal APIs
app.MapGet("/documents/{id}", GetDocument).RequireRelation("viewer", "document:{id}");

// Named policies, for [Authorize(Policy = "CanPublish")]
builder.Services.AddAuthorization(o =>
    o.AddLumoAuthPermissionPolicy("CanPublish", RequirementMode.Any, "document.publish", "document.admin"));
```

Which credential runs the check depends on the authentication scheme:

- **The scheme saved the caller's access token.** Both LumoAuth schemes do this. The check runs with that token, so it asks about the caller.
- **No token was saved.** The check runs with the configured API key and names the signed-in user as the subject. That subject is the principal's `sub` claim, which is the user's LumoAuth ID for a LumoAuth sign-in. A principal whose `sub` is `agent_<id>` is checked as that agent. The API key then needs the `authz:check` scope.

ABAC checks (`[RequireAbac]` and `AbacAsync`) are different, because the ABAC routes do not accept API keys. They always run with the user's own access token, and that token needs the `abac:read` scope. The SDK takes the token that the scheme saved. In a web app, that is the token that OpenID Connect saved at sign-in, so keep `SaveTokens` on (the default). If no token was saved, the SDK takes the token from the request's `Authorization: Bearer` header. If neither exists, the check is denied and a warning is logged. The SDK never sends the API key to the ABAC routes.

A missing permission gives 403, and a request without a signed-in principal gives 401. If LumoAuth cannot be reached, the request is denied with 403 and a warning is logged. It never fails with a 500.

For decisions inside a handler, inject `ILumoAuthorization`:

```csharp
app.MapDelete("/documents/{id}", async (string id, ILumoAuthorization authz) =>
    await authz.IsOwnerAsync($"document:{id}") ? Results.NoContent() : Results.Forbid());
```

It offers `CanAsync`, `CanAllAsync`, `CanAnyAsync`, `HasRelationAsync`, `IsViewerAsync`, `IsEditorAsync`, `IsOwnerAsync` and `AbacAsync`. `GetPrincipalAsync` returns the resolved name, a `LumoAuthClient` for the check and the user's access token (`UserAccessToken`) when the request has one. The same credential rules apply as for the attributes, so `AbacAsync` returns false when the request has no user token.

#### Add a health check

```csharp
builder.Services.AddHealthChecks().AddLumoAuth();
app.MapHealthChecks("/health");
```

The `lumoauth` entry requests your organization's OpenID configuration document. It reports healthy when LumoAuth answers. When the request fails, the entry's data includes the SDK error code.

### Build an AI agent

An agent signs in with OAuth client credentials. `LumoAgent` fetches the token on first use and refreshes it one minute before it expires. Concurrent callers share a single refresh.

```csharp
using var agent = new LumoAgent(new LumoAgentOptions
{
    ClientId = Environment.GetEnvironmentVariable("AGENT_CLIENT_ID"),
    ClientSecret = Environment.GetEnvironmentVariable("AGENT_CLIENT_SECRET"),
    OrgId = "acme-corp",
    Scopes = ["agent:act", "documents:read"],
});

AgentIdentity who = await agent.IdentityAsync();                 // cached; IdentityAsync(refresh: true) reloads it
IReadOnlyList<string> caps = await agent.CapabilitiesAsync();
bool canSearch = await agent.HasCapabilityAsync("web:search");
AgentBudget budget = await agent.BudgetAsync();                  // every limit that is set (null when not), its usage, Exhausted

// LumoAuth does not see your model calls: report their tokens and cost so that token and
// cost limits apply. The returned budget also refreshes CheckBudgetAsync().
await agent.ReportUsageAsync(response.Usage.TotalTokens, 0.0042);

AgentAskResult verdict = await agent.AskAsync("files:delete", new { path = "/finance/q4.xlsx" });
// verdict.Allowed, verdict.Reason, verdict.AuditId and verdict.DecidedBy ("capability", "pdp" or "deny_override")

string bearer = await agent.GetAccessTokenAsync();                // for requests that you make yourself
```

`AskAsync` and `IsAllowedAsync` send the context to LumoAuth's Ask API. As with ABAC, LumoAuth sets `ip`, `userAgent`, `requestMethod` and `requestPath` itself, and it keeps any values that you send under those names under `pep`.

Two guard methods throw when their condition fails:

```csharp
await agent.RequireCapabilityAsync("email:send");        // LumoAuthPermissionDeniedException, decided locally
await agent.CheckBudgetAsync();                          // LumoAuthBudgetExceededException
```

`AgentBudget` has every limit of the budget (`MaxApiCallsPerHour`, `MaxApiCallsPerDay`, `MaxTokensPerHour`, `MaxTokensPerDay`, `MaxCostPerDayUsd`, `MaxCostPerMonthUsd`, `HardLimitUsd`; null or 0 when not set), the usage in the current UTC hour, day and month (`ApiCallsThisHour`, `ApiCallsToday`, `TokensUsedThisHour`, `TokensUsedToday`, `CostTodayUsd`, `CostThisMonthUsd`), the settings `MaxSteps` and `TimeoutSeconds` that your agent applies, and `Exhausted`.

When the budget is spent, LumoAuth refuses every metered call of the agent (Ask, token, JIT, attestation) with 429 and the body code `budget_exceeded`. The SDK throws `LumoAuthBudgetExceededException` for it. It is a `LumoAuthRateLimitException`, so `RetryAfter` says when the spent window starts again, and code that catches the rate-limit error keeps working.

`HasCapabilityAsync` and `RequireCapabilityAsync` match names the way the server does. A capability is one of the agent's scope values, written `<resource>:<action>`; LumoAuth refuses the dot form (`web.search`) when you register a capability or request a scope. The match ignores ASCII case and reads a `.` as `:` only when it compares, so a dotted permission slug such as `web.search` matches the held `web:search`. A `-` is part of a name: `web-search` is a different capability. A held wildcard such as `web:*` covers `web:search`, but not `web` itself. `AgentCapability.Normalize`, `AgentCapability.Covers` and `AgentCapability.AnyCovers` expose the same rules, and `ClaimsPrincipal.HasCapability` in `LumoAuth.AspNetCore` uses them.

`LumoAgent` exposes the namespaces that an agent uses: `Agents`, `Approvals`, `Jit`, `Delegation`, `Mcp` and `Permissions`. `agent.Client` is the underlying `LumoAuthClient`.

### Ask a human for approval

Some actions need a person's approval first. `RequireAsync` creates the approval request, which LumoAuth sends to the user's phone. It then polls until the user answers, and returns the result or throws.

```csharp
try
{
    ApprovalResult approval = await agent.Approvals.RequireAsync(new ApprovalRequest
    {
        TaskId = "wire-2026-10-08-001",
        Reason = "Wire $4,500 to vendor INV-7741",
        OnBehalfOf = "ada@acme.com",
        Impact = ApprovalImpact.High,                         // Low, Medium (the default), High or Critical
        Meta = new { amount = 4500, vendor = "INV-7741" },
    }, new WaitOptions(TimeSpan.FromSeconds(2), TimeSpan.FromMinutes(3)), ct);

    await WireAsync(approval.Token);                          // the approval token authorizes the action
}
catch (LumoAuthApprovalDeniedException e)
{
    Notify($"Ada declined: {e.Approval.Reason}");
}
catch (LumoAuthApprovalTimeoutException)
{
    Notify("No answer within 3 minutes, so the wire was not sent.");
}
catch (LumoAuthApprovalNotDeliveredException e)
{
    // e.Reason is "email_fallback_sent" or "no_enrolled_device". Nothing was approved.
    Notify("Ada has no phone enrolled for approvals. Ask her to install the LumoAuth app.");
}
```

By default, the SDK polls every 1.5 seconds for up to 90 seconds. A request that is still pending at the deadline, or that expired on the server, throws `LumoAuthApprovalTimeoutException`.

To poll yourself, call `CreateAsync`. It returns at once with a pending `ApprovalResult` whose `Token` identifies the request. Later, `StatusAsync(token)` or `WaitForAsync(token)` reads the state, even from a different process. `StatusAsync` only reads, so a front end can safely poll it. When the request is approved, `ApprovedBy.UserId` is the LumoAuth ID of the person who approved it. The server does not send their email address.

Sometimes the prompt reaches no phone:

- **The user has no enrolled push device.** The server sends the user an email notice and answers 202 with the status `email_fallback_sent`. The email has no approval link, so the approval cannot happen in this call. `CreateAsync` returns an `ApprovalResult` whose `IsEmailFallbackSent` is true, whose `Token` is null and whose `Message` holds the server's note. There is nothing to poll. `RequireAsync` throws `LumoAuthApprovalNotDeliveredException` with the `Reason` `email_fallback_sent` and does not poll. The server gives the same answer when the user does not exist, so the call does not reveal which email addresses have accounts.
- **The email could not be sent either.** The server answers 428 with `no_enrolled_device`. `CreateAsync` and `RequireAsync` throw `LumoAuthApprovalNotDeliveredException` with the `Reason` `no_enrolled_device`.

Neither case is ever an approval. Tell the user to enroll a device in the LumoAuth mobile app, then ask again. `LumoAuthApprovalNotDeliveredException.TaskId` carries the task ID.

An agent token that was created with the portal's "test token" button cannot create approvals. The server answers 403 with `test_token_not_accepted`.

### Request Just-in-Time permissions

A JIT task limits permissions to one unit of work. When the task completes, LumoAuth revokes every token that was issued under it. `JitContext` is `IAsyncDisposable`, so an `await using` block covers the whole lifecycle.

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

The permission request uses RFC 9396 `authorization_details`. LumoAuth approves low-risk requests at once. Higher-risk requests go to a human reviewer, and `RequestPermissionAsync` polls every 5 seconds for up to 5 minutes by default. A result that is still pending after the wait means that the wait timed out, not that the request was denied. Set `WaitForDecision = false` in `RequestOptions` to poll yourself with `StatusAsync`.

`CallWithEscalationAsync(method, url)` makes the call with the agent's own token first. If the resource server answers 403 with an `Insufficient-Authorization-Details` header, the method requests exactly those permissions, waits for the decision and retries once with the JIT token. When the request is not approved, you get the original 403 response.

`DelegateOnBehalfOfAsync(userToken)` makes later requests act for a user. `EvaluateTaskAsync` reports the task's outcome. Disposing the context calls `CompleteTaskAsync`.

Human reviewers list pending requests with `lumo.Jit.PendingAsync()`. That call needs a user access token with the `jit:approve` scope. Agent and JIT tokens cannot call it. The SDK reads the list from the `data` field of the reply.

### Act on behalf of a user

Delegation uses RFC 8693 token exchange. The user consents once. The agent then holds a token that names both the agent and the user that it acts for. The agent can pass a narrower token to a sub-agent.

An agent never starts a sign-in. The person signs in to an application of your organization and consents there. The application redeems the code and holds the person's tokens, and the agent exchanges the person's access token. So the chain needs the application: its client ID, one of its registered redirect URIs, and its secret when it is confidential. The application must allow the scopes that you ask for, and the agent must hold them as capabilities. The agent needs **May act on behalf of users**.

```csharp
var chain = new DelegationChain(agent, new ConsentApplication(appClientId, "https://app.example.com/callback", appClientSecret));
// leave out the secret for a public application

string consentUrl = chain.ConsentUrl("session-1", ["documents:read"]);
// Send the person to consentUrl. Your callback receives ?code=…&state=…
await chain.HandleConsentCallbackAsync("session-1", code, state);

JsonElement? docs = await chain.RequestJsonAsync("session-1", "GET", "/orgs/acme-corp/api/v1/documents");

string childToken = await chain.DelegateToSubAgentAsync("session-1", summariserToken, ["documents:read"]);
IReadOnlyList<string> actors = DelegationChain.ActorChain(childToken);   // outermost actor first

await chain.RevokeAsync("session-1");
```

`ConsentUrl` asks for `openid`, your scopes and `offline_access` (`OfflineAccess = false` leaves it out), with PKCE (S256) and a random `state`. `HandleConsentCallbackAsync` checks the `state`, and the application redeems the code with the PKCE verifier. With the refresh token from `offline_access`, the application renews the person's token when it expires, and `RevokeAsync` revokes it at LumoAuth as the application. That ends the whole grant, including every delegated token that the agent got from it. Without an application, or for a token that you registered with `SetUserToken`, `RevokeAsync` only forgets the local state: the tokens stay valid until they expire. `RevokesAtServer(sessionId)` says which. The constructor `DelegationChain(agent, redirectUri)` is obsolete: it built the address with the agent's client ID, which LumoAuth refuses, so its `ConsentUrl` now throws `LumoAuthConfigException`.

The token that `ExchangeAsync` and the request helpers use is bound to the agent. For a token that another API accepts, bind it to that API's https URL (RFC 8707 `resource`, which becomes the token's `aud`). The chain does not keep such a token for the session:

```csharp
string forOrders = await chain.ExchangeForResourceAsync("session-1", "https://orders.example.com", ["orders:read"]);
string forSearch = await chain.DelegateToSubAgentForResourceAsync("session-1", summariserToken, "https://search.example.com", ["search:query"]);
```

A delegated token carries at most 5 actors (`DelegationResource.MaxDelegationDepth`). LumoAuth refuses an exchange that would add a sixth, and the chain throws `LumoAuthValidationException` ("delegation chain too deep (maximum depth: 5)") with LumoAuth's answer as its `InnerException`. If you already hold the user's token, call `chain.SetUserToken(sessionId, accessToken)` instead of the consent steps.

The lower-level call is `lumo.Auth.TokenExchangeAsync(new TokenExchangeRequest(subjectToken) { ... })`. Its main settings are:

- **`SubjectTokenType` and `ActorTokenType`** declare the kind of token that you send:
  - `AuthResource.TokenTypeAccessToken` is the default.
  - `TokenTypeJwt` is for an at+jwt access token or an external workload JWT.
  - `TokenTypeIdToken` is for an OpenID Connect ID token.
  - `TokenTypeRefreshToken` is for a refresh token. The server does not accept a refresh token as the subject when an agent acts on a user's behalf.
- **`Resource`** is an RFC 8707 resource indicator, which is an https URL. It becomes the issued token's `aud`. `lumo.Delegation.ExchangeForResourceAsync(...)` sets it for you. Without it, an on-behalf-of token is bound to the agent's own ID. LumoAuth does not take `aud` from `Audience`.
- **`Client`** authenticates a confidential application that exchanges a user's token for a token of another API (a client exchange). An agent needs none: its actor token authenticates it. The application needs **Enable token exchange** in its token settings.

```csharp
TokenResponse forInventory = await lumo.Auth.TokenExchangeAsync(new TokenExchangeRequest(userToken)
{
    Resource = "https://inventory.example.com",
    Scopes = ["inventory:read"],
    Client = ClientAuthentication.SecretBasic(clientId, clientSecret),   // or SecretPost(...)
});
```

For `private_key_jwt`, pass `ClientAuthentication.PrivateKeyJwt(clientId, () => SignAssertion())`. The SDK does not sign the assertion: sign it with your JOSE library, with `iss` and `sub` set to the client ID, `aud` set to the organization's issuer, a short `exp` and a new `jti`. The SDK calls the function once for each request, because LumoAuth accepts each `jti` once.

The server checks the token against its declared type and answers `invalid_grant` on a mismatch. The subject must also still be active. A deactivated or blocked user, or a suspended agent, gives `invalid_grant`. A JIT task token is never accepted as the subject.

### Get tokens for MCP servers

An MCP token names exactly one MCP server. Identify the server by its registered Resource URI. This is an https URL, and it is the server's RFC 8707 resource identifier:

```csharp
string token = await agent.McpTokenAsync("https://mcp.example.com/mcp");
McpToken detail = await agent.Mcp.TokenDetailedAsync("https://mcp.example.com/mcp", await agent.GetAccessTokenAsync());
// detail.AccessToken, detail.TokenType, detail.ExpiresIn and detail.Scope
```

The SDK sends the URL as the `resource` parameter of the token exchange, and LumoAuth sets the token's `aud` to it. The MCP server checks that `aud` equals its own URL. The URL must be absolute and must not have a fragment. Plain `http` works only for localhost and private hosts. Any other server ID, such as `urn:mcp:financial-data`, throws `LumoAuthValidationException` before a request is sent.

The token works only at that one MCP server. LumoAuth's own API rejects it, so keep using the agent's own token for LumoAuth calls. If the MCP server requires DPoP, you need a DPoP-bound exchange. This helper does not make one.

### Authorize MCP tool calls

An MCP server can ask LumoAuth whether a caller may run one tool. The MCP server must never forward the caller's token to LumoAuth. The MCP specification (revision 2026-07-28) forbids token passthrough. Instead, the MCP server asks with its own client-credentials token:

- The token needs the `mcp:authorize` scope.
- The server's OAuth client must be listed as a tool authorizer of the MCP server (`tool_authorizer_client_ids`).

`LumoAgent` gets and refreshes a client-credentials token for you, so the MCP server can use one with its own client ID and secret:

```csharp
using var mcpServer = new LumoAgent(new LumoAgentOptions
{
    ClientId = mcpClientId,
    ClientSecret = mcpClientSecret,
    Scopes = ["mcp:authorize"],
});

// "sub" is the subject of the caller's MCP token, after the MCP server has verified that token.
string subjectType = sub.StartsWith("agent_", StringComparison.Ordinal) ? McpSubjectType.Agent : McpSubjectType.User;
McpToolDecision decision = await mcpServer.Mcp.AuthorizeToolAsync(
    "mcp_0123456789abcdef01234567", subjectType, sub, "search_web");
if (!decision.Allowed)
{
    // Refuse the tool call.
}
```

The first argument is the registered MCP server ID, not its Resource URI. For a user, pass the user ID, which is the `sub` of the MCP token. For an agent, pass the agent ID (`agt_…`) or the token's `sub` as it is (`agent_agt_…`).

An agent can also ask about itself with its own credential:

```csharp
AgentMcpToolDecision self = await agent.AuthorizeMcpToolAsync("mcp_0123456789abcdef01234567", "search_web");
// The same call is available as agent.Agents.AuthorizeMcpToolAsync(...).
```

On both calls, a deny comes back as a result with `Allowed` set to false. It does not throw. Other errors throw as usual:

- A 403 without an `allowed` field throws `LumoAuthPermissionDeniedException`. Examples are `insufficient_scope`, `forbidden` and `agent_required`.
- An unknown MCP server throws `LumoAuthNotFoundException`.
- A 429 throws `LumoAuthRateLimitException` with `RetryAfter`.

The SDK checks the arguments before it sends a request. The subject type must be `user` or `agent`. The server ID and the tool must not be empty, and must not contain `/`, `:`, `#` or `*`. A tool name has at most 80 characters. A bad argument throws `LumoAuthValidationException`.

### Verify requests from personal agents

A personal agent acts for one user. It calls your API with the `Poppy-Session` header of the [Personal Agent Protocol](https://personalagentprotocol.org). `lumo.Poppy` asks LumoAuth to verify that header. LumoAuth answers which personal agent, user and Session the request is from, and whose account its access token is for.

These calls authenticate as one of your organization's confidential applications. Set the client ID and secret of that application in `ClientId` and `ClientSecret`. The application's allowed scopes must include **`poppy:verify`**. Add the scope under **Applications** in the LumoAuth portal. An application without the scope gets a 403.

#### Protect routes in ASP.NET Core

`LumoAuth.AspNetCore` verifies each request before your handler runs. Configure the application's credentials and the address that personal agents call:

```json
{
  "LumoAuth": {
    "OrgId": "acme-corp",
    "ClientId": "lumo_def456",
    "ClientSecret": "...",
    "Poppy": { "PublicOrigin": "https://shop.example.com" }
  }
}
```

```csharp
using LumoAuth.AspNetCore;
using LumoAuth.AspNetCore.Poppy;
using LumoAuth.Models;

var builder = WebApplication.CreateBuilder(args);
builder.Services.AddLumoAuth(builder.Configuration);

var app = builder.Build();
app.UsePoppySessions();

// Any verified personal agent may read the catalog, signed in or not.
app.MapGet("/api/catalog", (HttpContext http) =>
{
    PoppyVerification who = http.GetPoppyVerification()!;
    return Results.Ok(new { agent = who.ClientId, session = who.Session!.Id });
}).RequirePoppySession();

// The request must carry an access token that has the orders:read scope.
app.MapGet("/api/orders", (HttpContext http) =>
{
    PoppyVerification who = http.GetPoppyVerification()!;
    return Results.Ok(new { account = who.Account!.Sub, scopes = who.Account.Scopes });
}).RequirePoppySession("orders:read");

app.Run();
```

Controllers use the attribute. An attribute on an action replaces the attribute on its controller:

```csharp
[ApiController]
[Route("api/orders")]
[RequirePoppySession("orders:read")]
public sealed class OrdersController : ControllerBase
{
    [HttpGet]
    public IActionResult List() => Ok(new { account = HttpContext.GetPoppyVerification()!.Account!.Sub });

    [HttpPost("{id}/return")]
    [RequirePoppySession("orders:read", "orders:write", AllowReplay = true)]
    public IActionResult Return(string id) => Accepted();
}
```

`UsePoppySessions()` does this for each request to a marked route:

- **It builds the URL from configuration.** The URL is `PublicOrigin` followed by the path of the request as the client sent it. The helper never reads the `Host` or `X-Forwarded-*` headers. `PublicOrigin` may carry a base path, such as `https://example.com/shop`.
- **It sends LumoAuth only what the protocol needs.** That is the method, the URL and five headers: `Poppy-Session`, `Poppy-Version`, `Poppy-Extensions`, `Authorization` and `DPoP`. It does not read the request body.
- **A verified request reaches your handler.** Read the result with `HttpContext.GetPoppyVerification()`.
- **A refusal is relayed unchanged.** The personal agent gets the status, the headers and the body that LumoAuth returned. Your handler does not run.
- **An SDK error is never relayed.** LumoAuth may be unreachable, or it may answer 401, 403, 404 or 429 about your own application (LumoAuth answers 404 while the Personal Agent Protocol is switched off for the organization). The personal agent then gets `503` with the fixed body `{"error":"temporarily_unavailable","error_description":"Requests from personal agents cannot be verified right now."}`, and the helper logs the reason as an error. Your handler does not run. A configuration error is thrown as usual.

A missing `PublicOrigin`, client ID or client secret stops the application when it starts. If you call `UseRouting()` yourself, call `UsePoppySessions()` after it. A request to a marked route fails with a 500 when `UsePoppySessions()` did not run for it.

`RequirePoppySession` also takes a `PoppyVerifyOptions`, for a service that takes only tokens issued for it:

```csharp
app.MapPost("/mcp", HandleMcp).RequirePoppySession(new PoppyVerifyOptions
{
    RequiredScope = "orders:read",
    Resource = "https://mcp.shop.example.com/mcp",
});
```

A Session JWT is good for one verification, so verify each request once. Set `AllowReplay` on a route only when your service checks the same request in several places.

#### Use the result

| Member | Meaning |
|---|---|
| `ClientId`, `ClientName` | The personal agent. LumoAuth checked the `ClientId`. The name is the agent's own claim. |
| `UserId` | The agent's name for its user at your company. It is not an account. |
| `Session.Id` | LumoAuth's ID of the Session. Store your own Session state under it, such as a cart. `Session.IsNew` is true when this request started the Session. |
| `SignedIn`, `Account` | Whether the request carried a valid access token, and whose it is. `Account` is null for a signed-out request. |
| `Account.Sub`, `Account.Scopes` | The ID of the user in your LumoAuth organization, and the scopes of the access token. |

Use `Account.Sub` to find account data. Never use `UserId` for that, because the personal agent chose that value. Do not cache a result, and never log the headers that you forwarded.

#### Verify a request without the helper

Outside ASP.NET Core, call `VerifyRequestAsync` yourself. You can pass every header of the incoming request. The SDK sends only the five protocol headers to LumoAuth:

```csharp
using var lumo = new LumoAuthClient(new LumoAuthOptions
{
    OrgId = "acme-corp",
    ClientId = Environment.GetEnvironmentVariable("SHOP_API_CLIENT_ID"),
    ClientSecret = Environment.GetEnvironmentVariable("SHOP_API_CLIENT_SECRET"),
});

// publicOrigin comes from your configuration, for example "https://shop.example.com".
// rawTarget is the request target as the client sent it, for example "/api/orders?page=2".
PoppyVerification who = await lumo.Poppy.VerifyRequestAsync(
    publicOrigin, method, rawTarget, headers,
    new PoppyVerifyOptions { RequiredScope = "orders:read" });

if (!who.Active)
{
    // Answer the personal agent with who.Response, unchanged:
    // who.Response.Status, every entry of who.Response.Headers, and who.Response.Body.
    // A body goes out as JSON with Content-Type: application/json. A null body means no body.
    return;
}
// Verified: who.ClientId, who.UserId, who.Session.Id and who.Account.
```

When you already hold the full public URL, pass a `PoppyRequest` instead: `VerifyRequestAsync(new PoppyRequest(method, url, headers), options)`. `PoppyResource.BuildVerifyBody(publicOrigin, method, rawTarget, headers, options)` returns the JSON body without sending it.

In an ASP.NET Core handler, one line relays a refusal:

```csharp
if (!who.Active)
{
    await HttpContext.Response.WritePoppyRefusalAsync(who);
    return;
}
```

A refusal does not throw. These cases throw:

- A status other than 200 throws the usual exception: `LumoAuthAuthenticationException` (401), `LumoAuthPermissionDeniedException` (403, for example a missing `poppy:verify` scope), `LumoAuthNotFoundException` (404, for example while the protocol is switched off) or `LumoAuthRateLimitException` (429, with `RetryAfter`). The error is about your own application. Do not relay it to the personal agent. Answer with `await Response.WritePoppyUnavailableAsync()` (503 with a fixed body), as the middleware does.
- A 200 answer that is neither a verified result nor a well-formed refusal throws `LumoAuthValidationException`. The SDK never returns such an answer as verified.
- A missing `ClientId` or `ClientSecret` throws `LumoAuthConfigException` before any request is sent.

#### Look up and end a Session

Sometimes you must check a Session when the personal agent sent no request. An example is a website that joined a browser to a Session:

```csharp
PoppySessionStatus status = await lumo.Poppy.GetSessionStatusAsync(who.ClientId!, who.Session!.Sid);
// status.Status is "active", "ended" or "unknown". status.IsActive, status.SignedIn and status.Account say the rest.

bool ended = await lumo.Poppy.EndSessionAsync(who.ClientId!, who.Session.Sid);
// false when the Session had ended before. An unknown Session throws LumoAuthNotFoundException.
```

Ending a Session does not sign the user out. Later requests with the same Session ID are refused with `session_ended`, and the personal agent starts a new Session.

The documentation describes every check, every refusal and the rules for a joined browser. See [Session verification](https://docs.lumoauth.dev/agents/personal-agent-protocol-verify).

### Give an agent a signing key (AAuth)

AAuth gives an agent a key pair instead of a shared secret. The agent signs every request with RFC 9421 HTTP message signatures. Its tokens are bound to the key, which is called proof of possession. Anyone can find the agent's public key from its identifier.

```csharp
using LumoAuth.AAuth;

Keypair keypair = AAuthKeys.GenerateKeypair("key-1");
// Publish keypair.Jwks at https://my-agent.example.com/.well-known/jwks.json.
// Keep keypair.PrivateKeyPem in your secret store.

using var client = new AAuthClient(new AAuthClientOptions
{
    AgentIdentifier = "https://my-agent.example.com",
    PrivateKeyPem = Environment.GetEnvironmentVariable("AGENT_PRIVATE_KEY"),
    OrgId = "acme-corp",
});

AAuthTokenResponse grant = await client.RequestAuthTokenAsync(resourceToken, "read write", agentToken);
if (grant.AuthorizationRequired)
{
    // A person must consent in the browser first.
    Redirect(grant.AuthorizationUri!);
    grant = await client.ExchangeCodeAsync(code, redirectUri, agentToken);
}

using HttpResponseMessage res = await client.SignedRequestAsync("POST", "https://api.example.com/v1/items", grant.AuthToken!, body);
```

The client offers these calls:

| Call | What it does |
|---|---|
| `RequestAuthTokenAsync` | Requests an auth token for a resource. |
| `ExchangeCodeAsync` | Finishes the request after the user consents. |
| `ExchangeTokenAsync` | Exchanges an auth token for another resource. |
| `RefreshAsync` | Gets a new auth token with a refresh token and a fresh resource token. |
| `RevokeAsync` | Revokes an auth token or a refresh token. |
| `GetIssuerAsync` | Returns the AAuth issuer: the `iss` of AAuth tokens and the audience of the agent token. |
| `DiscoverIssuerAsync`, `DiscoverAgentsAsync`, `DiscoverResourceAsync` | Read the metadata documents. |
| `JwksAsync` | Reads the issuer's signing keys. |

To sign a request that you send yourself, call `client.SignRequest(method, url, options)`. It returns the `Signature`, `Signature-Input` and `Content-Digest` headers to attach. A key from a store or an HSM can be passed through `AAuthPrivateKey.FromRsa(rsa)`. LumoAuth accepts agent tokens with a lifetime between 60 seconds and 24 hours.

### Verify AAuth tokens on a resource server

An API or MCP server that accepts agent tokens verifies them locally against the issuer's keys. `JwksCache` fetches the keys once and fetches them again when the keys rotate.

```csharp
var keys = new JwksCache("https://app.lumoauth.dev/orgs/acme-corp/api/v1");

AAuthClaims claims = await AAuthVerifier.VerifyAuthTokenAsync(bearer, await keys.VerifyOptionsAsync("https://api.example.com"));
claims.VerifyProofOfPossession(new IncomingRequest(method, uri, headers, body));   // checks the request signature

if (!claims.HasScope("write"))
{
    return Results.Forbid();
}
```

In ASP.NET Core, register the cache once and build the `IncomingRequest` from the current request:

```csharp
builder.Services.AddSingleton(new JwksCache("https://app.lumoauth.dev/orgs/acme-corp/api/v1"));

app.MapPost("/v1/items", async (HttpRequest request, JwksCache keys) =>
{
    AAuthClaims claims = await AAuthVerifier.VerifyAuthTokenAsync(
        request.GetBearerToken()!, await keys.VerifyOptionsAsync("https://api.example.com"));
    claims.VerifyProofOfPossession(await request.ToIncomingRequestAsync());
    return Results.Ok();
});
```

On a [custom domain](#use-a-custom-domain), the AAuth issuer still has the platform form. AAuth tokens carry it as `iss`, and the agent addresses it as the audience. Do not write the custom domain as the issuer. Read the issuer from the domain once instead:

```csharp
string issuer = await AAuthVerifier.DiscoverIssuerAsync("auth.acme.com");   // https://app.lumoauth.dev/orgs/acme-corp/api/v1
var keys = new JwksCache(issuer);
```

An `AAuthClient` with `CustomDomain` does the same in `GetIssuerAsync()` and keeps the answer. Its `Issuer` property throws `LumoAuthConfigException` on a custom domain until `GetIssuerAsync()` has run, unless you set `AAuthClientOptions.Issuer`.

### Call any other endpoint

The namespaces cover the common calls. For any other endpoint, use the request methods. They use the same credential, base URL and error mapping.

```csharp
JsonElement? page = await lumo.RequestJsonAsync("GET", lumo.OrgPath("/admin/users?page=2"));
Invite? invite = await lumo.RequestAsync<Invite>("POST", lumo.OrgPath("/admin/invites"), new { email = "new@acme.com" });
using HttpResponseMessage raw = await lumo.RequestRawAsync("GET", lumo.OrgPath("/export"));
```

`OrgPath("/x")` returns `/orgs/{orgId}/api/v1/x`. On a [custom domain](#use-a-custom-domain) it returns `/api/v1/x`, so build paths with it. If you write a path yourself, give it without the `/orgs/...` segment there. The SDK removes that segment from a path only when it names the client's own `OrgId`.

`ApiClientConfigAsync()` returns the base path, the credential header and the `HttpClient`, so that a client generated from the OpenAPI document can use the same settings. The generated client does not work on a custom domain, because it builds every path with `/orgs/{orgId}`.

## Errors

Every exception extends `LumoAuthException` and has a `Code` that is the same in every LumoAuth SDK. Catch the base class to handle any failure, or catch a subclass to handle one case.

```
LumoAuthException                          Code
├── LumoAuthApiException                   API_ERROR             any non-2xx response: StatusCode, Body, BodyField(name)
│   ├── LumoAuthAuthenticationException    AUTHENTICATION_ERROR  401: the credential is missing, invalid or expired
│   ├── LumoAuthPermissionDeniedException  PERMISSION_DENIED     403: the caller may not do this; RequiredScopes lists missing scopes
│   ├── LumoAuthNotFoundException          NOT_FOUND             404
│   └── LumoAuthRateLimitException         RATE_LIMITED          429: RetryAfter is a TimeSpan?
│       └── LumoAuthBudgetExceededException  BUDGET_EXCEEDED     the agent's budget is spent: 429 budget_exceeded, or CheckBudgetAsync (Budget)
├── LumoAuthValidationException            VALIDATION_ERROR      bad input, or a response that the SDK cannot use (Issues)
├── LumoAuthConfigException                CONFIG_ERROR          missing or invalid configuration
├── LumoAuthNetworkException               NETWORK_ERROR         transport failure or SDK timeout (InnerException)
├── LumoAuthApprovalDeniedException        APPROVAL_DENIED       a person said no (Approval)
├── LumoAuthApprovalTimeoutException       APPROVAL_TIMEOUT      nobody answered in time (Approval)
└── LumoAuthApprovalNotDeliveredException  APPROVAL_NOT_DELIVERED  the prompt reached no device (Reason, TaskId)
```

For an API exception, `Code` is the error code from the response body when the server sends one. Otherwise it is the default code in the tree. For example, a 403 scope refusal has the code `forbidden`, but it is still a `LumoAuthPermissionDeniedException`. Match on the exception type rather than on `Code` when you handle HTTP errors.

```csharp
try
{
    IReadOnlyList<string> slugs = await asUser.Permissions.ListSlugsAsync(ct);
}
catch (LumoAuthPermissionDeniedException e) when (e.RequiredScopes.Count > 0)
{
    // The token lacks a scope, for example authz:read. Ask the user to sign in again with it.
    logger.LogWarning("Missing scopes: {Scopes}", string.Join(", ", e.RequiredScopes));
}
catch (LumoAuthRateLimitException e) when (e.RetryAfter is { } delay)
{
    scheduler.RetryIn(delay);
}
catch (LumoAuthApiException e)
{
    logger.LogWarning("LumoAuth returned {Status}: {Message} ({Code})", e.StatusCode, e.Message, e.Code);
}
```

`RequiredScopes` is never null. It is empty for a 403 that names no scopes, and for a denial that the SDK decided locally (`StatusCode` is 0 then). If you cancel the `CancellationToken` that you passed, the SDK throws the usual `OperationCanceledException`. If the SDK's own timeout expires, it throws `LumoAuthNetworkException`.

## API reference

The tables list each method, what it does and the credential or scope that it needs. "User token" means a user access token. "Agent" means an agent credential.

### `lumo.Permissions`

| Method | What it does | Credential |
|---|---|---|
| `CheckAsync`, `CheckDetailedAsync` | Checks one permission. | Any. `ForUser` and `ForAgent` need `authz:check`. |
| `CheckBulkAsync` | Checks several permissions and returns each answer. | Same as above |
| `CheckAnyAsync`, `CheckAnyDetailedAsync` | Checks whether the subject holds any one of the permissions. | Same as above |
| `CheckAllAsync`, `CheckAllDetailedAsync` | Checks whether the subject holds all of the permissions. | Same as above |
| `ListAsync`, `ListSlugsAsync` | Lists the caller's permissions. | User token with `authz:read` |

### `lumo.Zanzibar`

| Method | What it does | Credential |
|---|---|---|
| `CheckAsync`, `CheckDetailedAsync` | Checks one relation between an object and a subject. | Any. Another subject needs `authz:check`. |
| `IsViewerAsync`, `IsEditorAsync`, `IsOwnerAsync`, `IsMemberAsync`, `IsAdminAsync` | Shortcuts for `CheckAsync`. | Same as above |
| `ExpandAsync` | Returns the tree of subjects that hold a relation. | Same as above |

### `lumo.Abac`

| Method | What it does | Credential |
|---|---|---|
| `CheckAsync`, `IsAllowedAsync` | Evaluates the ABAC policies for one action. | User token with `abac:read` |
| `CheckBulkAsync` | Evaluates up to 100 checks under one shared environment. | User token with `abac:read` |
| `MyAttributesAsync`, `ResourceAttributesAsync`, `AttributeDefinitionsAsync` | Reads attributes and their definitions. | User token with `abac:read` |
| `SetUserAttributeAsync`, `SetResourceAttributeAsync` | Writes an attribute value. | User token with `abac:write` and the `abac.manage` permission |

### `lumo.Auth`

| Method | What it does |
|---|---|
| `AuthorizationUrl` | Builds an authorization URL. |
| `ExchangeCodeAsync` | Exchanges an authorization code for tokens. |
| `RefreshTokenAsync` | Gets new tokens with a refresh token. |
| `ClientCredentialsAsync` | Runs the client credentials grant. |
| `TokenExchangeAsync` | Runs an RFC 8693 token exchange. |
| `RevokeAsync` | Revokes a token. |
| `UserInfoAsync` | Reads the OpenID Connect UserInfo for a token. |

### `lumo.Agents`, `lumo.Approvals`, `lumo.Jit`, `lumo.Delegation`, `lumo.Mcp`

| Method | What it does | Credential |
|---|---|---|
| `Agents.AskAsync`, `Agents.IsAllowedAsync` | Asks whether an action is allowed. | Agent or user token |
| `Agents.MeAsync` | Returns the caller's identity, capabilities and workspace. | Agent or user token. Capabilities are empty for a user token without `authz:read`. |
| `Agents.InfoAsync`, `CapabilitiesAsync`, `BudgetAsync` | Reads the agent's UserInfo, capabilities or budget. | Agent |
| `Agents.RegisterAsync` | Registers a new agent. | User token with `admin:agents:write` |
| `Agents.AuthorizeMcpToolAsync` | Asks whether the calling agent may run one tool on a registered MCP server. A deny returns `Allowed` false and does not throw. | Agent |
| `Approvals.CreateAsync`, `StatusAsync`, `WaitForAsync`, `RequireAsync` | Creates, reads and waits for approval requests. | Agent |
| `Jit.CreateTaskAsync`, `RequestAsync`, `StatusAsync`, `TokenAsync`, `CompleteTaskAsync`, `EvaluateTaskAsync` | The JIT task and request lifecycle. `JitContext` wraps these calls. | Agent |
| `Jit.PendingAsync` | Lists requests that are pending human review. | User token with `jit:approve` |
| `Delegation.ConsentUrl`, `ExchangeCodeAsync`, `ExchangeAsync`, `ExchangeForResourceAsync`, `RefreshUserTokenAsync`, `RevokeAsync` | The steps of delegation. `DelegationChain` wraps these calls. | Agent |
| `Mcp.TokenAsync`, `TokenDetailedAsync` | Gets a token for one MCP server, which is named by its https URL. The token works only at that server. | Agent |
| `Mcp.AuthorizeToolAsync` | Asks whether a user or agent may run one tool on a registered MCP server. A deny returns `Allowed` false and does not throw. | The MCP server's own client-credentials token with `mcp:authorize` |

### `lumo.Poppy`

Every call authenticates with `ClientId` and `ClientSecret` over HTTP Basic. The application needs the `poppy:verify` scope.

| Method | What it does |
|---|---|
| `VerifyRequestAsync(PoppyRequest, PoppyVerifyOptions?)` | Verifies a request that a personal agent sent to your API. It returns a `PoppyVerification`: verified (`Active` true), or a refusal with the `Response` to relay. A refusal does not throw. |
| `VerifyRequestAsync(publicOrigin, method, target, headers, PoppyVerifyOptions?)` | The same, with the URL built from your public origin and the raw request target. |
| `GetSessionStatusAsync(personalAgent, sid)` | Returns a `PoppySessionStatus`: `Status` (`active`, `ended` or `unknown`), `UserId`, `AgentId`, `Account`, `SignedIn` and `LastSeenAt`. |
| `EndSessionAsync(personalAgent, sid)` | Ends a Session. It returns false when the Session had ended before. An unknown Session throws `LumoAuthNotFoundException`. |
| `PoppyResource.BuildVerifyBody(publicOrigin, method, target, headers, PoppyVerifyOptions?)` | A static function that builds the JSON body of a verification call. It sends nothing. |

In `LumoAuth.AspNetCore.Poppy`:

| Member | What it does |
|---|---|
| `app.UsePoppySessions()` | Verifies the requests to marked routes and relays a refusal. A request that cannot be verified gets 503 with a fixed body. |
| `[RequirePoppySession("scope", …)]` | Marks a controller or an action. `Resource` and `AllowReplay` are optional. |
| `.RequirePoppySession("scope", …)`, `.RequirePoppySession(PoppyVerifyOptions)` | Marks a minimal API endpoint or a route group. |
| `HttpContext.GetPoppyVerification()` | Returns the `PoppyVerification` of the current request, or null on a route that is not marked. |
| `HttpResponse.WritePoppyRefusalAsync(refusal)` | Relays a refusal unchanged. |
| `LumoAuthPoppyOptions.PublicOrigin` | The address that personal agents call (`LumoAuth:Poppy:PublicOrigin`). `.AddPoppySessions(o => …)` sets it in code. |

### Other entry points

| Type | Namespace | What it does |
|---|---|---|
| `LumoAgent` | `LumoAuth` | An agent client with its own token. |
| `JitContext` | `LumoAuth` | Runs one JIT task. |
| `DelegationChain` | `LumoAuth` | Manages consent and delegated tokens for each session. |
| `AuthorizationCodeFlow` | `LumoAuth.Web` | Signs users in with the authorization-code flow and PKCE. |
| `AAuthClient`, `AAuthKeys`, `AAuthSigner` | `LumoAuth.AAuth` | Agent keys, request signing and AAuth token flows. |
| `AAuthVerifier`, `JwksCache` | `LumoAuth.AAuth` | Verify AAuth tokens on a resource server. |

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `LumoAuthAuthenticationException` (401) on an `Abac`, `Agents`, `Approvals` or `Jit` call made with an API key | Organization API keys work only on the admin API, client registration and the authorization check family. | Call ABAC with a user access token. Call the agent routes with `LumoAgent`. |
| `LumoAuthPermissionDeniedException` with `RequiredScopes` `["authz:read"]` from `Permissions.ListAsync` | The token lacks `authz:read`. An API key can never hold it. | Use a user access token, and request `authz:read` at sign-in. |
| `LumoAuthPermissionDeniedException` with `RequiredScopes` `["abac:read"]` or `["jit:approve"]` | The user token lacks that scope. | Allow the scope on the OAuth client and request it at sign-in. |
| A 403 with the code `INSUFFICIENT_PERMISSIONS` on a check that uses `CheckOptions.ForUser` or `ForAgent` | The credential cannot ask about other subjects. | Give the API key the `authz:check` scope, or check with the user's own token. |
| A 404 with the code `SUBJECT_NOT_FOUND` on a check that uses `CheckOptions.ForUser` | The ID is not a LumoAuth user ID in this organization. An email address or your application's own user ID gives this error. | Pass the user's LumoAuth ID, the `sub` of the user's tokens. |
| `LumoAuthValidationException` from `Abac.CheckBulkAsync` about one environment | The checks carry different `Context` values. The server applies one environment to every check in a bulk call. | Pass one environment as the second argument, or make separate `CheckAsync` calls. |
| `Agents.MeAsync` returns an empty `Capabilities` list | The call used a user token without `authz:read`. | Request `authz:read`, or call it as the agent. |
| `[RequireAbac]` always denies, and the log says that the request has no user access token | The scheme saved no user token, and the request has no `Authorization: Bearer` header. | Use a LumoAuth scheme that saves tokens (`SaveTokens`), and request `abac:read`. |
| `[RequireAbac]` always denies with a 403 from LumoAuth in the log | The user token lacks `abac:read`. | Allow `abac:read` on the OAuth client and request it at sign-in. |
| `invalid_grant` from a token exchange | The declared token type does not match the token. Or the subject is no longer active, or it is a JIT task token. | Declare the right `SubjectTokenType`, and exchange an active user's or agent's token. |
| `invalid_request` from an on-behalf-of exchange with a refresh token | A refresh token cannot be the subject when an agent acts for a user. | Exchange the user's access token or ID token. |
| A 403 with `test_token_not_accepted` from `Approvals.CreateAsync` | The agent used a portal test token. | Use the agent's real credentials. |
| `LumoAuthApprovalNotDeliveredException` from `Approvals.RequireAsync`, or `IsEmailFallbackSent` from `CreateAsync` | The user has no enrolled push device. With the `Reason` `email_fallback_sent`, an email notice went out. With `no_enrolled_device`, the email failed too. | Ask the user to enroll the LumoAuth mobile app, then retry. |
| `LumoAuthValidationException` "invalid MCP server ID" from `Mcp.TokenAsync` | The server ID is not an absolute http(s) URL. | Pass the MCP server's https URL, for example `https://mcp.example.com/mcp`. |
| `LumoAuthValidationException` "invalid MCP server ID" from `Mcp.AuthorizeToolAsync` | You passed the server's URL. The per-tool check needs the registered server ID. | Pass the ID, for example `mcp_0123456789abcdef01234567`. |
| A 403 with `insufficient_scope` or `forbidden` from `Mcp.AuthorizeToolAsync` | The token lacks `mcp:authorize`, or its client is not a tool authorizer of this MCP server. | Request `mcp:authorize`, and add the client to the server's tool authorizers. |
| A 403 with `insufficient_scope` from a `lumo.Poppy` call | The application lacks the `poppy:verify` scope. | Add `poppy:verify` to the application's allowed scopes under **Applications**. |
| A 401 with `invalid_client` from a `lumo.Poppy` call | The client ID or secret is wrong, or the application is not a confidential application of this organization. | Set `ClientId` and `ClientSecret` to a confidential application of the organization in `OrgId`. |
| Every request of a personal agent is refused with `invalid_session`, and the description names the URL (`htu`) | The URL that you sent differs from the address that the personal agent called. | Set `LumoAuth:Poppy:PublicOrigin` to the public address, with the base path if a proxy removes one. |
| `LumoAuthRateLimitException` | Too many requests. | Wait for `RetryAfter`, then retry. |
| `LumoAuthConfigException` at construction | No credential, no agent client ID or secret, or no `OrgId` for a call under `/orgs/{orgId}`. | Set the options or the environment variables in [Configuration](#configuration). |
| Every call answers 404 and your organization has its own domain | The domain is set as `BaseUrl`, so the SDK still sends paths with `/orgs/{orgId}`. A custom domain does not serve those paths. | Set `CustomDomain` (or `LUMOAUTH_CUSTOM_DOMAIN`) to the domain. |

## Versioning and compatibility

The SDK version is set once in `Directory.Build.props` (`LumoAuthVersion`) and both packages share it. The latest version is on [NuGet](https://www.nuget.org/packages/LumoAuth), and `dotnet add package LumoAuth` installs it. The SDK needs LumoAuth server API 1.0.0 or newer. Changes are listed in [CHANGELOG.md](CHANGELOG.md), and the [`release-notes`](release-notes) folder describes each release.

The SDK follows the shared [`sdk-contract`](../sdk-contract). It defines the routes, error codes, environment variables and signing test vectors that every LumoAuth SDK uses. `Routes.cs` is generated from the contract, and CI checks that it is current. The other SDKs are [JS/TS](../sdk-js), [Python](../sdk-python), [Go](../sdk-go), [PHP](../sdk-php) and [Java](../sdk-java).

Design choices to know about:

- **Records keep the full answer.** Open-ended response records implement `IRawPayload<T>` and keep every field that the server sent in `Raw`, so a new server field is never lost. A null list or dictionary from the server becomes empty.
- **Async only.** There are no synchronous wrappers. Methods that answer a question (`CheckAsync`, `IsAllowedAsync`, `HasCapabilityAsync`) return `bool`. Methods named `Require…` throw.
- **No global state.** Clients are explicit objects. Build them once and share them.

## Development

You need the .NET 8 SDK.

```bash
dotnet test                                                 # unit and contract tests; contract tests skip when ../sdk-contract is missing
python3 ../sdk-contract/scripts/gen-csharp-routes.py        # regenerate src/LumoAuth/Routes.cs
python3 ../sdk-contract/scripts/parity-report.py            # the cross-SDK release check
dotnet pack LumoAuth.sln -c Release -o out/                 # build both .nupkg files and their .snupkg symbols
```

Without .NET on the machine, run the same commands in the `mcr.microsoft.com/dotnet/sdk:8.0` image with the repository mounted.

```
sdk-csharp/
├── LumoAuth.sln
├── Directory.Build.props             # version, target framework and package metadata for every project
├── src/
│   ├── LumoAuth/                     # the SDK: client, namespaces, agent, JIT, delegation, AAuth, sign-in flow
│   └── LumoAuth.AspNetCore/          # dependency injection, authentication schemes, authorization, health check
└── tests/
    ├── LumoAuth.Tests/               # xunit; FakeServer stands in for LumoAuth
    └── LumoAuth.AspNetCore.Tests/    # integration tests on TestServer
```

Releases follow [`playbooks/sdk-publish-nuget.md`](../playbooks/sdk-publish-nuget.md).

More reading:

- [ASP.NET Core quickstart](https://docs.lumoauth.dev/quickstarts/aspnetcore) and the [SDK overview](https://docs.lumoauth.dev/developer/sdks)
- [AI agent and MCP in five minutes](https://docs.lumoauth.dev/quickstarts/ai-agent-mcp-5min) and [Agent security](https://docs.lumoauth.dev/quickstarts/ai-agent-security)

## Licence

[MIT](LICENSE).

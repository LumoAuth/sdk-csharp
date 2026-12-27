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
- **AI agents.** Agent identities by enrollment, with capabilities and budgets, human approvals, Just-in-Time (JIT) permissions, delegation, MCP tokens, MCP tool checks, receipts for tool calls and AAuth request signing. Your own API can also verify the requests that personal agents send it.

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
  - [Sign in on a device without a browser](#sign-in-on-a-device-without-a-browser)
  - [Push and sign the authorization request (PAR, JAR, JARM)](#push-and-sign-the-authorization-request-par-jar-jarm)
  - [Ask the user to approve one action (`authorization_details`)](#ask-the-user-to-approve-one-action-authorization_details)
  - [Let a user approve a sign-in on another device (CIBA)](#let-a-user-approve-a-sign-in-on-another-device-ciba)
  - [Authenticate an application with a key or an attestation](#authenticate-an-application-with-a-key-or-an-attestation)
  - [Introspect a token](#introspect-a-token)
  - [Register clients from code](#register-clients-from-code)
  - [Use LumoAuth in ASP.NET Core](#use-lumoauth-in-aspnet-core)
  - [Build an AI agent](#build-an-ai-agent)
  - [Use outside APIs through the token vault](#use-outside-apis-through-the-token-vault)
  - [Ask a human for approval](#ask-a-human-for-approval)
  - [Ask a user for authorization (agent CIBA)](#ask-a-user-for-authorization-agent-ciba)
  - [Request Just-in-Time permissions](#request-just-in-time-permissions)
  - [Act on behalf of a user](#act-on-behalf-of-a-user)
  - [Get tokens for MCP servers](#get-tokens-for-mcp-servers)
  - [Call MCP servers with the official MCP SDK](#call-mcp-servers-with-the-official-mcp-sdk)
  - [Authorize MCP tool calls](#authorize-mcp-tool-calls)
  - [Get tokens from another authorization server (Workload Authorization Grant)](#get-tokens-from-another-authorization-server-workload-authorization-grant)
  - [Carry the user and the purpose through a call chain (transaction tokens)](#carry-the-user-and-the-purpose-through-a-call-chain-transaction-tokens)
  - [Get access to another application without a second consent (identity assertions)](#get-access-to-another-application-without-a-second-consent-identity-assertions)
  - [Verify requests from personal agents](#verify-requests-from-personal-agents)
  - [Give an agent a signing key (AAuth)](#give-an-agent-a-signing-key-aauth)
  - [Verify access tokens on your API](#verify-access-tokens-on-your-api)
  - [Verify JIT tokens](#verify-jit-tokens)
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
| Runtime dependencies | `LumoAuth` depends on `BouncyCastle.Cryptography`, which is used for Ed25519 only (AAuth keys, and EdDSA for JWTs and DPoP proofs). RSA and EC keys use the base class library. `LumoAuth.AspNetCore` depends on the ASP.NET Core shared framework and `Microsoft.AspNetCore.Authentication.OpenIdConnect`. |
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

The agent gets its identity by enrollment: no secret goes into a configuration file. The first run prints a link, a code and a key fingerprint. A signed-in person opens the link, checks that the page shows the same fingerprint, and approves. Every later run loads the stored identity and asks nobody.

```bash
export LUMOAUTH_ORG_ID=acme-corp
```

```csharp
using LumoAuth;
using LumoAuth.Models;

using var agent = await LumoAgent.EnrollAsync(new EnrollOptions { Capabilities = ["email:send"] });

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
});                                                        // returns only after Ada approved; throws otherwise

await SendWireAsync(ok.Token);                             // runs only after the approval
```

### Protect an ASP.NET Core API

```json
// appsettings.json
{
  "LumoAuth": {
    "OrgId": "acme-corp",
    "ApiKey": "lmk_...",
    "Audience": "https://api.example.com"
  }
}
```

`Audience` is the Resource URI of your API: the value that a client sends as `resource` when it asks LumoAuth for a token. The bearer scheme accepts only tokens for this audience.

```csharp
// Program.cs
using LumoAuth.AspNetCore;
using LumoAuth.AspNetCore.Authentication;
using LumoAuth.AspNetCore.Authorization;

builder.Services.AddLumoAuth(builder.Configuration);
builder.Services.AddAuthentication(LumoAuthDefaults.BearerScheme).AddLumoAuthBearer();   // reads LumoAuth:Audience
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
| `Timeout` | The timeout for each request, with the time to read the answer. An answer above 32 MiB, or 1 MiB for a discovery document or a key set, throws `LumoAuthNetworkException`. | 30 seconds |
| `HttpClient` | Your own `HttpClient`, for proxies, custom TLS, resilience handlers or instrumentation. The SDK never disposes it. | an internal client with pooled connections |
| `DefaultHeaders` | Headers that are added to every request, such as a trace header. | none |
| `UserAgent` | Replaces the default `lumoauth-dotnet/<version>` user agent. | |
| `TraceparentProvider` | Your source of the W3C `traceparent` header, asked for each request. See [Put LumoAuth's decisions on your traces](#put-lumoauths-decisions-on-your-traces). | `Activity.Current`, then a new trace |
| `SkipCertValidation` | Trusts any TLS certificate. Use it for local development only. | `false` |
| `CredentialOptional` | Lets you build a client without a credential, when you only call endpoints that need none. | `false` |
| `Dpop` | A DPoP signer (`DpopProofSigner.Generate()`). The token of `AccessToken` or `TokenProvider` then travels as `Authorization: DPoP` with a proof, and the token calls of `lumo.Auth` bind the tokens that they get to the key. See [Bind the agent's tokens to a key](#bind-the-agents-tokens-to-a-key-dpop). | none |

The constructor throws `LumoAuthConfigException` when no credential is configured and `CredentialOptional` is false. A `ClientId` with a `ClientSecret` counts as a credential. Two shortcuts cover the common cases: `LumoAuthClient.FromEnvironment()` and `new LumoAuthClient(apiKey, orgId)`.

A `LumoAuthClient` is immutable and safe to share between threads. Build one for each credential and register it as a singleton. `lumo.WithAccessToken(token)` returns a client that has the same connection settings and the given user token.

A value that you give must not be empty. An empty API key, access token or client secret throws, and the SDK does not use the environment or another credential in its place. The same is true for a subject: `CheckOptions.ForUser("")` and an approval request with an empty `OnBehalfOf` throw `LumoAuthValidationException`, and without a subject the check runs for the caller. Leave an option `null` when you do not want to set it. A credential with a line break, a control character or a non-ASCII character is refused too, and the error does not show it.

### `LumoAgent` options

| Option | What it does | Default |
|---|---|---|
| `ClientId` | The agent ID. Required with a client secret or a private key. An enrolled agent takes it from the stored enrollment. | `LUMOAUTH_AGENT_CLIENT_ID` |
| `ClientSecret` | The agent's client secret. An agent has one credential method: a secret, a private key or an API key. | `LUMOAUTH_AGENT_CLIENT_SECRET` |
| `PrivateKey`, `KeyId` | For an agent with the **Private key JWT** identity type: the PEM private key and the `kid` of its registered public key. The agent then signs a client assertion for each token request. | `LUMOAUTH_AGENT_PRIVATE_KEY`, `LUMOAUTH_AGENT_KEY_ID` |
| `ApiKey` | For an agent with the **API key** identity type: its key (`agk_…`). The key is the credential, and the agent requests no token. | `LUMOAUTH_AGENT_API_KEY` |
| `Profile`, `Home` | Which stored enrollment the agent loads when it has no other credential, and the directory of the files. See [Enroll the agent](#enroll-the-agent). | `LUMOAUTH_AGENT_PROFILE` then `default`; `LUMOAUTH_HOME` then `~/.lumoauth` |
| `ClientAssertionSigner` | A signer instead of `PrivateKey`, for a key from a store. | none |
| `Issuer` | The audience of the client assertions. | the organization's issuer |
| `Dpop` | A DPoP signer: the agent's token, its MCP tokens and every request are bound to the key. | none |
| `OrgId`, `BaseUrl`, `CustomDomain` | The same as for `LumoAuthClient`. | `LUMOAUTH_ORG_ID`, `LUMOAUTH_URL`, `LUMOAUTH_CUSTOM_DOMAIN` |
| `Scopes` | The scopes to request in the client-credentials grant. Leave it empty to get the agent's registered defaults. | empty |
| `RedirectUri` | The callback URL that `DelegationChain` uses for user consent. | none |
| `Timeout`, `HttpClient`, `SkipCertValidation`, `UserAgent`, `TraceparentProvider` | The same as for `LumoAuthClient`. | |

### Environment variables

| Variable | ASP.NET Core configuration key | Meaning | Default |
|---|---|---|---|
| `LUMOAUTH_URL` | `LumoAuth:BaseUrl` | LumoAuth region URL | `https://app.lumoauth.dev` |
| `LUMOAUTH_ORG_ID` | `LumoAuth:OrgId` | Organization slug | required for calls under `/orgs/{orgId}`, unless a custom domain is set |
| `LUMOAUTH_CUSTOM_DOMAIN` | `LumoAuth:CustomDomain` | The organization's custom domain. It wins over `LUMOAUTH_URL`. | none |
| `LUMOAUTH_API_KEY` | `LumoAuth:ApiKey` | Organization API key | none |
| `LUMOAUTH_CLIENT_ID` | `LumoAuth:ClientId` | Client ID of a confidential application: for `lumo.Poppy`, transaction tokens, identity assertions, and web sign-in when `LumoAuth:Login:ClientId` is not set | none |
| `LUMOAUTH_CLIENT_SECRET` | `LumoAuth:ClientSecret` | Client secret of that application | none |
| `LUMOAUTH_AUDIENCE` | `LumoAuth:Audience` | The Resource URI of an API that verifies access tokens with `AddLumoAuthBearer` | required for `AddLumoAuthBearer` |
| `LUMOAUTH_AGENT_CLIENT_ID` | `LumoAuth:Agent:ClientId` | The agent's client ID. For a registered agent this is the agent ID. | from the stored enrollment |
| `LUMOAUTH_AGENT_CLIENT_SECRET` | `LumoAuth:Agent:ClientSecret` | The agent's client secret. An enrolled agent has none. | none |
| `LUMOAUTH_AGENT_PRIVATE_KEY` | `LumoAuth:Agent:PrivateKey` | The PEM private key of a private key JWT agent. When it is set, `LUMOAUTH_AGENT_CLIENT_SECRET` is not read. | none |
| `LUMOAUTH_AGENT_KEY_ID` | `LumoAuth:Agent:KeyId` | The `kid` of that key | none |
| `LUMOAUTH_AGENT_API_KEY` | `LumoAuth:Agent:ApiKey` | The key (`agk_…`) of an agent with the API key identity type | none |
| `LUMOAUTH_AGENT_PROFILE` | `LumoAuth:Agent:Profile` | The name of the stored enrollment that the agent loads | `default` |
| `LUMOAUTH_HOME` | `LumoAuth:Agent:Home` | The directory of LumoAuth's files on this machine, such as stored enrollments | `~/.lumoauth` |
| `LUMOAUTH_REPORT_USAGE` | `LumoAuth:Agent:ReportUsage` | `1` or `true` switches usage tracking of the agent on | off |
| `LUMOAUTH_AGENT_ID` | none | The agent ID for `WorkloadAttestationRequest.ForConfiguredAgent` | none |

Every LumoAuth SDK reads the same variables, so one `.env` file can serve services that are written in different languages. An option that you set in code always wins over the environment.

In ASP.NET Core, each value can be set in two forms. The first form is a member of the `LumoAuth` section: `"LumoAuth": { "OrgId": "acme-corp" }` in `appsettings.json`, or the environment variable `LumoAuth__OrgId`. The second form is the standard name: the environment variable `LUMOAUTH_ORG_ID`, or a key of that name in any configuration source, such as user secrets. The section wins when both are set.

The public origin for personal agents has no `LUMOAUTH_*` variable. Set it in code, or in ASP.NET Core configuration under `LumoAuth:Poppy:PublicOrigin`.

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

The SDK sends the choice as `"subject": {"type": "user", "id": "…"}`. A check about another subject needs the `authz:check` scope (an API key can hold it). Without either one, the server answers 403 with the code `INSUFFICIENT_PERMISSIONS`. An ID that the organization does not have gets a 404 with the code `SUBJECT_NOT_FOUND`. Each answer carries `SubjectType` and `SubjectId`, so you can confirm which subject was checked.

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

An application with a FAPI 2 profile (**FAPI 2.0 Message Signing** in the portal) needs a pushed and signed request, a key instead of a secret, a signed answer and DPoP-bound tokens. `AuthorizationCodeFlow` does all of it. Start the login with `StartAsync`, because the flow calls LumoAuth before the browser goes there:

```csharp
using var signer = ClientAssertionSigner.FromPem(privateKeyPem, keyId: "app-2026-11");   // its public JWK is on the application
using var dpop = DpopProofSigner.Generate();                                              // or FromPem, to share it across servers

var flow = new AuthorizationCodeFlow(lumo, clientId, "https://app.example.com/callback")
{
    Client = ClientAuthentication.PrivateKeyJwt(clientId, signer),
    UsePushedAuthorization = true,
    RequestObjectKey = signer.Key,
    ResponseMode = "jwt",
    Dpop = dpop,
    Scope = "openid profile email offline_access",
};
AuthorizationCodeFlow.PendingLogin pending = await flow.StartAsync(returnTo);   // the URL carries only client_id and request_uri
```

- `Client` authenticates the pushed request, the code exchange, the refresh and the revocation. The flow signs a new assertion for each request.
- With `ResponseMode` `jwt`, `query.jwt` or `form_post.jwt`, the callback carries one signed `response` parameter. `CompleteAsync` verifies it before it uses the code and the state. An answer that is not signed fails with `LumoAuthTokenException`. With a `form_post` mode, pass the posted form instead of the query.
- With `Dpop`, the pushed request, the code exchange, the refresh and UserInfo carry DPoP proofs, so the user's tokens are bound to the key. LumoAuth may ask for a nonce (`use_dpop_nonce`). The flow then retries once, with a new assertion. `ClientFor(user)` sends the bound token with the DPoP scheme and a proof.
- `RefreshAsync` keeps the refresh token and the ID token when LumoAuth's answer has none, so a later sign-out can still send `id_token_hint`.

Without a `*.jwt` mode, `CompleteAsync` refuses an `iss` parameter that names another issuer (RFC 9207).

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

### Sign in on a device without a browser

A CLI, a TV app or an agent on a server has no browser for the sign-in page. The device authorization grant (RFC 8628) shows the person a short code, and the person enters it on another device. The application must allow the device grant.

```csharp
DeviceAuthorization device = await lumo.Auth.DeviceAuthorizationAsync(new DeviceAuthorizationRequest
{
    ClientId = clientId,                                  // a public client
    Scopes = ["openid", "profile", "offline_access"],
});
Console.WriteLine($"Open {device.VerificationUri} and enter {device.UserCode}");

TokenResponse tokens = await lumo.Auth.PollDeviceTokenAsync(device, new TokenPollOptions { ClientId = clientId });
```

`PollDeviceTokenAsync` waits the interval that LumoAuth names (5 seconds when it names none) before each request. It keeps polling while the person has not answered, waits 5 seconds longer after each `slow_down`, and stops when the code expires. A person who refuses gives `LumoAuthApprovalDeniedException`; an expired code gives `LumoAuthApprovalTimeoutException`. `OAuthError` says which answer it was (`access_denied`, `expired_token`, or `deadline` when the SDK stopped waiting). Pass a `CancellationToken` to stop earlier.

A confidential client authenticates both calls: set `Client = ClientAuthentication.SecretBasic(clientId, clientSecret)` in the request and in the poll options. `VerificationUriComplete` holds the address with the code filled in, for a link or a QR code. `DeviceCode` is a credential: keep it out of logs (`ToString()` hides it).

### Push and sign the authorization request (PAR, JAR, JARM)

With pushed authorization requests (RFC 9126), the application sends the parameters of the sign-in to LumoAuth first, and the browser carries only `client_id` and a `request_uri`. An application that has **Require PAR** on must sign in this way, and so must every FAPI profile.

```csharp
var pkce = Pkce.Generate();
var request = new AuthorizationUrlRequest(clientId, "https://app.example.com/callback") { State = state, CodeChallenge = pkce.Challenge };

PushedAuthorization pushed = await lumo.Auth.PushAuthorizationRequestAsync(request, ClientAuthentication.SecretBasic(clientId, clientSecret));
return Results.Redirect(lumo.Auth.AuthorizationUrl(clientId, pushed.RequestUri));
```

A public client leaves out the client authentication and sends its client ID only. The callback is the usual one: check the `state`, then exchange the code with `ExchangeCodeAsync`. `request_uri` works once and expires after `ExpiresIn` seconds.

A signed request object (JAR, RFC 9101) puts the same parameters in a JWT that the application signs. Register the key's public JWK on the application first (`key.Jwks`):

```csharp
using var key = JwtSigningKey.FromPem(privateKeyPem, keyId: "app-2026-11", algorithm: "PS256");
string requestObject = lumo.Auth.CreateRequestObject(request with { ResponseMode = "jwt" }, new RequestObjectOptions { Key = key });
PushedAuthorization pushed = await lumo.Auth.PushAuthorizationRequestAsync(clientId, requestObject, ClientAuthentication.SecretBasic(clientId, clientSecret));
```

The request object has the header `typ: oauth-authz-req+jwt` and the key's `alg` and `kid`. Its claims are the authorization parameters with `iss` = the client ID, `aud` = the organization's issuer, `iat`, `nbf`, `exp` (5 minutes later by default, 10 at most) and a random `jti`. `JwtSigningKey` signs with ES256, ES384, ES512, EdDSA, RS256 to RS512 and PS256 to PS512; LumoAuth accepts the RSA and EC ones for request objects.

With `ResponseMode = "jwt"` (or `query.jwt`, `fragment.jwt`, `form_post.jwt`), LumoAuth signs its answer too (JARM). The callback then carries one `response` parameter. Verify it before you use the code:

```csharp
AuthorizationResponse answer = await lumo.Auth.VerifyAuthorizationResponseAsync(query["response"], new AuthorizationResponseOptions
{
    ClientId = clientId,
    ExpectedState = state,
});
if (answer.IsError) { /* answer.Error, answer.ErrorDescription */ }
TokenResponse tokens = await lumo.Auth.ExchangeCodeAsync(new CodeExchangeRequest(answer.Code!, redirectUri, clientId) { Client = client, CodeVerifier = pkce.Verifier });
```

The check reads the organization's keys from its discovery document and keeps them. It refuses `alg: none` and HMAC, a signature that does not verify, another `iss`, an `aud` that is not your client ID, an expired response, a JWT without `code` or `error`, and another `state`. A refusal is a `LumoAuthTokenException` whose `Reason` names the check.

### Ask the user to approve one action (`authorization_details`)

A scope such as `payments` is broad. With `authorization_details` (RFC 9396), the sign-in names the exact action, for example the payment of one invoice, and the person approves that action. Each entry is an object with a `type` and the RFC 9396 fields that the type allows: `actions`, `locations`, `datatypes`, `identifier` and `privileges`. The organization defines its types, and each application may ask only for the types that it allows.

```csharp
object[] details =
[
    new { type = "payment_initiation", actions = new[] { "initiate" }, locations = new[] { "https://bank.example/payments" }, identifier = "INV-2026-11-28" },
];
var request = new AuthorizationUrlRequest(clientId, redirectUri) { State = state, CodeChallenge = pkce.Challenge, AuthorizationDetails = details };
```

Every call that starts a user authorization takes the same list:

| Call | Where it sends the list |
|---|---|
| `AuthorizationUrl(request)`, `PushAuthorizationRequestAsync(request, …)` | a query or form parameter, as JSON text |
| `CreateRequestObject(request, …)` | a JSON array claim in the signed request object |
| `DeviceAuthorizationRequest.AuthorizationDetails` | a form parameter, as JSON text |
| `AuthorizationCodeFlow.AuthorizationDetails` (every login), or `StartAsync(returnTo, details)` (one login) | the authorization request, pushed or not |
| ASP.NET Core: `LumoAuthLoginOptions.AuthorizationDetails` (every sign-in), or `properties.SetAuthorizationDetails(details)` on the challenge (one sign-in) | the authorization request, pushed or not |

An application's CIBA request (`BackchannelAuthorizeAsync`) does not take the list: LumoAuth would ignore it there, so the SDK refuses `authorization_details` in its `Extra` parameters. To ask a person to approve one action of an agent, use [an approval request](#ask-a-human-for-approval).

The SDK checks only that each entry is an object with a non-empty string `type`, and throws `LumoAuthValidationException` before it sends anything otherwise. LumoAuth checks the rest. An empty list sends nothing.

What the person approved comes back in `TokenResponse.AuthorizationDetails`, `TokenIntrospection.AuthorizationDetails` and the access-token verifier's `AccessTokenClaims.AuthorizationDetails`. Each is a list of `JsonElement` objects that keeps every field, also the ones that the SDK does not know. Check these entries, not the ones that you asked for, before you act.

A refresh keeps the whole approval. To get a token for part of it, name that part:

```csharp
var forPayment = await flow.RefreshAsync(user, [details[0]]);          // or RefreshTokenRequest.AuthorizationDetails
var plain = await flow.RefreshAsync(user, Array.Empty<object>());      // a token without authorization_details
```

`CodeExchangeRequest.AuthorizationDetails` works the same for the code exchange. Leave the property null to get everything that the person approved.

LumoAuth refuses an unknown type, a type that the application may not ask for, a field that the type does not allow, and a refresh that asks for more than the person approved. The error code is `invalid_authorization_details`:

- A call to LumoAuth (PAR, device authorization, a token request) throws `LumoAuthApiException` with that `Code` and `StatusCode` 400.
- At the authorization endpoint, LumoAuth sends the browser back with the error, and `CompleteAsync` throws `LumoAuthAuthenticationException` with that `Code`.
- In ASP.NET Core with pushed requests, the sign-in does not start. The browser gets 502, and the log names the error code.

### Let a user approve a sign-in on another device (CIBA)

With OpenID CIBA, an application such as a call centre or a back office names the user. LumoAuth then asks the user to approve the sign-in on their own device: by push, or by an email that links to the organization's sign-in requests page. The application must have CIBA turned on and be confidential.

```csharp
var client = ClientAuthentication.SecretBasic(clientId, clientSecret);
BackchannelAuthentication started = await lumo.Auth.BackchannelAuthorizeAsync(new BackchannelAuthenticationRequest
{
    LoginHint = "ada@acme.com",
    Scopes = ["openid", "profile"],
    BindingMessage = "Order 7741",                       // the user sees the same text
}, client);

TokenResponse tokens = await lumo.Auth.PollBackchannelTokenAsync(started, new TokenPollOptions { Client = client });
```

Name the user with exactly one of `LoginHint`, `IdTokenHint` or `LoginHintToken`. Polling follows the rules of the device grant: the interval of the answer, 5 seconds more after `slow_down`, `LumoAuthApprovalDeniedException` when the user refuses and `LumoAuthApprovalTimeoutException` when the request expires. LumoAuth answers the request for an unknown user like the one for a known user, so that nobody can test which accounts exist; polling it ends with `invalid_grant` (a `LumoAuthApiException`).

### Authenticate an application with a key or an attestation

Token requests, PAR, introspection, device authorization and CIBA accept a `ClientAuthentication`:

| Method | Factory |
|---|---|
| `client_secret_basic` | `ClientAuthentication.SecretBasic(clientId, clientSecret)` |
| `client_secret_post` | `ClientAuthentication.SecretPost(clientId, clientSecret)` |
| `private_key_jwt` | `ClientAuthentication.PrivateKeyJwt(clientId, signer)`, or `PrivateKeyJwt(clientId, () => yourAssertion())` |
| `attest_jwt_client_auth` | `ClientAuthentication.Attestation(attestationJwt, instanceKey)` |
| a public client | `ClientAuthentication.PublicClient(clientId)` |

For `private_key_jwt`, `ClientAssertionSigner` signs the assertion: header `typ: client-authentication+jwt`, `alg` and `kid`; claims `iss` = `sub` = the client ID, `aud` = the organization's issuer alone, `iat`, `exp` (60 seconds later by default, 10 minutes at most) and a random `jti`. Register `signer.Jwks` (the public key only) on the application and keep `signer.ExportPrivateKeyPem()` in your secret store.

```csharp
using var signer = ClientAssertionSigner.FromPem(privateKeyPem, keyId: "app-2026-11");
TokenResponse token = await lumo.Auth.ClientCredentialsAsync(ClientAuthentication.PrivateKeyJwt(clientId, signer), ["reports:read"]);
```

`CodeExchangeRequest`, `RefreshTokenRequest` and `TokenExchangeRequest` take the same object in `Client`.

With attestation-based client authentication, your attester issues an attestation JWT for the app instance, and the instance proves that it holds the key that the attestation names. The SDK sends the attestation as it is in `OAuth-Client-Attestation`, and puts the client ID in the body. It signs a new proof for `OAuth-Client-Attestation-PoP`: `typ: oauth-client-attestation-pop+jwt`, `iss` = the client ID, `aud` = the organization's issuer, `iat`, `exp`, `jti`, and `challenge` when you pass one. `lumo.Auth.ClientAttestationHeaders(...)` returns the two headers for requests that you send yourself.

LumoAuth accepts each assertion and each proof once. The SDK signs a new one for every request, also for the second attempt after a `use_dpop_nonce` answer. A function that you pass to `PrivateKeyJwt` is called for each attempt, so it must sign a new assertion each time.

### Introspect a token

An API that receives opaque tokens asks LumoAuth about each one (RFC 7662):

```csharp
TokenIntrospection info = await lumo.Auth.IntrospectAsync(token, ClientAuthentication.SecretBasic(apiClientId, apiClientSecret));
if (!info.Active) { return Results.Unauthorized(); }
// info.Sub, info.Scopes, info.ClientId, info.Aud, info.ExpiresAt, info.Act, and every member in info.Raw
```

`Active` false is a normal answer, not an exception: the token is unknown, expired or revoked, or it was issued to another client. LumoAuth answers `Active` true only to the client that the token was issued to, or to an API in its `aud`. A public client cannot introspect. For `at+jwt` access tokens you can [verify them locally](#verify-access-tokens-on-your-api) instead.

### Register clients from code

An MCP client or an agent can register its own OAuth client (RFC 7591):

```csharp
ClientRegistration registered = await lumo.Auth.RegisterClientAsync(new ClientMetadata
{
    ClientName = "Invoice CLI",
    ApplicationType = "native",
    RedirectUris = ["http://127.0.0.1:8765/callback"],
    TokenEndpointAuthMethod = "client_secret_basic",
}, initialAccessToken);

ClientRegistration stored = await lumo.Auth.GetClientConfigurationAsync(registered.ClientId, registered.RegistrationAccessToken!);
```

With an initial access token, the request carries it as a bearer token. Without one, it carries the client's own credential: an API key with `admin:clients:register` can register, and so can anybody where the organization allows open registration. `ClientSecret` and `RegistrationAccessToken` are shown once; keep them in a secret store. `ToString()` hides both. `Extra` takes any other RFC 7591 member.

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

Every value that the section leaves unset comes from its standard name, such as `LUMOAUTH_ORG_ID`. The integration reads that name in the application's configuration first and in the environment second. See [Environment variables](#environment-variables). You can also configure in code: `AddLumoAuth(o => { ... }).AddAgent(o => { ... })`.

`ClientId` and `ClientSecret` name a confidential application. The routes that personal agents call use them, and so do the transaction token and identity assertion calls. The `Poppy` section is only for the routes that personal agents call. See [Verify requests from personal agents](#verify-requests-from-personal-agents).

| What you get | Registered by | When |
|---|---|---|
| `LumoAuthClient` singleton | `AddLumoAuth` | always |
| `LumoAgent` singleton | `AddLumoAuth` or `.AddAgent()` | when `LumoAuth:Agent` exists, or when `LUMOAUTH_AGENT_CLIENT_ID`, `LUMOAUTH_AGENT_CLIENT_SECRET`, `LUMOAUTH_AGENT_PRIVATE_KEY` or `LUMOAUTH_AGENT_API_KEY` is set. An enrolled agent needs `.AddAgent()`. |
| `AAuthClient` singleton | `AddLumoAuth` or `.AddAAuthClient()` | when `LumoAuth:AAuth` exists |
| `ILumoAuthorization` (scoped) | `AddLumoAuth` | always |
| `[RequirePermission]`, `[RequireRelation]`, `[RequireAbac]` and the matching endpoint methods | `AddLumoAuth` | always |
| Access tokens for your API verified and turned into a `ClaimsPrincipal` | `AddAuthentication().AddLumoAuthBearer()` with an audience | when you add it |
| OpenID Connect sign-in with a cookie session | `AddLumoAuthWebAppAuthentication()` | when you add it and set `LumoAuth:Login:ClientId` |
| A `lumoauth` health check entry | `AddHealthChecks().AddLumoAuth()` | when you add it |
| `[RequirePoppySession]` and `.RequirePoppySession()` for routes that personal agents call | `app.UsePoppySessions()` | when you add it and set `LumoAuth:Poppy:PublicOrigin` |

The SDK sends its requests through the named `HttpClient` called `LumoAuth`. To add retries and circuit breaking, configure that client: `services.AddHttpClient(LumoAuthDefaults.HttpClientName).AddStandardResilienceHandler()`.

#### Protect an API with bearer tokens

```csharp
builder.Services.AddAuthentication(LumoAuthDefaults.BearerScheme)
    .AddLumoAuthBearer(o => o.Audience = "https://api.example.com");
builder.Services.AddAuthorization();
```

The handler verifies each access token in your application, with the organization's public keys. It makes no request to LumoAuth for a token: it reads the keys and keeps them for ten minutes. A token is accepted when all of these hold:

- It is a signed JWT with the type `at+jwt` (or its long name `application/at+jwt`) and an asymmetric algorithm, and the signature fits one of the organization's keys.
- Its issuer is your organization, and it has not expired.
- Its `aud` contains your audience. A token for another API of your organization is refused, and so is a token for LumoAuth's own API.
- It is not a test token from the portal.
- When the token is DPoP-bound (`cnf.jkt`), the request uses `Authorization: DPoP` and carries a proof for this request: the same key, the method, the address, an `iat` within 60 seconds, the hash of the token and a `jti` of 16 to 512 characters that was not used before.

**The audience is required when you call `AddLumoAuthBearer`.** Set it in one of three places. The first one that has a value is used:

1. `AddLumoAuthBearer(o => o.Audience = "https://api.example.com")`
2. The configuration key `LumoAuth:Audience`
3. The environment variable `LUMOAUTH_AUDIENCE`

The audience is the Resource URI of your API. A client names it as `resource` when it asks LumoAuth for a token, and LumoAuth puts it into the token's `aud`. For a registered MCP server it is the server's Resource URI. An application that adds the bearer scheme without an audience does not start: it throws `LumoAuthConfigException`, and the message names the three places. There is no default audience, and the check cannot be switched off. An application that only signs users in with OpenID Connect and does not call `AddLumoAuthBearer` needs no audience.

The principal comes from the verified claims of the token. Its name is the `sub` claim. Each scope becomes a `scope` claim, each agent capability a `capability` claim, and an agent's ID the `agent_id` claim. `client_id` keeps its name. The actor chain (`act`) and `authorization_details` are JSON claims. Every other claim of the token keeps its own name.

```csharp
app.MapGet("/orders", (ClaimsPrincipal user) => user.HasScope("orders:read") ? Results.Ok() : Results.Forbid())
   .RequireAuthorization();
app.MapPost("/orders", () => Results.Ok())
   .RequireAuthorization(p => p.RequireClaim(LumoAuthDefaults.ScopeClaimType, "orders:write"));
```

| Option | Meaning |
|---|---|
| `Audience` | The Resource URI of this API. Required. |
| `RequiredScopes` | Scopes that every request must carry, compared exactly. A token without one of them gets 403. |
| `RequireDpop` | Refuses every token that is not DPoP-bound. |
| `PublicOrigin` | The public origin of this API, such as `https://api.example.com`, for the address check of a DPoP proof. Set it behind a proxy that changes the scheme or the host. The default is the scheme and host of the request. |
| `DpopReplayCache` | Where the `jti` values of DPoP proofs are remembered. The default is a bounded cache in the memory of the process. Share one when several instances serve the API. A proof is refused when the cache cannot record it. |
| `DpopProofMaxAge` | How old a DPoP proof may be. The default is 60 seconds, and the highest value is 300 seconds. A higher value stops the application at start-up. |
| `ResourceMetadataUrl` | The address of this API's protected resource metadata (RFC 9728). When it is set, every 401 carries `resource_metadata="…"` in `WWW-Authenticate`. |
| `SaveToken` | Keeps the verified token for calls that your API makes as the caller (`HttpContext.GetTokenAsync("access_token")`). On by default. |
| `UserInfoClaims` | Adds the claims of LumoAuth's UserInfo endpoint to the principal. Off by default. See below. |

The answers to a refused request say as little as possible:

- **401** with `WWW-Authenticate: Bearer realm="LumoAuth", error="invalid_token"` for every token that fails a check. The scheme in the header is `DPoP` for a bound token. The answer never says which check failed, and it never contains the token. The log has the reason code, such as `TOKEN_WRONG_AUDIENCE`.
- **403** with `error="insufficient_scope"` and the scope list, when the token lacks one of `RequiredScopes`.
- **503** with the body `{"error":"temporarily_unavailable"}` when the organization's keys cannot be read. No token is accepted meanwhile.
- **401** with `WWW-Authenticate: Bearer realm="LumoAuth"` for a request without a token on a route that requires one.

An opaque token is refused, because it cannot be verified locally.

`UserInfoClaims = true` asks LumoAuth's UserInfo endpoint about a token after it passed every check above, and adds what the token did not carry: the email address, the name and the roles. UserInfo never decides whether a token is valid for your API. When UserInfo names another subject or refuses the token, the request gets 401. LumoAuth answers UserInfo only for a token that its own API accepts. A token whose audience is a URL outside LumoAuth is not such a token, and neither is a DPoP-bound token, so the option adds nothing for them. Prefer claims in the token: turn on the JWT claims that you need in the application's token settings.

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

`AddLumoAuthBearer(o => o.PermissionsAsClaims = true)` also adds a `permission` claim for each granted permission. It makes one extra request per token, after the token passed the local checks, and the token needs the `authz:read` scope. Like `UserInfoClaims`, it works only for a token that LumoAuth's own API accepts. If that request fails because LumoAuth cannot be reached, the endpoint answers 503.

#### Sign users in with OpenID Connect

```csharp
builder.Services.AddLumoAuth(builder.Configuration);
builder.Services.AddLumoAuthWebAppAuthentication(builder.Configuration);   // reads LumoAuth:Login
```

This call registers a cookie session as the default scheme and LumoAuth as the OpenID Connect challenge. The handler uses the authorization-code flow with PKCE, reads the discovery document at `{BaseUrl}/orgs/{OrgId}/api/v1/.well-known/openid-configuration`, and saves the tokens for later checks. Register `https://your-app/signin-lumoauth` as a redirect URI on the OAuth client. A signed-out request to an `[Authorize]` endpoint is redirected to LumoAuth.

LumoAuth accepts a `state` of at most 255 characters. So the handler keeps its sign-in data (the return address, the PKCE verifier and the correlation ID) on the server, encrypted, and sends only a 32-character key as `state`. The data waits in the app's `IDistributedCache` until the person comes back, at most for the handler's `RemoteAuthenticationTimeout` (15 minutes by default), and each key works once. When the app registers no `IDistributedCache`, the SDK adds an in-memory one. An app that runs on more than one server needs a shared cache, such as Redis or SQL Server, and shared data protection keys. To keep the sign-in data some other way, set `StateDataFormat` in the `configure` callback.

To sign out, call `SignOutAsync` with no scheme (or with `LumoAuthDefaults.OpenIdConnectScheme`). It ends both sessions: it removes the app's cookie, then sends the browser to LumoAuth, which ends its own session and sends the browser back to `https://your-app/signout-callback-lumoauth`. Add that address to the application's **Post-logout redirect URIs** in the portal (**Configuration** tab, **Logout** section). Otherwise the person stays on LumoAuth's "You have been logged out" page.

Every sign-out also revokes the refresh token of the session, and with it the access tokens issued with it. This includes a sign-out of the app's cookie alone (`SignOutAsync(LumoAuthDefaults.CookieScheme)`), which leaves the LumoAuth session open. If LumoAuth cannot be reached within 5 seconds, the person is signed out all the same, and a message is in the `LumoAuth.AspNetCore.SignOut` log. With `SaveTokens = false` the app holds no token, so there is nothing to revoke.

`MapLumoAuthSignOut` adds a sign-out route that does this, and that another site cannot trigger:

```csharp
app.MapLumoAuthSignOut();                                   // GET and POST /logout
app.MapLumoAuthSignOut("/account/sign-out", o => o.RedirectUri = "/goodbye");
```

- A `GET` signs the person out at once when the browser says that the request comes from the app itself, or from a typed address or a bookmark (`Sec-Fetch-Site: same-origin` or `none`). A link or an image on another site (or a browser that sends no `Sec-Fetch-Site`) gets a small page instead. It asks "Do you want to sign out?", and its button posts to the same route. Until then nothing changes.
- A `POST` signs out when it carries ASP.NET Core's antiforgery token. The page above sends one, and so does a Razor form with the form tag helper. A `fetch` call from your own pages sends the token in the `RequestVerificationToken` header. Any other `POST` gets 403.
- To let one of your other sites sign people out with a plain `POST`, add its origin: `o.AllowedOrigins.Add("https://portal.example.com")`. The list is empty by default.

Without this route, a site that a signed-in person visits could sign them out of your app and of LumoAuth. That is a known first step of attacks that then sign the person in to the attacker's account. A route of your own, such as `app.MapPost("/logout", …)`, has this problem unless it checks the antiforgery token.

The `/signout-oidc` path is the handler's front-channel logout endpoint, which LumoAuth calls when the person signs out somewhere else. The handler accepts it only for the session that LumoAuth names (`sid`).

An app that only signs people in, and calls no API with its own credential, needs no API key. Set `CredentialOptional` to `true` (`LumoAuth:CredentialOptional` in configuration, or `AddLumoAuth(o => o.CredentialOptional = true)`). Without a credential and without that setting, `LumoAuthClient` cannot be created: the first request that needs it (the bearer scheme needs it for each bearer request) throws `LumoAuthConfigException`.

The `Login` section accepts `ClientId`, `ClientSecret`, `Scopes` (default `openid`, `profile`, `email`), `CallbackPath` (default `/signin-lumoauth`), `SignedOutCallbackPath`, `SignedOutRedirectUri`, `GetClaimsFromUserInfoEndpoint`, `SaveTokens`, and for [PAR and FAPI 2](#sign-in-with-fapi-2) `UsePushedAuthorization`, `PrivateKey`, `KeyId`, `SigningAlgorithm`, `UseSignedRequestObject`, `ResponseMode`, `UseDpop` and `DpopPrivateKey`. In code, `AuthorizationDetails` names what every sign-in asks the person to approve ([`authorization_details`](#ask-the-user-to-approve-one-action-authorization_details)); for one sign-in, call `properties.SetAuthorizationDetails(details)` on the challenge's `AuthenticationProperties`. Add `authz:read` to `Scopes` when the app lists the user's permissions or reads roles from `Agents.MeAsync`. Add `abac:read` when the app uses `[RequireAbac]`.

If your app already calls `AddAuthentication` and registers a cookie scheme, use `.AddLumoAuthOpenIdConnect()` on the `AuthenticationBuilder` instead.

For an application with **Require PAR** on, or for FAPI, set `UsePushedAuthorization` (`LumoAuth:Login:UsePushedAuthorization`). Every sign-in is then pushed to LumoAuth first, and the browser carries only `client_id` and a `request_uri`:

- With the OpenID Connect handler of ASP.NET Core 9 and newer (the app references `Microsoft.AspNetCore.Authentication.OpenIdConnect` 9 or newer), the option sets the handler's own `PushedAuthorizationBehavior` to `Require`, and the handler pushes. Note that this handler pushes by default (`UseIfAvailable`) whenever the discovery document names a PAR endpoint, which LumoAuth's does. Set `PushedAuthorizationBehavior.Disable` in the `configure` callback to turn that off.
- With the ASP.NET Core 8 handler, which has no such switch, the integration pushes the request itself, in the handler's redirect event. It sends the client secret in the body, or the client ID alone for a public client. The integration's state format keeps the sign-in data under a key that only the pushed request carries, so the redirect (or, with `AuthenticationMethod = FormPost`, the form post) carries nothing but `client_id` and `request_uri`. When LumoAuth refuses the push, the sign-in does not start and the browser gets 502. When LumoAuth cannot answer, the browser gets 503. The log says why. This path needs the integration's `StateDataFormat`.

With pushed requests, the handler's `x-client-SKU` and `x-client-ver` parameters are turned off (`DisableTelemetry`): LumoAuth accepts nothing but `client_id` and `request_uri` at the authorization endpoint from a client whose parameters are pushed.

#### Sign in with FAPI 2

An application with a FAPI 2 profile (**FAPI 2.0 Message Signing** in the portal) needs the whole set: a pushed and signed request, `private_key_jwt`, a signed answer and DPoP-bound tokens. Five settings turn them on:

```json
"LumoAuth": {
  "Login": {
    "ClientId": "client_…",
    "PrivateKey": "-----BEGIN PRIVATE KEY-----\n…",        // the key whose public JWK is registered on the application
    "KeyId": "app-2026-11",
    "UsePushedAuthorization": true,
    "UseSignedRequestObject": true,
    "ResponseMode": "jwt",
    "UseDpop": true,
    "DpopPrivateKey": "-----BEGIN PRIVATE KEY-----\n…"      // optional; shared by every server of the app
  }
}
```

The integration then works inside the handler, on ASP.NET Core 8 and newer:

- **`private_key_jwt`.** The pushed request, the code exchange and every refresh carry a new client assertion (and no client secret), signed with `PrivateKey` (or `ClientAssertionSigner` in code).
- **Signed request object (JAR).** The pushed request is one request object, signed with the same key (`typ: oauth-authz-req+jwt`, `iss`, `aud`, `nbf`, `exp`, `jti`).
- **Signed answer (JARM).** With `ResponseMode` `jwt` (or `query.jwt`, `form_post.jwt`), the callback carries one `response`. The integration verifies it against the organization's keys (`iss`, `aud`, `exp`) before the handler reads its code and state, and refuses an unsigned answer. Without JARM, an `iss` parameter (RFC 9207) must name the organization's issuer.
- **DPoP.** The pushed request, the code exchange, the refresh and the UserInfo call carry proofs of one key, so the session's tokens are bound to it (`token_type` `DPoP`). Without `DpopPrivateKey`, the integration makes a key when the app starts: the tokens of existing sessions then stop working after a restart. An app on several servers sets one shared key.

The session's token works for your own calls:

```csharp
builder.Services.AddHttpClient("orders", c => c.BaseAddress = new Uri("https://api.example.com"))
    .AddLumoAuthUserToken();                         // the signed-in user's token, with DPoP proofs, for api.example.com

app.MapGet("/token", async (LumoAuthSessionTokens tokens) => await tokens.GetAccessTokenAsync());
```

The token goes only to the server of the client's `BaseAddress` and to LumoAuth. Name other servers in the call: `.AddLumoAuthUserToken("https://invoices.example.com")`. The scheme, the host and the port must match. A request to any other server throws `LumoAuthValidationException` and is not sent, so use another `HttpClient` for such a request. The client follows no redirect.

`LumoAuthSessionTokens.GetAccessTokenAsync()` renews the access token a minute before it expires, with the same client authentication and DPoP key, and stores the new tokens in the session cookie. It keeps the ID token of the sign-in when LumoAuth sends none with the refresh, so the sign-out still carries `id_token_hint`. Concurrent requests of one session share one refresh. Call it before the response starts, because it writes the cookie. `ILumoAuthorization` and the `[Require…]` attributes use the same token, with DPoP.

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

Which credential runs the check depends on how the request signed in:

- **A browser session of the OpenID Connect sign-in.** The check runs with the access token that the sign-in saved, so it asks about the caller.
- **A bearer token for your API alone.** This is the usual case for an API: the token's audience is your Resource URI. LumoAuth's own API does not accept such a token, and your API must not send a caller's token to another service. The check runs with the configured API key and names the token's subject. A subject of the form `agent_<id>` is checked as that agent. The API key needs the `authz:check` scope.
- **A bearer token that LumoAuth's own API accepts too.** That is a token whose `aud` also holds the organization's issuer or a value that is not a URL, and that is not DPoP-bound. The check runs with that token.
- **Another scheme that saved no token.** The check runs with the API key and names the principal's `sub` claim, as for a bearer token. The API key needs the `authz:check` scope here too.

ABAC checks (`[RequireAbac]` and `AbacAsync`) are different, because the ABAC routes do not accept API keys. They always run with the user's own access token, and that token needs the `abac:read` scope. The SDK takes the token of the authentication scheme that signed the request in. In a web app, that is the token that OpenID Connect saved at sign-in, so keep `SaveTokens` on (the default). In an API, it is the token that the bearer scheme verified, when LumoAuth's own API accepts that token. For a bearer token for your API alone, an ABAC check is denied and a warning is logged: check a permission or a relationship for such a caller, or read the token's scopes. A token in the `Authorization` header that no scheme verified is never used, so a scheme of your own must save its token (`properties.StoreTokens`, with the name `access_token`). Without a token, the check is denied and a warning is logged. The SDK never sends the API key to the ABAC routes.

A missing permission gives 403, and a request without a signed-in principal gives 401.

Sometimes LumoAuth gives no decision. The request never passes then, and the caller does not get a 403, because the caller did nothing wrong:

| What happened | Answer to the caller |
|---|---|
| LumoAuth could not answer: no connection, a timeout, a status 5xx or 429 | **503** with the body `{"error":"temporarily_unavailable"}`. A `Retry-After` of LumoAuth with a whole number of seconds is copied. |
| LumoAuth refused the API key or the request (401, 403 or another 4xx), or its answer could not be read | **502** with the body `{"error":"server_error"}` |
| The check ran with the caller's own token, and LumoAuth no longer accepts that token (401) | The usual challenge: **401** with `WWW-Authenticate` for a bearer token, the sign-in for a browser session |
| The check ran with the caller's own token, and the token may not ask (403) | **403** |
| LumoAuth does not know the subject (404) | **403** |
| The token of a browser session could not be renewed | **503** for an outage. The sign-in again when LumoAuth refused the refresh token: that session has ended. |

Both answers carry `Cache-Control: no-store`. They hold nothing of LumoAuth's answer. The reason is written to the application's log once, at warning level, without a credential. A configuration error of the SDK throws `LumoAuthConfigException`, and ASP.NET Core answers 500.

`AddLumoAuth` registers `LumoAuthAuthorizationResultHandler` for this. It wraps the `IAuthorizationMiddlewareResultHandler` that you registered before `AddLumoAuth`, or ASP.NET Core's own, and it passes every other result on. It writes the answer itself, so it works with the cookie scheme too. If you register a result handler after `AddLumoAuth`, yours replaces it. Read the record there, or an outage gets the 403 of a denial:

```csharp
if (authorizeResult.Forbidden && LumoAuthCheckFailure.Get(context) is { StatusCode: not 401 } failure)
{
    await failure.WriteAsync(context);   // 503 or 502
    return;
}
```

For decisions inside a handler, inject `ILumoAuthorization`:

```csharp
app.MapDelete("/documents/{id}", async (string id, ILumoAuthorization authz) =>
    await authz.IsOwnerAsync($"document:{id}") ? Results.NoContent() : Results.Forbid());
```

It offers `CanAsync`, `CanAllAsync`, `CanAnyAsync`, `HasRelationAsync`, `IsViewerAsync`, `IsEditorAsync`, `IsOwnerAsync` and `AbacAsync`. `GetPrincipalAsync` returns the resolved name, a `LumoAuthClient` for the check and the user's access token (`UserAccessToken`) when the request has one. The same credential rules apply as for the attributes, so `AbacAsync` returns false when the request has no user token. These methods throw when LumoAuth gives no decision, and they never answer yes for an error. ASP.NET Core answers 500 for an exception that you do not catch, so catch `LumoAuthException` where you want another answer.

#### Add a health check

```csharp
builder.Services.AddHealthChecks().AddLumoAuth();
app.MapHealthChecks("/health");
```

The `lumoauth` entry requests your organization's OpenID configuration document. It reports healthy when LumoAuth answers. When the request fails, the entry's data includes the SDK error code.

### Build an AI agent

An agent signs in with OAuth client credentials. `LumoAgent` fetches the token on first use and refreshes it one minute before it expires. Concurrent callers share a single refresh.

#### Enroll the agent

Enrollment gives an agent its identity without a secret that you copy. The machine creates a key pair and sends the public key. A person approves on a portal page. The private key never leaves the machine.

```csharp
using var agent = await LumoAgent.EnrollAsync(new EnrollOptions
{
    OrgId = "acme-corp",
    Capabilities =
    [
        "documents:read",
        new EnrollmentCapability("invoices:send") { Risk = "external", Label = "Send invoices by email", Checked = false },
    ],
});
```

The first call prints three lines to standard error and then waits for the approval:

```text
Open this link to approve the agent: https://app.lumoauth.dev/orgs/acme-corp/portal/agents/enroll?code=BCDF-GHJK
Code: BCDF-GHJK
Key fingerprint: 0wrS-NmDS-VqtN-9lFD. Approve only when the page shows the same fingerprint.
```

The fingerprint identifies the key of this machine. The approval page shows the fingerprint of the key that LumoAuth registered. When the two differ, another machine asked for the approval, and the person must not approve. To show the three values in your own interface, set `OnCode`: the callback gets an `EnrollmentPrompt` with `VerificationUriComplete`, `UserCode`, `KeyFingerprint` and `ExpiresIn`.

A capability is written `<resource>:<action>`. The person who approves sees the list and can remove entries. LumoAuth grades each scope itself: `Risk` and `Checked` are a proposal that it can only make stricter.

The call ends in one of these ways:

- A person approved: the identity is stored, and the call returns the agent.
- The person denied: `LumoAuthApprovalDeniedException`.
- Nobody answered before the code expired: `LumoAuthApprovalTimeoutException`.

Every later call of `EnrollAsync` finds the stored identity, makes no request and returns the agent at once. `new LumoAgent(new LumoAgentOptions())` and `LumoAgent.FromEnvironment()` load it too, when no secret, private key or API key is configured. A process without a terminal therefore never waits for a person: when nothing is stored, the first call that needs a token throws `LumoAuthConfigException`, and the message names `LumoAgent.EnrollAsync`.

The identity is two files in `~/.lumoauth/agents/<region host>/<organization>/`:

| File | Content |
|---|---|
| `default.json` | The agent ID, the issuer, the key ID and what was granted. No secret. |
| `default.key.pem` | The private key (PKCS#8). |

On Linux and macOS the directories have the mode 0700 and the files the mode 0600 from the moment they exist. The SDK refuses a key file that the group or other users can read, and the error says `chmod 600`. On Windows the files are in your profile directory, and the key file is restricted to your account. The private key and the enrollment code of the flow never appear in a log, an error or a debug form.

| `EnrollOptions` member | Meaning | Default |
|---|---|---|
| `Capabilities` | What the agent asks for: 1 to 200 entries. Required for a new enrollment. | none |
| `Name`, `HostLabel` | The agent's name and its machine on the approval page. | `<program> on <machine>`, the machine name |
| `Delegation` | The agent asks to act on behalf of the person who approves. | `false` |
| `Profile` | The name of the stored identity. Use one profile for each agent on a machine. | `LUMOAUTH_AGENT_PROFILE`, then `default` |
| `Home` | The directory of the files. | `LUMOAUTH_HOME`, then `~/.lumoauth` |
| `Replace` | Enroll again and replace the stored identity. | `false` |
| `OnCode` | Your callback for the link, the code and the fingerprint. | three lines on standard error |
| `OrgId`, `BaseUrl`, `CustomDomain`, `Scopes`, `HttpClient`, `Timeout` | The same as for `LumoAgent`. | |

An enrolled agent signs a client assertion with the stored key for each token request. LumoAuth issues it DPoP-bound tokens only, so the agent creates a DPoP key in memory when the process starts and sends a proof with every request. A tool with its own interface can run the two requests itself with `lumo.Agents.StartEnrollmentAsync` and `lumo.Agents.PollEnrollmentAsync`.

#### Use a client secret, a private key or an API key

An agent that was created in the portal with a secret or a registered key signs in with those values:

```csharp
using var agent = new LumoAgent(new LumoAgentOptions
{
    ClientId = Environment.GetEnvironmentVariable("LUMOAUTH_AGENT_CLIENT_ID"),
    ClientSecret = Environment.GetEnvironmentVariable("LUMOAUTH_AGENT_CLIENT_SECRET"),
    OrgId = "acme-corp",
    Scopes = ["agent:act", "documents:read"],
});
```

An agent has one credential method. A client secret, a private key and an API key together are a configuration error.

An agent of the **API key** identity type has a key in place of a client ID and a secret:

```csharp
using var agent = new LumoAgent(new LumoAgentOptions { OrgId = "acme-corp" });   // reads LUMOAUTH_AGENT_API_KEY (agk_…)
bool allowed = await agent.IsAllowedAsync("document:read");
```

The key is the credential of every request, so the agent requests no token. A key does not expire, so the rules for it are strict. The SDK sends the key only to LumoAuth. No call returns the key, and no error message or debug text holds it. The Ask API, approvals, tool-call receipts, usage reports, JIT tasks, `Jit.RedeemAsync` with a grant ID and agent CIBA work with a key. To send your own request to LumoAuth's API, call `agent.RequestAsync`, which adds the key.

A call that returns or needs an access token of the agent throws `LumoAuthConfigException`: `AuthenticateAsync`, `GetAccessTokenAsync`, `Client.ApiClientConfigAsync`, `McpTokenAsync` and `McpAuthHandler`, `RequestWorkloadGrantAsync`, `RequestTransactionTokenAsync`, `DelegationChain`, and `DelegateOnBehalfOfAsync` and `CallWithEscalationAsync` of a `JitContext`. Give the agent a private key or an enrollment for these calls. To check an agent at start-up, call `EnsureAuthenticatedAsync`. It returns nothing, and for an agent with a key it makes no request. A key cannot be combined with `Dpop`. A value is refused when it does not start with `agk_`, or when it holds a space or a character outside printable ASCII.

#### Inspect the agent and ask before an action

```csharp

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

#### Authenticate with a key instead of a secret

An agent registered with the **Private key JWT** identity type has no secret. It signs a client assertion for every token request:

```csharp
using var signer = ClientAssertionSigner.Generate("ES256", keyId: "agent-2026-11");
// Register signer.Jwks on the agent once, and keep signer.ExportPrivateKeyPem() in your secret store.

using var agent = new LumoAgent(new LumoAgentOptions
{
    ClientId = "agt_0123456789abcdef",
    ClientAssertionSigner = signer,                 // or PrivateKey = pem and KeyId = "agent-2026-11"
});
```

With `LUMOAUTH_AGENT_PRIVATE_KEY` (and `LUMOAUTH_AGENT_KEY_ID`) in the environment, `LumoAgent.FromEnvironment()` does the same, and a `LUMOAUTH_AGENT_CLIENT_SECRET` that is still set is not read. Passing a secret and a key together in the options is a `LumoAuthConfigException`. `agent.CreateClientAssertion()` returns a new assertion for requests that you send yourself.

#### Bind the agent's tokens to a key (DPoP)

With a DPoP signer, the agent's token is bound to a key (RFC 9449), and a copied token is of no use without it:

```csharp
using var agent = new LumoAgent(new LumoAgentOptions { ClientId = id, ClientSecret = secret, Dpop = DpopProofSigner.Generate() });
await agent.AskAsync("invoices:read");              // Authorization: DPoP <token>, plus a proof with ath
// agent.TokenType is "DPoP" once LumoAuth bound the token
```

Each request then carries a new proof: `typ: dpop+jwt`, the public key in `jwk`, and the claims `jti`, `htm`, `htu`, `iat`, `ath` (the hash of the token) and `nonce` when LumoAuth handed one out. The signer remembers the latest nonce of each origin, and the SDK sends a request once more after a `use_dpop_nonce` answer. The MCP tokens of the agent are bound to the same key, as an MCP server with **Require DPoP** needs. When LumoAuth answers a token request with `token_type: Bearer`, the token travels with the Bearer scheme. `DpopProofSigner` uses ES256 by default; EdDSA, ES384, ES512 and the RSA algorithms work too. `LumoAuthOptions.Dpop` does the same for a `LumoAuthClient`.

#### Track model usage

LumoAuth does not see an agent's model calls, so its token and cost budgets count only what the agent reports. `ReportUsageAsync` reports one amount at once. Usage tracking adds the amounts up and reports the total with later calls. It is off by default: the SDK reports nothing about model usage unless you call `ReportUsageAsync` or switch tracking on.

```csharp
await using var agent = new LumoAgent(new LumoAgentOptions { ReportUsage = true });   // or LUMOAUTH_REPORT_USAGE=1

agent.TrackUsage(response);                              // reads the token count from the answer's usage members
agent.TrackUsage(response.Usage.TotalTokens, costUsd: 0.0042);
await agent.FlushUsageAsync();                           // reports the pending total now
```

`TrackUsage` returns at once and never throws for a failed report, so usage reporting does not stop the agent's work. The SDK reports the pending total when 60 seconds have passed since the first usage that is still pending, when the pending tokens reach 100000, when you call `FlushUsageAsync`, and when the agent is disposed. It starts no timer: the 60 seconds are checked on the next `TrackUsage` call. After a failed report the total is kept, and the SDK waits 60 seconds before it tries again by itself. `FlushUsageAsync` always tries, and it throws the usual errors.

`TrackUsage(answer)` reads numbers only: `usage.total_tokens`, `usage.input_tokens` + `usage.output_tokens`, `usage.prompt_tokens` + `usage.completion_tokens`, the `usageMetadata` and `usage_metadata` forms, and `Usage.TotalTokenCount` of .NET model libraries. The answer can be a `JsonElement`, a `JsonNode`, a dictionary or an object. The SDK never reads the text of a prompt or of an answer, and it keeps no reference to the answer. `UsageTracker.TokensFrom(answer)` returns the count that it finds, or 0. With tracking off, `TrackUsage` keeps no total and makes no request.

#### Report tool calls

A receipt tells LumoAuth which tool an agent called, how the call was decided and how it ended. LumoAuth writes one audit entry for each receipt and marks the entry as reported by the agent. The SDK sends receipts only when you call `ReportToolCallsAsync`.

```csharp
int recorded = await agent.ReportToolCallsAsync(
[
    ToolCallReceipt.ForCall("github__create_issue", ToolCallDecision.Approved, arguments) with
    {
        ServerId = "github", Outcome = ToolCallOutcome.Succeeded, DurationMs = 840, AuditId = verdict.AuditId,
    },
    new ToolCallReceipt { Tool = "shell__exec", Decision = ToolCallDecision.Blocked },
]);
```

A receipt never holds the arguments or the result of a call. `ForCall` keeps only the SHA-256 digest of the arguments, and `ToolCallReceipt` has no member for a result or an error message. `ToolCallReceipt.ArgumentsSha256(arguments)` computes that digest on your machine. Every LumoAuth SDK gives the same digest for the same arguments, so you can match two calls in the audit log without their content.

| Member | Meaning |
|---|---|
| `Tool`, `Decision` | Required. A decision is `Allowed`, `Approved`, `Denied`, `Refused`, `Expired` or `Blocked`. |
| `Outcome` | `Succeeded`, `Failed` or `NotRun`. After `Denied`, `Refused`, `Expired` or `Blocked` the call did not run: the SDK sends `not_run`, and it refuses `Succeeded` or `Failed`. |
| `ServerId`, `DurationMs` | The MCP server or tool group, and the duration in milliseconds. |
| `ArgumentsSha256Digest` | The digest of the arguments. `ForCall` sets it. |
| `AuditId` | The `AuditId` of the `AskAsync` answer that decided the call. |
| `ActionId`, `TaskId`, `Traceparent` | The LumoAuth action, the task and the trace of this one call. `ActionId` is the `ActionId` of the `AskAsync` answer. |
| `ErrorCode` | A short code for a failed call, such as `disk.full`. Never an error message. |
| `OccurredAt` | The time of the call. The default is the time at which you created the receipt. |

The SDK checks every receipt before the first request and throws `LumoAuthValidationException` for one that breaks a rule. It sends a list of more than 50 receipts in requests of 50, in order, and returns the number that LumoAuth recorded. It does not repeat a failed request and keeps no queue: report in the background when a failed report must not delay the tool call.

#### Put LumoAuth's decisions on your traces

Every request that the SDK sends to LumoAuth carries a W3C `traceparent` header, and you write no code for it. LumoAuth writes the trace ID into the audit entries of the request, so a decision in the audit log leads to the trace of the work that caused it.

In an application with OpenTelemetry or ASP.NET Core, the SDK continues the current span: it reads `System.Diagnostics.Activity.Current`. Without a current span, the SDK starts a trace. All requests of one call carry one trace ID. For `Approvals.RequireAsync` these are the create request and every poll, for `LumoAgent.EnrollAsync` the start request and every poll, and for a `JitContext` every request of the task.

The value of a request comes from the first of these sources that gives a valid value:

1. `AgentCallOptions.Traceparent`, on `AskAsync`, `IsAllowedAsync` and `AuthorizeMcpToolAsync`.
2. `TraceparentProvider` in the options of the client or the agent. The SDK calls the function for each request.
3. `Activity.Current`, when its IDs have the W3C format.
4. A new trace with a random ID. Its flags say that the trace is not sampled.

A value that is not valid is ignored, and the SDK asks the next source. It is never sent. To give several calls one trace without an `Activity`, open a scope:

```csharp
string traceparent = TraceContext.NewTraceparent();
using (TraceContext.Begin(traceparent))
{
    await agent.AskAsync("files:delete", context);
    await agent.Approvals.RequireAsync(request);
}
logger.LogInformation("LumoAuth trace {TraceId}", TraceContext.TraceIdOf(traceparent));
```

The SDK adds the header only to requests for LumoAuth. A request that you send to another host through the SDK, such as `JitContext.CallAsync`, gets no header from the SDK. A DPoP proof and an AAuth signature do not cover the header. In ASP.NET Core, the sign-in requests of the OpenID Connect scheme to LumoAuth carry the header too.

#### Get a token from the workload's identity

An agent that runs in GitHub Actions, GCP, AWS, Kubernetes, Azure or SPIFFE can trade the OIDC token of its runtime for a 15-minute agent token, with no secret in the environment. The agent needs a registered workload identity:

```csharp
using var lumo = new LumoAuthClient(new LumoAuthOptions { OrgId = "acme-corp", CredentialOptional = true });
WorkloadAttestation attested = await lumo.Agents.AttestAsync(new WorkloadAttestationRequest("agt_0123456789abcdef", runtimeOidcToken)
{
    Scopes = ["invoices:read"],                     // optional: fewer than the agent's capabilities
});
// attested.AccessToken, attested.TokenType, attested.ExpiresIn, attested.Identity["provider"]
```

The call sends no client credential: the runtime's token is the credential. With `LumoAuthOptions.Dpop` the token is DPoP-bound. A token that LumoAuth cannot verify gives `LumoAuthAuthenticationException` with the code `attestation_rejected`.

### Use outside APIs through the token vault

The token vault keeps the credentials of outside providers (Google, Slack, GitHub, a custom OAuth provider) and hands the agent a live access token when it needs one:

```csharp
AgentConnections mine = await agent.ListConnectionsAsync();          // the connections that this agent may use; no secrets
ConnectionToken slack = await agent.GetConnectionTokenAsync("conn_1f3a9c2b7d8e4a5f6b0c1d2e");               // a machine connection
ConnectionToken drive = await agent.GetConnectionTokenAsync("conn_7c1e9a3f5b2d4e6a8c0f1b3d", "ada@acme.com"); // for a user
```

For a user-delegated connection, name the user. LumoAuth gives the token only when that user allowed this agent on their linked account and the agent may act for users. Refusals keep LumoAuth's code: `grant_not_found` (the user has not linked the account, `LumoAuthNotFoundException`), `agent_not_allowed`, `delegation_not_allowed` or `insufficient_scope` (`LumoAuthPermissionDeniedException`), `grant_revoked` or `refresh_failed` (409: the user must link the account again). Use the token at once and never log it; `ToString()` hides it.

### Ask a human for approval

Some actions need a person's approval first. `RequireAsync` creates the approval request, which LumoAuth sends to the user's phone, and then polls until the user answers. It returns only when the answer is an approval. Every other outcome throws, so the code after the call runs only after an approval.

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

By default, the SDK polls every 1.5 seconds until 5 seconds after the request expires: 125 seconds, or `ExpiresIn` plus 5 seconds when you set it. A request that is still pending at the deadline, or that expired on the server, throws `LumoAuthApprovalTimeoutException`, and `e.Approval.Status` tells the two apart.

`RequireAsync` never returns a result that you have to check. A denial throws `LumoAuthApprovalDeniedException`. The same exception is thrown for a cancelled request, for a status that this SDK version does not know and for an answer without a status, and its message names the status. A failed request to LumoAuth throws the usual API or network exception. A cancelled `CancellationToken` throws `OperationCanceledException`.

When your code handles a denial itself, call `RequestAndWaitAsync`. It makes the same requests and returns the outcome as a value: approved, denied, expired, or still pending when the wait ended. Check `IsApproved` before you act, because it is true only for an approval.

```csharp
ApprovalResult outcome = await agent.Approvals.RequestAndWaitAsync(request);
if (!outcome.IsApproved)
{
    return;                                                   // denied, expired or still pending: outcome.Status says which
}
await WireAsync(outcome.Token);
```

`RequestAndWaitAsync` throws for everything that is not one of these four outcomes: no delivery, a failed request, and a status that the SDK does not know (`LumoAuthValidationException`).

`OnBehalfOf` is optional. When it is left out or `null`, LumoAuth asks the user who is set as the agent's owner, and the agent needs no permission to act for users. The owner answers in the LumoAuth inbox, on the page at `ApprovalUrl`, or in the app. `Delivery` lists the places that the request reached.

```csharp
ApprovalResult approval = await agent.Approvals.RequireAsync(new ApprovalRequest
{
    TaskId = "email-summary-doc-001",
    Reason = "Email the summary of doc-001 to the finance team",   // no OnBehalfOf: the agent's owner is asked
});
```

An approval keeps the status `approved`, so code that only reads the status can run the action twice. `RequireAsync` therefore redeems one use of the approval before it returns. LumoAuth counts the use and refuses a second redemption with `grant_used`. `Redemption` on the result holds LumoAuth's answer: `Use`, `MaxUses`, `UsesRemaining` and `ExpiresAt`. When LumoAuth does not confirm the redemption, `RequireAsync` throws and the action does not run. The SDK sends the redemption once and never repeats it, because a second request could spend a second use.

Name the call in `Call`, and the approval is valid for that exact call only. The SDK computes a digest of the name and the arguments, and it sends only the digest, as `call_sha256` in `authorization_details`. The arguments never leave your process. `RequireAsync` redeems with the same digest, so an approval that a person gave for other arguments does not let this call run.

```csharp
var arguments = new { to = "cfo@example.com", subject = "Q4 summary" };
ApprovalResult approval = await agent.Approvals.RequireAsync(new ApprovalRequest
{
    TaskId = "email-q4-summary",
    Reason = "Email the Q4 summary to the CFO",
    Call = new ActionCall("send_email", arguments),           // the approval is bound to this exact call
});
await SendEmailAsync(arguments);                              // runs only after the redemption: approval.Redemption.Use is 1
```

`CallDigest.Of(name, arguments)` returns the same digest, for the code that receives a call and checks it. The digest is the SHA-256 of the RFC 8785 canonical JSON of `{"arguments": …, "name": …}`, and LumoAuth and every LumoAuth SDK compute the same value for the same call. The arguments are one JSON object, and a call without arguments has the empty object. JSON numbers are doubles, so write an amount of money and a whole number above 2^53 as a string. The name of a call has 1 to 128 characters.

State an amount as facts in `AuthorizationDetails`. The person sees the facts, and `RequireAsync` redeems with the amount and the currency of the facts:

```csharp
ApprovalResult approval = await agent.Approvals.RequireAsync(new ApprovalRequest
{
    TaskId = "refund-order-8841",
    Reason = "The customer reported a damaged item in order 8841",
    Impact = ApprovalImpact.High,
    ExpiresIn = 300,                                          // the person has five minutes to answer
    AuthorizationDetails = new { type = "refunds", actions = new[] { "create" }, identifier = "order_8841", amount = "50.00", currency = "USD" },
});

await RefundAsync("order_8841", "50.00");                     // runs only after the redemption of 50.00 USD
```

Write an amount as a string, because the SDK sends the facts unchanged. The [approval guide](https://docs.lumoauth.dev/agents/push-approval) lists the members of the facts object.

When another process runs the action, switch the redemption off with `Redeem = false`. Then call `RedeemAsync` right before the action, in the process that runs it:

```csharp
ApprovalResult approval = await agent.Approvals.RequireAsync(request, new WaitOptions { Redeem = false });

// Later, right before the action:
await agent.Approvals.RedeemAsync(approval.Token!, new ApprovalRedeemRequest { Call = new ActionCall("send_email", arguments) });
```

`RedeemAsync` returns only when LumoAuth confirmed the redemption, and `RequestAndWaitAsync` never redeems. An approved request must be redeemed before `RedeemableUntil`, which a status call returns next to `MaxUses` and `UsesRemaining`. A refusal throws a `LumoAuthApiException` whose `Code` says why: `not_approved`, `grant_used`, `grant_not_active`, `amount_mismatch`, `call_mismatch`, `amount_required` or `call_required`. A 2xx answer that does not confirm the redemption throws `LumoAuthApprovalDeniedException`.

`WaitOptions.OnCreated` runs once, after LumoAuth accepted the request and before the first poll. Use it to show the person where to answer:

```csharp
await agent.Approvals.RequireAsync(request, new WaitOptions
{
    OnCreated = created => Console.WriteLine($"Approve this action at {created.ApprovalUrl}"),
});
```

LumoAuth answers 429 when a [limit rule](https://docs.lumoauth.dev/agents/limits) refuses the action, and when too many requests wait for an answer. Both errors are a `LumoAuthRateLimitException`, their message is LumoAuth's own description, and the SDK does not repeat the request:

| Exception | `Code` | Members |
| --- | --- | --- |
| `LumoAuthLimitExceededException` | `limit_exceeded` | `Limit` (the rule and what is used), `LimitId`, `RetryAfter` |
| `LumoAuthTooManyPendingApprovalsException` | `too_many_pending_approvals` | `Scope` (the ceiling that was reached, such as `agent`), `MaxPending`, `Pending`, `RetryAfter` |

To poll yourself, call `CreateAsync`. It returns at once with a pending `ApprovalResult` whose `Token` identifies the request. Later, `StatusAsync(token)` or `WaitForAsync(token)` reads the state, even from a different process. `StatusAsync` only reads, so a front end can safely poll it. When the request is approved, `ApprovedBy.UserId` is the LumoAuth ID of the person who approved it. The server does not send their email address.

Sometimes the prompt reaches no phone:

- **The user has no enrolled push device.** The server sends the user an email notice and answers 202 with the status `email_fallback_sent`. The email has no approval link, so the approval cannot happen in this call. `CreateAsync` returns an `ApprovalResult` whose `IsEmailFallbackSent` is true, whose `Token` is null and whose `Message` holds the server's note. There is nothing to poll. `RequireAsync` throws `LumoAuthApprovalNotDeliveredException` with the `Reason` `email_fallback_sent` and does not poll. The server gives the same answer when the user does not exist, so the call does not reveal which email addresses have accounts.
- **The email could not be sent either.** The server answers 428 with `no_enrolled_device`. `CreateAsync` and `RequireAsync` throw `LumoAuthApprovalNotDeliveredException` with the `Reason` `no_enrolled_device`.

Neither case is ever an approval. Tell the user to enroll a device in the LumoAuth mobile app, then ask again. `LumoAuthApprovalNotDeliveredException.TaskId` carries the task ID.

An agent token that was created with the portal's "test token" button cannot create approvals. The server answers 403 with `test_token_not_accepted`.

### Ask a user for authorization (agent CIBA)

An agent can ask a named user for authorization while the user is somewhere else. The user approves on another device, and for some requests a reviewer approves too. The agent then gets a short-lived JIT token for exactly what was approved.

```csharp
UserAuthorizationToken grant = await agent.RequireUserAuthorizationAsync(new UserAuthorizationRequest
{
    LoginHint = "ada@acme.com",
    AuthorizationDetails = new { type = "email_access", actions = new[] { "send" }, identifier = "board@acme.com" },
    BindingMessage = "Send Q3 report to board list",
});
await SendReportAsync(grant.AccessToken);                     // runs only after the approval
```

`RequireUserAuthorizationAsync` returns only after an approval. The result has `AccessToken`, `TokenType`, `ExpiresIn`, `AuthorizationDetails` (the approved list), `JitRequestId` and `TaskId`. Every other outcome throws: `LumoAuthApprovalDeniedException` for a denial, `LumoAuthApprovalTimeoutException` when the request expired, and the usual exceptions for a failed call. There is no refresh token, and the SDK does not keep the token.

`AuthorizationDetails` is one object with a `type` ([RFC 9396](https://www.rfc-editor.org/rfc/rfc9396)). Name the user with `LoginHint` or with `IdTokenHint`, never with both. `BindingMessage` is a short text that the user sees with the request, at most 255 characters. `RequestedExpiry` is the number of seconds that the request stays open, and `RequestedTtl` is the number of seconds that the token lasts. The SDK checks these rules before it sends anything.

`UserAuthorizationWaitOptions.OnPending` takes a function that the SDK calls after each pending answer with LumoAuth's text. The text says whether the request waits for the user or for a reviewer, and it can be null.

The two steps are also available on their own. `StartUserAuthorizationAsync(request)` returns `AuthReqId`, `Interval` and `ExpiresIn`. `PollUserAuthorizationAsync(authReqId)` asks once and returns a `UserAuthorizationPoll`: its `Token` is set after an approval, and its `Status` is `pending` or `slow_down` before. Wait `Interval` seconds between two polls, and 5 seconds more after `slow_down`. A request ID works once, so do not poll again after a token answer.

This is a different call from the [application CIBA](#let-a-user-approve-a-sign-in-on-another-device-ciba): the agent authenticates as itself, and `AuthorizationDetails` is required.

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

When one agent hands a part of its work to another agent, give the second task the ID of the first: `CreateTaskRequest.Named("Summarize").ChildOf(parentTaskId)`, or set `ParentTaskId`. LumoAuth records the new task below the parent, so the audit log shows both tasks as one chain. `jit.ParentTaskId` and `JitTask.ParentTaskId` hold the parent that LumoAuth recorded. `lumo.Jit.CreateTaskAsync` takes the same request.

The permission request uses RFC 9396 `authorization_details`. LumoAuth approves low-risk requests at once. Higher-risk requests go to a human reviewer, and `RequestPermissionAsync` polls every 5 seconds for up to 5 minutes by default. A result that is still pending after the wait means that the wait timed out, not that the request was denied. Set `WaitForDecision = false` in `RequestOptions` to poll yourself with `StatusAsync`.

`CallWithEscalationAsync(method, url, body, options)` makes the call with the agent's own token first. If the resource server answers 403 with an `Insufficient-Authorization-Details` header, the method requests exactly those permissions, waits for the decision and retries once with the JIT token. When the request is not approved, you get the original 403 response.

The resource server chooses the permission, so you say what the agent may ask for:

```csharp
using HttpResponseMessage answer = await jit.CallWithEscalationAsync("GET", "https://files.acme.com/report_q4.pdf",
    options: new JitContext.RequestOptions
    {
        AllowedOrigins = ["https://files.acme.com"],   // may get the agent's token
        AllowedDetails = [new { type = "file_access", actions = new[] { "read" }, identifier = "report_q4.pdf" }],
        // or decide in code: AllowDetails = (details, origin) => origin == "https://files.acme.com",
    });
```

The request must be no broader than one entry of `AllowedDetails`. It has the same `type`, only list values that the entry lists, and the same value for every other member. It must state each member of the entry, and it may have no other member. Values are compared literally, so `*` is not a wildcard. For a pattern or a highest amount, use `AllowDetails`, which gets the requested details and the origin of the server. When you set both options, both must agree. A 403 that asks for a permission throws `LumoAuthPermissionDeniedException` when neither option is set or when they do not allow it. LumoAuth then gets no request.

The URL must use `https`, or `http` on the same machine. The reviewer sees the origin of the API as the reason when you set no `Justification`. A DPoP-bound agent sends a proof with the call. The first request carries the agent's own token. It goes to LumoAuth, and to the origins in `AllowedOrigins`. A URL with another origin throws `LumoAuthValidationException`, and nothing is sent. An entry is an exact origin without a path. Write the list in your code. Never build it from the URL of the call, because that URL can come from a model or from the result of a tool.

`DelegateOnBehalfOfAsync(userToken)` makes later requests act for a user. Disposing the context calls `CompleteTaskAsync`.

A valid JIT token shows that the action was approved. It does not show whether the action already ran, and an API that only verifies the token accepts it again until it expires. `Jit.RedeemAsync` asks LumoAuth to count one use of the grant. Call it right before the action, and run the action only when the call returns:

```csharp
// The API that received the JIT token: the token itself is the credential, and the client's own credential is not sent.
JitRedemption use = await lumo.Jit.RedeemAsync(JitRedeemRequest.WithToken(jitToken) with
{
    Call = new ActionCall("create_refund", arguments),        // or CallSha256, when you hold the digest
});

// Code that runs beside the agent: the agent's own credential and the ID of the grant.
await agent.Jit.RedeemAsync(JitRedeemRequest.ForGrant(grantId) with { Amount = "50.00", Currency = "USD" });
```

The method returns only when LumoAuth answered 200 with `redeemed: true`. Every other answer throws: a `LumoAuthApiException` with the `Code` `grant_used`, `grant_not_active`, `call_mismatch`, `amount_mismatch`, `call_required` or `amount_required`, a `LumoAuthLimitExceededException` for `limit_exceeded`, and a `LumoAuthApprovalDeniedException` for a 2xx answer that does not confirm the redemption. The SDK sends one request and never repeats it, also not after a 429 or a network error. `Amount` is a decimal string, and `Currency` is required with it.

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

The request helpers send the delegated token to LumoAuth only. A URL with another origin throws `LumoAuthValidationException`, and nothing is sent. To call another API, list its origin after the body:

```csharp
JsonElement? found = await chain.RequestJsonAsync("session-1", "GET", "https://api.acme.com/documents", null, ["https://api.acme.com"]);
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

The token works only at that one MCP server. LumoAuth's own API rejects it, so keep using the agent's own token for LumoAuth calls. If the MCP server requires DPoP, give the agent a DPoP signer: the exchange then binds the token to its key (`detail.TokenType` is `DPoP`).

### Call MCP servers with the official MCP SDK

The official MCP SDK for .NET (the `ModelContextProtocol` packages) is the MCP client. LumoAuth adds the HTTP part: `McpAuthHandler`, a `DelegatingHandler` for the `HttpClient` of the MCP SDK's transport.

```csharp
using LumoAuth.Mcp;
using ModelContextProtocol.Client;

using var agent = LumoAgent.FromEnvironment();       // add Dpop = DpopProofSigner.Generate() for a server with "Require DPoP"
using var http = McpAuthHandler.CreateHttpClient(agent, "https://mcp.example.com/mcp");
var transport = new HttpClientTransport(new HttpClientTransportOptions { Endpoint = new Uri("https://mcp.example.com/mcp") }, http);
await using var mcp = await McpClient.CreateAsync(transport);
var tools = await mcp.ListToolsAsync();
```

For each request, the handler:

- gets the agent's MCP token for the resource, keeps it, and renews it a minute before it expires;
- sends it as `Authorization: Bearer`, or for a DPoP-bound token as `Authorization: DPoP` with a new proof (and once more with the server's nonce after `use_dpop_nonce`);
- after a 401 whose `WWW-Authenticate` names `resource_metadata`, reads that document once, only from the MCP server's own address. When the document names the same resource, the handler gets a new token and sends the request once more. When it names another resource, the handler sends nothing more, so a token for another server never goes to this one.

The handler sends no token anywhere but to the MCP server and LumoAuth. A request to another scheme, host or port than the one of the resource throws `LumoAuthValidationException` and is not sent. The handler turns off redirects on its `InnerHandler`, so a redirect answer comes back to you. If the server redirects `/mcp` to `/mcp/`, configure the final address. For a user's delegated token, pass your own token source: `new McpAuthHandler((resource, ct) => lumo.Mcp.TokenDetailedAsync(resource, userToken, ct), resource) { InnerHandler = new SocketsHttpHandler { AllowAutoRedirect = false } }`.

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

The SDK checks the arguments before it sends a request. The subject type must be `user` or `agent`. The server ID and the tool must not be empty, and must not contain `/`, `:`, `#`, `*` or a control character such as a line break or a tab. A space is allowed. Each of the two has at most 80 bytes of UTF-8 text, as LumoAuth counts them, and the SDK never shortens a name. A bad argument throws `LumoAuthValidationException`.

### Get tokens from another authorization server (Workload Authorization Grant)

An agent often needs a token from an authorization server that is not its own, for example the one in front of a partner's MCP server. With a [Workload Authorization Grant](https://docs.lumoauth.dev/agents/workload-authorization-grant) the agent needs no client registration and no secret there. LumoAuth signs a short statement that names the agent, the grant. The other authorization server trusts your organization and gives the agent an access token for the grant.

The agent makes two calls:

```csharp
using var agent = LumoAgent.FromEnvironment();

// 1. Ask LumoAuth for a grant for that authorization server
WorkloadGrant grant = await agent.RequestWorkloadGrantAsync("https://auth.tickets.example");

// 2. Present the grant there and get an access token for one resource
TokenResponse token = await agent.RedeemWorkloadGrantAsync(
    grant,
    "https://tickets.example/mcp",
    tokenEndpoint: "https://auth.tickets.example/oauth/token");
string accessToken = token.AccessToken;
```

Before the first call works, an administrator does two things in the portal under **AI Agents → Agents → Agent platforms**: lists the authorization server with the agents that get a grant for it, and switches **Issue grants for your own agents** on.

The first argument of `RequestWorkloadGrantAsync` is the issuer identifier of the other authorization server. Pass it exactly as it is listed in the portal. A trailing slash counts. `scopes` asks for some of the scopes that are listed for that server. Without it the grant carries all of them. The call returns a `WorkloadGrant` with `Grant`, `ExpiresIn`, `Scope` and `Audience`. Its `ToString()` does not print the grant.

`RedeemWorkloadGrantAsync` sends the grant with one `resource`, the API or MCP server that the token is for. The grant is the only credential of this call. The SDK sends no client ID, no secret and no API key with it. `tokenEndpoint` is the token endpoint of the other authorization server, an absolute `https` URL. Without it the grant goes to the token endpoint of your own organization. The call returns a `TokenResponse`.

A grant is valid for a few minutes and works once. The answer never holds a refresh token. When the access token expires, request a new grant and redeem it.

Five things to know:

- Use the agent's normal token. LumoAuth refuses a grant request that comes with a scope-narrowed agent token (`LumoAgentOptions.Scopes`, or `AuthenticateAsync` with scopes).
- An agent with a DPoP signer (`LumoAgentOptions.Dpop`) sends a DPoP proof with both calls, and the access token is bound to the agent's key when the other server supports DPoP. Check `token.TokenType`. When it is `DPoP`, send the token as `Authorization: DPoP <token>`, with a proof from `agent.Dpop.CreateProof(method, url, token.AccessToken)` in the `DPoP` header.
- LumoAuth answers `invalid_target` when the authorization server is not listed or the agent is not named for it, and `invalid_scope` for a scope that is not listed. Both throw `LumoAuthApiException` with that `Code`.
- The SDK checks `tokenEndpoint` before it sends anything. The URL must start with `https://` in lower case (`http://` only for `localhost`, `127.0.0.1` and `[::1]`). It must not have a fragment, user information (`user:password@`) or white space. Any other value throws `LumoAuthValidationException`. The SDK sends none of the client's `DefaultHeaders` to that URL.
- The SDK does not follow a redirect of the redeem call, so a grant never goes to another address. The `HttpClient` that the SDK creates follows no redirects. If you pass your own `HttpClient`, set `AllowAutoRedirect = false` on its handler.

On a plain client the same calls are `lumo.Auth.RequestWorkloadGrantAsync(subjectToken, audience)`, which takes the agent's access token, and `lumo.Auth.RedeemWorkloadGrantAsync(grant, resource)`. A client with `LumoAuthOptions.Dpop` sends a DPoP proof with both.

**Your organization as the authorization server.** When your organization accepts the agents of another platform (the platform is registered under **AI Agents → Agents → Agent platforms**), an agent of that platform redeems its grant at your token endpoint. With this SDK that is `lumo.Auth.RedeemWorkloadGrantAsync(grant, resource)` on a client that is configured for your organization, without `tokenEndpoint`.

### Carry the user and the purpose through a call chain (transaction tokens)

The entry service of a call chain exchanges the token of an incoming request for a **transaction token**. The transaction token is a signed JWT that lasts 300 seconds. It carries the user, the scope, the purpose and the requesting workload to the services behind the entry service. An administrator switches transaction tokens on for the organization.

```csharp
// In the entry service
using var lumo = new LumoAuthClient(new LumoAuthOptions { OrgId = "acme-corp", ClientId = "gateway-client", ClientSecret = clientSecret });
TransactionToken txn = await lumo.Auth.RequestTransactionTokenAsync(
    incomingAccessToken, purpose: "schedule-meeting", scopes: ["calendar:read"]);
internalRequest.Headers.Add("Txn-Token", txn.Token);

// In an internal service
var verifier = new TransactionTokenVerifier(new TransactionTokenVerifierOptions { Issuer = "https://app.lumoauth.dev/orgs/acme-corp/api/v1" });
TransactionTokenClaims claims = await verifier.VerifyAsync(Request.Headers["Txn-Token"].ToString());
// claims.Txn, claims.Subject, claims.Purpose, claims.Scopes, claims.RequestingWorkload
```

`RequestTransactionTokenAsync` returns a `TransactionToken` with `Token`, `ExpiresIn` and `IssuedTokenType`. `purpose` is 1 to 64 printable ASCII characters without a space. `scopes` can only name scopes that the subject token holds. LumoAuth sets the audience and the lifetime, so the call has no argument for them. An answer that is not a transaction token throws `LumoAuthValidationException`.

The subject token is an access token by default. Pass `subjectTokenType: AuthResource.TokenTypeIdToken` or `AuthResource.TokenTypeJwt` for another kind. A refresh token throws `LumoAuthValidationException` before any request.

The application authenticates with `ClientId` and `ClientSecret` of the client's options, or with the `client:` argument, for example `ClientAuthentication.PrivateKeyJwt(...)`. Without a credential the call throws `LumoAuthConfigException` before any request. An agent makes the same call as itself: `agent.RequestTransactionTokenAsync(subjectToken, purpose: ...)`.

`TransactionTokenVerifier.VerifyAsync` checks the header type `txn_token+jwt`, the signature with the organization's keys, the issuer, the audience (the issuer followed by `/txn`) and the times. It returns `TransactionTokenClaims` or throws `LumoAuthTokenException`. No check can be switched off. Create one verifier and keep it, because it caches the organization's keys. `TransactionTokenVerifier.For(lumo)` creates one for the organization of a configured client, also on a custom domain.

A transaction token is not an access token. `AccessTokenVerifier` refuses a transaction token, and `TransactionTokenVerifier` refuses an access token. Send it in a header of its own, such as `Txn-Token`, and never as a bearer token.

The API errors are `invalid_request` (transaction tokens are not switched on), `unauthorized_client` (the application has no token exchange) and `invalid_scope` (a scope that the subject token does not hold).

### Get access to another application without a second consent (identity assertions)

With Cross App Access, an application exchanges the user's ID token for an **identity assertion** (ID-JAG) that names the authorization server of another application. It presents the assertion there and gets an access token, and the user sees no second consent screen. LumoAuth can take both roles, and an administrator switches each role on for the organization.

```csharp
// 1. At the identity provider: an assertion for the other authorization server
using var lumo = new LumoAuthClient(new LumoAuthOptions { OrgId = "acme-corp", ClientId = "agent-app", ClientSecret = secret });
IdentityAssertion assertion = await lumo.Auth.RequestIdentityAssertionAsync(
    idToken, "https://auth.wiki-app.example.com", scopes: ["mcp:read"], resource: "https://mcp.wiki-app.example.com");

// 2. At the organization that the assertion names: an access token
using var wiki = new LumoAuthClient(new LumoAuthOptions { OrgId = "wiki-app", ClientId = "agent-app-at-wiki", ClientSecret = wikiSecret });
TokenResponse tokens = await wiki.Auth.RedeemIdentityAssertionAsync(assertion);
```

`RequestIdentityAssertionAsync` returns an `IdentityAssertion` with `Assertion`, `ExpiresIn`, `Scope` and `Audience`. The audience is the issuer of the other authorization server, exactly as its discovery document publishes it. The SDK sends it unchanged, so a trailing slash counts.

`RedeemIdentityAssertionAsync` returns the token answer. Its `scopes` argument asks for fewer scopes than the assertion carries. With a `Dpop` signer in the client's options, the access token is bound to the key. The answer has no refresh token: when the access token expires, request a new assertion and redeem it.

An assertion works once and lasts five minutes. The SDK does not keep it and does not repeat a redeem call after an error.

Both calls need a client credential: `ClientId` and `ClientSecret` of the client's options, or the `client:` argument with any `ClientAuthentication`. A client without one throws `LumoAuthConfigException` before any request.

The API errors are `invalid_target` (no policy for the audience), `invalid_scope`, `invalid_grant` (a replayed or expired assertion, an unknown issuer, or a user who cannot be matched), `unauthorized_client` and `access_denied`.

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
    PrivateKeyPem = aauthPrivateKeyPem,             // keypair.PrivateKeyPem, from your secret store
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

### Verify access tokens on your API

An API or an MCP server that receives LumoAuth access tokens (`at+jwt`, RFC 9068) can verify them locally, without a request to LumoAuth for each call:

```csharp
using LumoAuth.Tokens;

var verifier = new AccessTokenVerifier(new AccessTokenVerifierOptions
{
    Issuer = "https://app.lumoauth.dev/orgs/acme-corp/api/v1",   // or CustomDomain = "auth.acme.com"
    Resource = "https://mcp.example.com/mcp",                    // your API: the token's aud must name it
});
builder.Services.AddSingleton(verifier);

app.MapPost("/mcp", async (HttpRequest request, AccessTokenVerifier verifier) =>
{
    var authorization = request.Headers.Authorization.ToString();
    var token = AccessTokenVerifier.ParseAuthorization(authorization)?.Token;
    var url = $"{request.Scheme}://{request.Host}{request.Path}";            // the public address of the request
    AccessTokenClaims claims = await verifier.VerifyAsync(token!, DpopRequest.FromHeaders(request.Method, url, authorization, request.Headers["DPoP"]));
    return claims.HasScope("invoices:read") ? Results.Ok() : Results.Forbid();
});
```

The verifier reads the organization's keys from the discovery document and keeps them for ten minutes. An unknown `kid` makes it read them again, at most every 30 seconds. When LumoAuth cannot be reached, the verifier uses the old keys until one hour after the last successful read. After that it refuses every token with the reason `TOKEN_KEYS_UNAVAILABLE`. RSA keys must have 2048 to 8192 bits. The checks, in order: `typ` is `at+jwt` or `application/at+jwt`, in exactly this spelling; `alg` is RS*, PS* or ES* (never `none` or HMAC); the key fits; the signature; `iss`; `aud` contains your resource; `exp` and `nbf` (60 seconds of skew); `sub`. A test token (`token_use=test`) is refused. A token whose `cnf` has no `jkt` is refused, because the verifier cannot check that binding. For a DPoP-bound token (`cnf.jkt`), the proof of the request is checked too: the DPoP scheme, the proof's key, `htm`, `htu`, `iat`, `ath`, a nonce when you expect one, and a new `jti` of 16 to 512 characters (`ReplayCache`; share one across servers). A proof may be 60 seconds old and 60 seconds ahead of your clock. `ProofMaxAge` raises the age up to 300 seconds, and the verifier refuses a higher value when it is created. The verifier remembers each `jti` for the age plus 60 seconds, and it refuses a proof when the cache cannot record it. `RequireDpop` refuses tokens that are not bound. Each refusal is a `LumoAuthTokenException`: `Reason` names the check (`TOKEN_EXPIRED`, `TOKEN_WRONG_AUDIENCE`, `DPOP_REPLAYED`, …) and `OAuthError` is the error for your `WWW-Authenticate` answer. The claims give `Subject`, `AgentId`, `Actor` and `Act`, `Scopes`, `Capabilities`, `IsDpopBound`, `AuthorizationDetails` and every claim in `Claims`. A token that was revoked before its `exp` still passes; [introspect it](#introspect-a-token) for a call with consequences. This verifier refuses transaction tokens: check those with [`TransactionTokenVerifier`](#carry-the-user-and-the-purpose-through-a-call-chain-transaction-tokens).

### Verify JIT tokens

A JIT token carries a person's approval of one action (just-in-time permissions). A client sends it next to its access token. `JitTokenVerifier` checks it with the rules that every LumoAuth SDK uses:

```csharp
var jit = new JitTokenVerifier(new JitTokenVerifierOptions { Issuer = issuer });   // the org slug is read from the issuer, or set OrgId
JitTokenClaims approval = await jit.VerifyAsync(request.Headers["X-LumoAuth-Jit-Token"]!, new JitTokenCheck
{
    Caller = claims,                                   // the verified access token of the same request
    RequiredDetails = [new { type = "payment_initiation", actions = new[] { "refund" }, identifier = "INV-1001" }],
});
```

The token must have `typ: JWT`, an RS*, PS* or ES* signature from the organization's keys, `iss` = the issuer, `aud` = the organization, `jit: true`, a valid `exp`, and an approval in `permissions.authorization_details` for `permissions.agent_id`. It must belong to the caller: its `sub` is the caller's `sub`, and its agent is the agent that makes the call (`act.sub` of a delegated access token, otherwise its `sub`). An approval covers a required entry when the `type` matches (or is `*`), its `actions` and `locations` contain the required ones (or `*`), and its `identifier` matches (or is `*`). Without a verified access token, pass `ExpectedSubject` and `ExpectedAgent`. A refusal is a `LumoAuthTokenException` (`TOKEN_NOT_FOR_CALLER`, `TOKEN_NOT_COVERED`, …). The verifier does not check revocation or `jti` reuse: a JIT token works until it expires.

### Verify AAuth tokens on a resource server

An API or MCP server that accepts agent tokens verifies them locally against the issuer's keys. `JwksCache` keeps the keys for ten minutes and reads them again for an unknown `kid`, with the same limits as `AccessTokenVerifier`.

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

`VerifyProofOfPossession` accepts a signature once, and only when it is at most 300 seconds old. The signature must cover the method, the authority, the path, the query and the headers that the SDK's own signer covers. Call the method once for each request. The used signatures are in the memory of the process. If your API runs as several instances, pass a shared store in `new ProofOfPossessionOptions { ReplayCache = … }`. The store has the same interface as the one for DPoP proofs, `IDpopReplayCache`.

`ToIncomingRequestAsync()` reads a body of up to 1 MiB and answers 413 for a larger one. `ToIncomingRequestAsync(maxBodyBytes)` sets another limit.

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

The address is a path that starts with one `/`, or a full `http(s)` URL of the same origin as the base URL. The client sends its credential and its `DefaultHeaders` only to that origin. An address without a leading slash, an address such as `//host/x` or `@host/x`, and a URL of another server throw `LumoAuthValidationException` before any request. Calls that are made for other servers still reach them, and they carry only their own token: `JitContext.CallAsync` with a JIT token, `JitContext.CallWithEscalationAsync` with the agent's token and then a JIT token, a delegated request of `DelegationChain`, and an AAuth-signed request.

The HTTP client that the SDK creates follows no redirect: a redirect answer is a `LumoAuthApiException` with the 3xx status. The `LumoAuth` client of the ASP.NET Core integration and the backchannel of its OpenID Connect scheme follow none either. When you pass your own `HttpClient` in the options, give it a handler with `AllowAutoRedirect = false`. .NET removes the `Authorization` header when it follows a redirect, but it keeps `X-API-Key` and, for a 307 or 308 answer, the request body.

`ApiClientConfigAsync()` returns the base path, the credential header and the `HttpClient`, so that a client generated from the OpenAPI document can use the same settings. Pass this `HttpClient` to each API class: `new AdminAgentsApi(cfg.HttpClient, configuration)`. It follows no redirect and sends only to LumoAuth. If you gave the SDK your own `HttpClient`, you get that one back, with its own redirect setting. The generated client does not work on a custom domain, because it builds every path with `/orgs/{orgId}`.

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
│   └── LumoAuthTokenException                                   a local verifier refused a token (Reason, OAuthError)
├── LumoAuthConfigException                CONFIG_ERROR          missing or invalid configuration
├── LumoAuthNetworkException               NETWORK_ERROR         transport failure or SDK timeout (InnerException)
├── LumoAuthApprovalDeniedException        APPROVAL_DENIED       a person said no (Approval; OAuthError for a device or CIBA request)
├── LumoAuthApprovalTimeoutException       APPROVAL_TIMEOUT      nobody answered in time (Approval; OAuthError for a device or CIBA request)
└── LumoAuthApprovalNotDeliveredException  APPROVAL_NOT_DELIVERED  the prompt reached no device (Reason, TaskId)
```

**An error is never permission.** The methods that answer yes or no (`Permissions.CheckAsync`, `CheckAnyAsync`, `CheckAllAsync`, `Zanzibar.CheckAsync`, `Abac.IsAllowedAsync`, `Agents.IsAllowedAsync`, `agent.IsAllowedAsync`) return `true` only when LumoAuth answered with the JSON boolean `true` in `allowed`. An answer without that member, or with a value of another type such as the string `"true"` or the number `1`, is `false`. A refused request, a rate limit and a network failure throw. The `Allowed` property of a decision object follows the same rule. In ASP.NET Core, `[RequirePermission]`, `[RequireRelation]` and `[RequireAbac]` never let the request pass when the check throws a LumoAuth exception. The answer is 503 or 502 (see [Authorize endpoints and controllers](#authorize-endpoints-and-controllers)).

**No answer is kept.** The SDK has no cache of permission, relationship, attribute or Ask answers. Two equal checks are two requests to LumoAuth, so a permission that you take away counts at the next check.

For an API exception, `Code` is the error code from the response body when the server sends one. Otherwise it is the default code in the tree. For example, a 403 scope refusal has the code `forbidden`, but it is still a `LumoAuthPermissionDeniedException`. Match on the exception type rather than on `Code` when you handle HTTP errors.

A few body codes choose the class whatever the status is, because OAuth endpoints answer them with 400 or 401: `invalid_client` (a failed client authentication) is a `LumoAuthAuthenticationException`, `unauthorized_client` and `access_denied` are a `LumoAuthPermissionDeniedException`, and `budget_exceeded` is a `LumoAuthBudgetExceededException`. The device and CIBA polling loops are the exception: there, `access_denied` (a refusal by the person) is a `LumoAuthApprovalDeniedException` and `expired_token` a `LumoAuthApprovalTimeoutException`.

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
| `AuthorizationUrl(request)`, `AuthorizationUrl(clientId, requestUri)` | Builds an authorization URL; the second form for a pushed request. |
| `PushAuthorizationRequestAsync` | Pushes the authorization parameters, or a signed request object (PAR). |
| `CreateRequestObject` | Signs a request object (JAR). |
| `VerifyAuthorizationResponseAsync` | Verifies a signed authorization response (JARM). |
| `ExchangeCodeAsync` | Exchanges an authorization code for tokens. |
| `RefreshTokenAsync` | Gets new tokens with a refresh token. |
| `ClientCredentialsAsync` | Runs the client credentials grant, with a secret or any `ClientAuthentication`. |
| `TokenExchangeAsync` | Runs an RFC 8693 token exchange. |
| `RequestWorkloadGrantAsync` | Asks LumoAuth for a Workload Authorization Grant that names an agent at another authorization server. |
| `RedeemWorkloadGrantAsync` | Presents a Workload Authorization Grant at a token endpoint and returns the access token. |
| `RequestTransactionTokenAsync` | Exchanges the token of an incoming request for a transaction token. `TransactionTokenVerifier` checks one. |
| `RequestIdentityAssertionAsync`, `RedeemIdentityAssertionAsync` | Cross App Access: gets an identity assertion (ID-JAG) for another authorization server, and presents one for an access token. |
| `DeviceAuthorizationAsync`, `PollDeviceTokenAsync` | The device authorization grant (RFC 8628). |
| `BackchannelAuthorizeAsync`, `PollBackchannelTokenAsync` | OpenID CIBA, poll mode. |
| `IntrospectAsync` | Asks LumoAuth about a token (RFC 7662). |
| `RegisterClientAsync`, `GetClientConfigurationAsync` | Dynamic client registration (RFC 7591) and its read (RFC 7592). |
| `ClientAttestationHeaders` | The two headers of attestation-based client authentication. |
| `RevokeAsync` | Revokes a token. |
| `UserInfoAsync` | Reads the OpenID Connect UserInfo for a token. |

### `lumo.Agents`, `lumo.Approvals`, `lumo.Jit`, `lumo.Delegation`, `lumo.Mcp`

| Method | What it does | Credential |
|---|---|---|
| `LumoAgent.RequireUserAuthorizationAsync`, `StartUserAuthorizationAsync`, `PollUserAuthorizationAsync` | Asks a named user to authorize one action (agent CIBA) and returns the JIT token. | Agent |
| `LumoAgent.TrackUsage`, `LumoAgent.FlushUsageAsync` | Usage tracking, off by default. `Agents.ReportUsageAsync` reports one amount at once. | Agent |
| `Agents.ReportToolCallsAsync` | Sends receipts for tool calls. A receipt holds a digest of the arguments, never the arguments. | Agent |
| `Agents.AskAsync`, `Agents.IsAllowedAsync` | Asks whether an action is allowed. `AgentCallOptions.Traceparent` names the trace of the call. | Agent or user token |
| `Agents.ListConnectionsAsync`, `GetConnectionTokenAsync` | The token vault: the connections that the agent may use, and a live provider token. | Agent |
| `Agents.AttestAsync` | Trades a workload's OIDC token for an agent token. | None (the workload token is the credential) |
| `Agents.MeAsync` | Returns the caller's identity, capabilities and workspace. | Agent or user token. Capabilities are empty for a user token without `authz:read`. |
| `Agents.InfoAsync`, `CapabilitiesAsync`, `BudgetAsync` | Reads the agent's UserInfo, capabilities or budget. | Agent |
| `Agents.RegisterAsync` | Registers a new agent. | User token with `admin:agents:write` |
| `Agents.AuthorizeMcpToolAsync` | Asks whether the calling agent may run one tool on a registered MCP server. A deny returns `Allowed` false and does not throw. | Agent |
| `Approvals.RequireAsync` | Creates an approval request, waits, redeems one use and returns only an approved result. Throws for every other outcome. `ApprovalRequest.Call` binds the approval to one exact call. | Agent |
| `Approvals.RequestAndWaitAsync` | The same requests, with the outcome as a value. Check `IsApproved`. | Agent |
| `Approvals.CreateAsync`, `StatusAsync`, `WaitForAsync` | Creates, reads and waits for approval requests, one step at a time. | Agent |
| `Approvals.RedeemAsync` | Redeems one use of an approved request right before the action. Returns only for a confirmed redemption, and is never repeated by the SDK. | Agent |
| `Jit.CreateTaskAsync`, `RequestAsync`, `StatusAsync`, `TokenAsync`, `CompleteTaskAsync` | The JIT task and request lifecycle. `JitContext` wraps these calls. | Agent |
| `Jit.EvaluateTaskAsync` | Runs the risk evaluation of a task now, and does not close it. | User token with `jit:approve` |
| `Jit.RedeemAsync` | Redeems one use of a JIT grant right before the action. Returns only for a confirmed redemption, and is never repeated by the SDK. | The JIT token itself, or the agent with the grant ID |
| `CallDigest.Of`, `CallDigest.Canonical` | The digest of one exact call (`call_sha256`) and its canonical text. No request. | None |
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
| `JwtSigningKey`, `ClientAssertionSigner`, `DpopProofSigner`, `Jws` | `LumoAuth.Jose` | Signing keys, `private_key_jwt` assertions, DPoP proofs and JWS checks. |
| `AccessTokenVerifier`, `JitTokenVerifier`, `TransactionTokenVerifier`, `IssuerKeySet` | `LumoAuth.Tokens` | Verify access tokens, JIT tokens and transaction tokens locally; the organization's keys. |
| `AgentEnrollmentStore` | `LumoAuth` | Reads the agent identities that are stored on the machine. |
| `TraceContext` | `LumoAuth` | Creates and checks W3C `traceparent` values, and puts several calls on one trace. |
| `UsageTracker` | `LumoAuth` | Reads the token count of a model answer. |
| `LumoAuthEnvironment` | `LumoAuth` | The standard environment names, and the read with the names of earlier releases. |
| `McpAuthHandler` | `LumoAuth.Mcp` | The MCP token and DPoP proofs on the requests of the official MCP SDK. |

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
| `[RequireAbac]` always denies, and the log says that the request has no user access token | The authentication scheme that signed the request in saved no user token. | Use a LumoAuth scheme that saves tokens (`SaveTokens`), and request `abac:read`. |
| `[RequireAbac]` always denies with a 403 from LumoAuth in the log | The user token lacks `abac:read`. | Allow `abac:read` on the OAuth client and request it at sign-in. |
| A route with `[RequirePermission]` or `[RequireRelation]` answers 502 `server_error` | LumoAuth refused the application's API key or the request. The log line "LumoAuth gave no decision" has the reason. A frequent one is an API key without the `authz:check` scope, for a check that names the caller as subject. | Give the API key the `authz:check` scope, or check the key and the organization in the configuration. |
| A route with `[RequirePermission]`, `[RequireRelation]` or `[RequireAbac]` answers 503 `temporarily_unavailable` | LumoAuth could not answer: no connection, a timeout, a status 5xx or a rate limit. | Try again after the `Retry-After` time when the answer has one. The log line has the reason. |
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
| `LumoAuthConfigException` at construction | `LumoAuthClient` has no credential, an agent has two credential methods or a stored enrollment that cannot be used, or a call under `/orgs/{orgId}` has no `OrgId`. | Set the options or the environment variables in [Configuration](#configuration). The message names the file of a stored enrollment. |
| `LumoAuthConfigException` "this agent has no credential" from the first call of a `LumoAgent` | No client secret, private key or API key is configured, and no enrollment is stored on this machine. | Enroll the agent with `LumoAgent.EnrollAsync`, or set one credential. |
| The ASP.NET Core application does not start: `LumoAuthConfigException` names `LumoAuth:Audience` | `AddLumoAuthBearer` was called without an audience. | Set `LumoAuth:Audience` or `LUMOAUTH_AUDIENCE` to the Resource URI of your API. |
| The bearer scheme answers 401 `invalid_token` for a token that LumoAuth issued | The token was issued for another audience, or it is an opaque token. | Request the token with `resource` set to the Resource URI of your API, and issue JWT access tokens. |
| `LumoAuthValidationException` about the address from `RequestAsync`, `RequestJsonAsync` or `RequestRawAsync` | The address has no leading `/`, or it is a URL of another server. | Pass a path such as `lumo.OrgPath("/admin/users")`. Call another API with your own `HttpClient`. |
| A file-based app (`dotnet run app.cs`) throws `InvalidOperationException` "Reflection-based serialization has been disabled" | File-based apps build for native AOT by default, which turns off reflection-based JSON. The SDK uses it. | Add `#:property PublishAot=false` at the top of the file. |
| The sign-in ends at the redirect URI with `invalid_request` "This client requires Pushed Authorization Requests" | The application has **Require PAR** on. | Push the request (`PushAuthorizationRequestAsync`), or in ASP.NET Core set `UsePushedAuthorization`. |
| `LumoAuthAuthenticationException` with `invalid_client` from a token request with `PrivateKeyJwt(clientId, () => …)` | The function returned the same assertion again. LumoAuth accepts each `jti` once. | Sign a new assertion in the function, or pass a `ClientAssertionSigner`. |
| `400 invalid_request` "The owner of an agent cannot approve that agent's requests" when a person approves a JIT request | The owner of an agent may not approve its requests. | Ask another person with the `jit.approve` permission, or give the agent another owner. |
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

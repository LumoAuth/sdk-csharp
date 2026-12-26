# LumoAuth.AspNetCore

[LumoAuth](https://lumoauth.dev) for ASP.NET Core 8 and newer. The package registers the `LumoAuth` SDK as services and connects it to ASP.NET Core:

- **Dependency injection** from `appsettings.json` and `LUMOAUTH_*` environment variables.
- **A bearer authentication scheme** that verifies LumoAuth access tokens in your application and turns them into a `ClaimsPrincipal`. It accepts only tokens for your API's audience.
- **OpenID Connect sign-in** with a cookie session, for web apps, including FAPI 2. `MapLumoAuthSignOut()` adds a sign-out route that other sites cannot trigger.
- **Authorization** with `[RequirePermission]`, `[RequireRelation]` and `[RequireAbac]`, and `ILumoAuthorization` for checks inside handlers.
- **A health check** for your LumoAuth organization.
- **Routes for personal agents** with `[RequirePoppySession]`: LumoAuth verifies each request before your handler runs.

It installs the `LumoAuth` SDK with it.

## Install

```bash
dotnet add package LumoAuth.AspNetCore
```

## Quick start

```json
{
  "LumoAuth": {
    "OrgId": "acme-corp",
    "ApiKey": "lmk_...",
    "Audience": "https://api.example.com",
    "Login": { "ClientId": "lumo_abc", "ClientSecret": "..." }
  }
}
```

```csharp
using LumoAuth.AspNetCore;
using LumoAuth.AspNetCore.Authentication;
using LumoAuth.AspNetCore.Authorization;

builder.Services.AddLumoAuth(builder.Configuration);                                    // the "LumoAuth" section
builder.Services.AddAuthentication(LumoAuthDefaults.BearerScheme).AddLumoAuthBearer();   // APIs: bearer tokens for LumoAuth:Audience
// builder.Services.AddLumoAuthWebAppAuthentication(builder.Configuration);             // web apps: cookie + OpenID Connect
builder.Services.AddAuthorization();
builder.Services.AddHealthChecks().AddLumoAuth();

var app = builder.Build();
app.UseAuthentication();
app.UseAuthorization();

app.MapPost("/invoices/{id}/approve", Approve).RequirePermission("invoice.approve");
app.MapGet("/documents/{id}", GetDocument).RequireRelation("viewer", "document:{id}");
app.MapHealthChecks("/health");
// app.MapLumoAuthSignOut();                                                            // web apps: GET and POST /logout
```

## Configuration

| Key | Environment variable | Meaning |
|---|---|---|
| `LumoAuth:BaseUrl` | `LUMOAUTH_URL` | LumoAuth region URL. The default is `https://app.lumoauth.dev`. |
| `LumoAuth:OrgId` | `LUMOAUTH_ORG_ID` | Your organization's slug. Not needed with a custom domain. |
| `LumoAuth:CustomDomain` | `LUMOAUTH_CUSTOM_DOMAIN` | Your organization's own domain, such as `auth.acme.com`. It wins over `LumoAuth:BaseUrl`. |
| `LumoAuth:ApiKey` | `LUMOAUTH_API_KEY` | Organization API key |
| `LumoAuth:Audience` | `LUMOAUTH_AUDIENCE` | The Resource URI of your API. Required when you call `AddLumoAuthBearer`: the bearer scheme accepts only tokens whose `aud` contains it, and the application does not start without it. Not needed for OpenID Connect sign-in alone. |
| `LumoAuth:Login:*` | | `ClientId`, `ClientSecret`, `Scopes` (default `openid`, `profile`, `email`), `CallbackPath` (default `/signin-lumoauth`) and `UsePushedAuthorization` (default `false`) for OpenID Connect sign-in |
| `LumoAuth:Agent:*` | `LUMOAUTH_AGENT_CLIENT_ID`, `LUMOAUTH_AGENT_CLIENT_SECRET`, `LUMOAUTH_AGENT_PRIVATE_KEY`, `LUMOAUTH_AGENT_KEY_ID`, `LUMOAUTH_AGENT_API_KEY`, `LUMOAUTH_AGENT_PROFILE`, `LUMOAUTH_HOME`, `LUMOAUTH_REPORT_USAGE` | Registers a `LumoAgent` singleton. An enrolled agent has no credential in the configuration: call `.AddAgent()`. |
| `LumoAuth:AAuth:*` | | `AgentIdentifier` and `PrivateKeyPem` register an `AAuthClient` singleton |
| `LumoAuth:ClientId`, `LumoAuth:ClientSecret` | `LUMOAUTH_CLIENT_ID`, `LUMOAUTH_CLIENT_SECRET` | The client ID and secret of a confidential application. The routes for personal agents use them (the application's allowed scopes must include `poppy:verify`), and so do the transaction token and identity assertion calls. OpenID Connect sign-in uses them when `LumoAuth:Login:ClientId` is not set. |
| `LumoAuth:Poppy:PublicOrigin` | | The address that personal agents call, for example `https://shop.example.com`. Required for `UsePoppySessions()`. |

Each value can be set as a member of the `LumoAuth` section (`LumoAuth:OrgId`, or the environment variable `LumoAuth__OrgId`) or under its standard name (`LUMOAUTH_ORG_ID`, as an environment variable or as a key of any configuration source). The section wins when both are set.

Add `authz:read` to `Login:Scopes` when the app lists the user's permissions. Add `abac:read` when the app uses `[RequireAbac]`.

`Login:UsePushedAuthorization` pushes every sign-in to LumoAuth first (PAR, RFC 9126), as an application with **Require PAR** or a FAPI profile needs. With the OpenID Connect handler of ASP.NET Core 9 and newer, it sets the handler's own `PushedAuthorizationBehavior` to `Require`; that handler also pushes by default whenever the discovery document names a PAR endpoint. With the ASP.NET Core 8 handler, the integration pushes the request itself, also with `AuthenticationMethod = FormPost`.

For a FAPI 2 application, also set `Login:PrivateKey` and `Login:KeyId` (`private_key_jwt` on the pushed request, the code exchange and every refresh), `Login:UseSignedRequestObject` (a signed request object), `Login:ResponseMode` = `jwt` (a signed answer, verified before the code is used) and `Login:UseDpop` (DPoP-bound tokens; `Login:DpopPrivateKey` keeps the key across restarts). `LumoAuthSessionTokens` renews the session's tokens the same way and keeps the ID token for the sign-out; `services.AddHttpClient(…).AddLumoAuthUserToken()` sends the user's token, with DPoP proofs, to the server of the client's `BaseAddress` and to the servers that you name in the call.

## Use a custom domain

An organization can serve LumoAuth on its own domain. Set `LumoAuth:CustomDomain`, and every part of the package uses that domain:

```json
{
  "LumoAuth": {
    "CustomDomain": "auth.acme.com",
    "ApiKey": "lmk_...",
    "Login": { "ClientId": "lumo_abc", "ClientSecret": "..." }
  }
}
```

- The organization ID is not needed. If `LumoAuth:OrgId` is set too, the SDK never puts it in a path.
- Paths have no `/orgs/...` segment: the bearer scheme reads the keys from `https://auth.acme.com/api/v1/.well-known/jwks.json`.
- The issuer is the bare domain, `https://auth.acme.com`. The OpenID Connect sign-in accepts exactly that issuer, and reads the discovery document from `https://auth.acme.com/api/v1/.well-known/openid-configuration`.
- The `LumoAgent` and `AAuthClient` singletons, the health check and `UsePoppySessions()` use the same domain.
- The AAuth issuer is the exception. It keeps the platform form, and `AAuthClient.GetIssuerAsync()` reads it from the domain. Set `LumoAuth:AAuth:Issuer` to skip that request.

A value with a path, a query, a fragment or credentials throws `LumoAuthConfigException`.

## How authorization checks run

The attributes and `ILumoAuthorization` run a live LumoAuth check for each request:

- **After an OpenID Connect sign-in**, the check runs with the access token that the sign-in saved.
- **For a bearer token for your API alone** (its audience is your Resource URI), the check runs with the API key and names the token's subject. LumoAuth's own API does not accept such a token, and the package never sends it there. A subject of the form `agent_<id>` is checked as that agent. The API key needs the `authz:check` scope.
- **For a bearer token that LumoAuth's own API accepts too**, the check runs with that token.
- **When another scheme saved no token**, the check runs with the API key and names the principal's `sub` claim. The API key needs the `authz:check` scope here too.

ABAC checks (`[RequireAbac]` and `ILumoAuthorization.AbacAsync`) always run with the user's own access token, because the ABAC routes do not accept API keys. The token needs the `abac:read` scope:

- After an OpenID Connect sign-in, the SDK takes the token that the handler saved. Keep `Login:SaveTokens` on (the default) and add `abac:read` to `Login:Scopes`.
- On an API request, the SDK takes the token that the bearer scheme verified, when LumoAuth's own API accepts that token. For a bearer token for your API alone, the check is denied and a warning is logged.
- An authentication scheme of your own must save its token (`properties.StoreTokens`, with the name `access_token`). A token in the `Authorization` header that no scheme verified is never used.
- If neither exists, the check is denied and a warning is logged. The SDK never sends the API key to the ABAC routes.

A missing permission gives 403, and a request without a signed-in principal gives 401.

When LumoAuth gives no decision, the request never passes, and the caller does not get a 403. The answer is 503 with `{"error":"temporarily_unavailable"}` when LumoAuth could not answer (no connection, a timeout, a status 5xx or 429). It is 502 with `{"error":"server_error"}` when LumoAuth refused the API key or the request, or when its answer could not be read. Where the check ran with the caller's own token and LumoAuth no longer accepts that token, the caller gets the usual challenge. The reason is in the application's log, at warning level, and never in the answer. `AddLumoAuth` registers `LumoAuthAuthorizationResultHandler` for this. A result handler of your own that you register after `AddLumoAuth` must read `LumoAuthCheckFailure.Get(context)` and call `WriteAsync`.

## Verify requests from personal agents

A personal agent acts for one user. It calls your API with the `Poppy-Session` header of the [Personal Agent Protocol](https://personalagentprotocol.org). `UsePoppySessions()` asks LumoAuth to verify each request to a marked route, and your handler reads who the request is from.

The helper authenticates as one of your confidential applications. That application's allowed scopes must include `poppy:verify`.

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

app.MapGet("/api/orders", (HttpContext http) =>
{
    PoppyVerification who = http.GetPoppyVerification()!;
    return Results.Ok(new { agent = who.ClientId, account = who.Account!.Sub });
}).RequirePoppySession("orders:read");

app.Run();
```

Controllers use `[RequirePoppySession("orders:read")]`. Both forms accept several scopes, a `Resource` and `AllowReplay`.

- The URL that LumoAuth verifies is `PublicOrigin` followed by the path of the request as the client sent it. `PublicOrigin` comes from configuration. The helper never reads the `Host` or `X-Forwarded-*` headers.
- A verified request reaches your handler. `HttpContext.GetPoppyVerification()` returns the result.
- A refusal is relayed unchanged: the status, the headers and the body that LumoAuth returned. Your handler does not run.
- An SDK error is never relayed. The helper does not catch the exception, so ASP.NET Core answers with a 500.
- A missing `PublicOrigin`, client ID or client secret stops the application when it starts.

If you call `UseRouting()` yourself, call `UsePoppySessions()` after it. When you call `lumo.Poppy.VerifyRequestAsync` in your own code, `Response.WritePoppyRefusalAsync(result)` relays a refusal in one line.

## More information

- Full guide: [github.com/lumoauth/sdk-csharp](https://github.com/lumoauth/sdk-csharp#use-lumoauth-in-aspnet-core)
- Quickstart: [docs.lumoauth.dev/quickstarts/aspnetcore](https://docs.lumoauth.dev/quickstarts/aspnetcore)
- Session verification for personal agents: [docs.lumoauth.dev/agents/personal-agent-protocol-verify](https://docs.lumoauth.dev/agents/personal-agent-protocol-verify)

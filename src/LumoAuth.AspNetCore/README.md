# LumoAuth.AspNetCore

[LumoAuth](https://lumoauth.dev) for ASP.NET Core 8 and newer. The package registers the `LumoAuth` SDK as services and connects it to ASP.NET Core:

- **Dependency injection** from `appsettings.json` and `LUMOAUTH_*` environment variables.
- **A bearer authentication scheme** that turns LumoAuth access tokens into a `ClaimsPrincipal`.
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
    "Login": { "ClientId": "lumo_abc", "ClientSecret": "..." }
  }
}
```

```csharp
using LumoAuth.AspNetCore;
using LumoAuth.AspNetCore.Authentication;
using LumoAuth.AspNetCore.Authorization;

builder.Services.AddLumoAuth(builder.Configuration);                                    // the "LumoAuth" section
builder.Services.AddAuthentication(LumoAuthDefaults.BearerScheme).AddLumoAuthBearer();   // APIs: bearer tokens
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
| `LumoAuth:Login:*` | | `ClientId`, `ClientSecret`, `Scopes` (default `openid`, `profile`, `email`), `CallbackPath` (default `/signin-lumoauth`) and `UsePushedAuthorization` (default `false`) for OpenID Connect sign-in |
| `LumoAuth:Agent:*` | `AGENT_CLIENT_ID`, `AGENT_CLIENT_SECRET` | Registers a `LumoAgent` singleton |
| `LumoAuth:AAuth:*` | | `AgentIdentifier` and `PrivateKeyPem` register an `AAuthClient` singleton |
| `LumoAuth:ClientId`, `LumoAuth:ClientSecret` | | The client ID and secret of a confidential application whose allowed scopes include `poppy:verify`. Only the routes for personal agents use them. |
| `LumoAuth:Poppy:PublicOrigin` | | The address that personal agents call, for example `https://shop.example.com`. Required for `UsePoppySessions()`. |

Add `authz:read` to `Login:Scopes` when the app lists the user's permissions. Add `abac:read` when the app uses `[RequireAbac]`.

`Login:UsePushedAuthorization` pushes every sign-in to LumoAuth first (PAR, RFC 9126), as an application with **Require PAR** or a FAPI profile needs. With the OpenID Connect handler of ASP.NET Core 9 and newer, it sets the handler's own `PushedAuthorizationBehavior` to `Require`; that handler also pushes by default whenever the discovery document names a PAR endpoint. With the ASP.NET Core 8 handler, the integration pushes the request itself, also with `AuthenticationMethod = FormPost`.

For a FAPI 2 application, also set `Login:PrivateKey` and `Login:KeyId` (`private_key_jwt` on the pushed request, the code exchange and every refresh), `Login:UseSignedRequestObject` (a signed request object), `Login:ResponseMode` = `jwt` (a signed answer, verified before the code is used) and `Login:UseDpop` (DPoP-bound tokens; `Login:DpopPrivateKey` keeps the key across restarts). `LumoAuthSessionTokens` renews the session's tokens the same way and keeps the ID token for the sign-out; `services.AddHttpClient(…).AddLumoAuthUserToken()` sends the user's token, with DPoP proofs, on your own calls.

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
- Paths have no `/orgs/...` segment: the bearer scheme reads `https://auth.acme.com/api/v1/oauth/userinfo`.
- The issuer is the bare domain, `https://auth.acme.com`. The OpenID Connect sign-in accepts exactly that issuer, and reads the discovery document from `https://auth.acme.com/api/v1/.well-known/openid-configuration`.
- The `LumoAgent` and `AAuthClient` singletons, the health check and `UsePoppySessions()` use the same domain.
- The AAuth issuer is the exception. It keeps the platform form, and `AAuthClient.GetIssuerAsync()` reads it from the domain. Set `LumoAuth:AAuth:Issuer` to skip that request.

A value with a path, a query, a fragment or credentials throws `LumoAuthConfigException`.

## How authorization checks run

The attributes and `ILumoAuthorization` run a live LumoAuth check for each request:

- **When the scheme saved the caller's access token** (both LumoAuth schemes do), the check runs with that token.
- **When no token was saved**, the check runs with the API key and names the signed-in user as the subject. The subject is the principal's `sub` claim, which is the user's LumoAuth ID for LumoAuth sign-ins. A principal whose `sub` is `agent_<id>` is checked as that agent. The API key then needs the `authz:check` scope.

ABAC checks (`[RequireAbac]` and `ILumoAuthorization.AbacAsync`) always run with the user's own access token, because the ABAC routes do not accept API keys. The token needs the `abac:read` scope:

- After an OpenID Connect sign-in, the SDK takes the token that the handler saved. Keep `Login:SaveTokens` on (the default) and add `abac:read` to `Login:Scopes`.
- On an API request, the SDK takes the token that the bearer scheme verified.
- An authentication scheme of your own must save its token (`properties.StoreTokens`, with the name `access_token`). A token in the `Authorization` header that no scheme verified is never used.
- If neither exists, the check is denied and a warning is logged. The SDK never sends the API key to the ABAC routes.

A missing permission gives 403, and a request without a signed-in principal gives 401. If LumoAuth cannot be reached, the request is denied with 403 and a warning is logged.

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

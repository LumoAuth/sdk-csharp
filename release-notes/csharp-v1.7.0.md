# LumoAuth .NET SDK v1.7.0 (`csharp-v1.7.0`)

**Release Date:** November 26, 2026  
**Tag:** `csharp-v1.7.0`

## Packages Updated

| Package | Version |
| :--- | :--- |
| `LumoAuth` | `1.7.0` |
| `LumoAuth.AspNetCore` | `1.7.0` |

Both packages have code changes.

The `lumo.Poppy` calls need a LumoAuth server that has these three endpoints:

- `POST /orgs/{orgId}/api/v1/poppy/sessions/verify`
- `POST /orgs/{orgId}/api/v1/poppy/sessions/status`
- `POST /orgs/{orgId}/api/v1/poppy/sessions/end`

---

## Highlights & New Features

### 1. Verify Requests from Personal Agents (`LumoAuth`, `LumoAuth.AspNetCore`)

A personal agent that follows the [Personal Agent Protocol](https://personalagentprotocol.org) sends the `Poppy-Session` header to your own API, not to LumoAuth. The new `lumo.Poppy` resource asks LumoAuth who such a request is from: the personal agent, its user, the Session, and the account when the request carries an access token.

- **Three calls.** `lumo.Poppy.VerifyRequestAsync()`, `lumo.Poppy.GetSessionStatusAsync()` and `lumo.Poppy.EndSessionAsync()`.
- **The calls authenticate as a confidential application.** `LumoAuthOptions` has two new properties, `ClientId` and `ClientSecret`. The `lumo.Poppy` calls send them with HTTP Basic. They never send the API key or a bearer token, and no other call uses the two values. The allowed scopes of the application must include `poppy:verify`.
- **A client with only these credentials is valid.** A `ClientId` with a `ClientSecret` counts as a credential, so the constructor needs no API key.
- **A refusal is a result, not an exception.** `VerifyRequestAsync()` returns a `PoppyVerification` with `Active` set to `false`. Its `Response` holds the status, the headers and the body for the personal agent. Send that response unchanged.
- **An exception is about your service.** A status other than 200 throws the usual exception: `LumoAuthAuthenticationException` (401), `LumoAuthPermissionDeniedException` (403), `LumoAuthNotFoundException` (404) or `LumoAuthRateLimitException` (429). Never relay it to the personal agent. Answer with a 500.
- **A malformed answer is never read as verified.** A 200 answer that is neither a verified result nor a well-formed refusal throws `LumoAuthValidationException`.
- **Only the protocol's headers leave your server.** You may pass every header of the request. The SDK sends five: `Poppy-Session`, `Poppy-Version`, `Poppy-Extensions`, `Authorization` and `DPoP`.

**ASP.NET Core.** `app.UsePoppySessions()` verifies each request to a marked route before your handler runs. Mark a route with `.RequirePoppySession()` on a minimal API endpoint or a route group, or with `[RequirePoppySession]` on a controller or an action.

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

// The request must carry an access token that has the orders:read scope.
app.MapGet("/api/orders", (HttpContext http) =>
{
    PoppyVerification who = http.GetPoppyVerification()!;
    return Results.Ok(new { account = who.Account!.Sub, scopes = who.Account.Scopes });
}).RequirePoppySession("orders:read");

app.Run();
```

- **A verified request reaches your handler.** Read the result with `HttpContext.GetPoppyVerification()`.
- **A refusal is relayed unchanged.** The personal agent gets the status, the headers and the body that LumoAuth returned. Your handler does not run.
- **An SDK error is never relayed.** The helper does not catch the exception, so ASP.NET Core answers the personal agent with a 500.
- **The URL comes from your configuration.** It is `LumoAuth:Poppy:PublicOrigin` followed by the path of the request as the client sent it. The helper never reads the `Host` header or the `X-Forwarded-*` headers, and it does not read the request body.
- **A missing setting stops the application when it starts:** `PublicOrigin`, the client ID or the client secret.
- `.RequirePoppySession(PoppyVerifyOptions)` and the properties `Resource` and `AllowReplay` of the attribute set the other options. An attribute on an action replaces the attribute on its controller.
- `HttpResponse.WritePoppyRefusalAsync(refusal)` relays a refusal from your own code.
- `.AddPoppySessions(o => …)` on the builder sets `LumoAuthPoppyOptions.PublicOrigin` in code.

**Outside ASP.NET Core.** Call `VerifyRequestAsync(publicOrigin, method, rawTarget, headers, options)` yourself, or pass a `PoppyRequest` when you already hold the full public URL. The static `PoppyResource.BuildVerifyBody()` returns the JSON body without sending it.

**Sessions.** `GetSessionStatusAsync(personalAgent, sid)` returns a `PoppySessionStatus` whose `Status` is `active`, `ended` or `unknown`. An unknown Session is a result, not an error. `EndSessionAsync(personalAgent, sid)` returns `false` when the Session had ended before, and throws `LumoAuthNotFoundException` for an unknown Session.

New public names:

- **`LumoAuth`:** `PoppyResource`, `LumoAuthClient.Poppy`, `LumoAuthOptions.ClientId` and `ClientSecret`, and the route constants `Routes.PoppyVerifyRequest`, `Routes.PoppyGetSessionStatus` and `Routes.PoppyEndSession`.
- **`LumoAuth.Models`:** `PoppyRequest`, `PoppyVerifyOptions`, `PoppyVerification`, `PoppySessionStatus` and the types of their members.
- **`LumoAuth.AspNetCore`:** `LumoAuthPoppyOptions` and `AddPoppySessions()`.
- **`LumoAuth.AspNetCore.Poppy`:** `UsePoppySessions()`, `RequirePoppySessionAttribute`, `RequirePoppySession()`, `GetPoppyVerification()` and `WritePoppyRefusalAsync()`.

### 2. Custom Domains (`LumoAuth`, `LumoAuth.AspNetCore`)

An organization can serve LumoAuth on its own domain, for example `https://auth.acme.com`. Before this release, the SDK put `/orgs/{orgId}` in every organization path. A custom domain does not serve such a path, so every call to it got 404. The new option `CustomDomain` fixes that.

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

Console.WriteLine(lumo.Issuer);   // https://auth.acme.com
```

With a custom domain:

- **No path has the `/orgs/...` segment.** A path that never had the segment, such as `/api/v1/authz/check`, stays the same.
- **The organization ID is not needed.** When you set `OrgId` too, the SDK never puts it in a path.
- **The custom domain wins over the base URL.** The SDK does not use `BaseUrl` or `LUMOAUTH_URL` for any request.
- **The issuer is the bare domain**, `https://auth.acme.com`. The new property `lumo.Issuer` returns it.

| Where | How you set it |
| :--- | :--- |
| `LumoAuthClient` | `LumoAuthOptions.CustomDomain`, or `LUMOAUTH_CUSTOM_DOMAIN` |
| `LumoAgent` | `LumoAgentOptions.CustomDomain`, or `LUMOAUTH_CUSTOM_DOMAIN` |
| `AAuthClient` | `AAuthClientOptions.CustomDomain`, or `LUMOAUTH_CUSTOM_DOMAIN` |
| `JitContext`, `DelegationChain` | Nothing: they follow the agent that you pass |
| ASP.NET Core | `LumoAuth:CustomDomain` in configuration |

- **The value** is a host name or an `https://` origin. The SDK changes it to `https://<host>[:port]` in lower case. Plain `http://` works only for `localhost`, `127.0.0.1` and `[::1]`. A value with a path, a query, a fragment or credentials throws `LumoAuthConfigException` when you create the client.
- **In ASP.NET Core, every part uses the domain:** the bearer scheme, the OpenID Connect sign-in, the authorization checks, the health check and the routes for personal agents. The OpenID Connect sign-in accepts exactly the bare domain as issuer, and not the platform form.
- **New members:** `lumo.Issuer`, `lumo.CustomDomain`, `agent.CustomDomain`, `aauth.CustomDomain` and the constant `LumoAuthOptions.EnvCustomDomain`.

**AAuth keeps the platform issuer.** LumoAuth names the AAuth issuer with the platform address on every host, for example `https://app.lumoauth.dev/orgs/acme-corp/api/v1`. An AAuth token carries that address as `iss`, and an agent addresses it as the audience. So `AAuthClient` sends its requests to the custom domain, but it never derives the AAuth issuer from the domain.

- The new method `AAuthClient.GetIssuerAsync()` returns the AAuth issuer in every configuration. With a custom domain it reads the issuer from the issuer metadata document of the domain and keeps it.
- The new option `AAuthClientOptions.Issuer` sets the issuer without a request.
- The new method `AAuthVerifier.DiscoverIssuerAsync(customDomain)` reads the issuer for a resource server. Pass the result to `JwksCache`.

**Paths that you write yourself.** `lumo.OrgPath("/x")` returns `/api/v1/x` on a custom domain, so build paths with it. The SDK removes the `/orgs/...` segment from a path that you write only when it names the client's own `OrgId`.

**The generated client does not work on a custom domain.** `LumoAuth.ApiClient` builds every path with `/orgs/{orgId}`. Use it with the platform URL and the organization ID.

---

## Upgrade Notes

- **Nothing changes for a client without a custom domain.** Every address on the LumoAuth host is the same as in 1.6.0. No public member was removed or renamed.
- **If your organization has a custom domain, set `CustomDomain`, not `BaseUrl`.** A client that gets the domain as `BaseUrl` still sends `/orgs/{orgId}` paths, and the domain answers 404.
- **Tokens must come from the custom domain.** With `LumoAuth:CustomDomain`, the OpenID Connect sign-in accepts only tokens whose issuer is the bare domain.
- **Check your environment for `LUMOAUTH_CUSTOM_DOMAIN`.** When the variable is set, `LumoAuthClient`, `LumoAgent` and `AAuthClient` use the domain, also when you set `BaseUrl` in code. The OpenID Connect sign-in of `LumoAuth.AspNetCore` reads it too.
- **On a custom domain, the property `AAuthClient.Issuer` throws until the issuer is known.** It throws `LumoAuthConfigException` until `GetIssuerAsync()` has run, unless you set `AAuthClientOptions.Issuer`. Without a custom domain it returns the same value as before.
- **Do not write the custom domain as the AAuth issuer.** Read the issuer with `AAuthVerifier.DiscoverIssuerAsync()`.
- **A token source of your own has one new member.** `ITokenSource` has a new property `CustomDomain` with the default `null`, so an existing implementation compiles unchanged and keeps the platform form. Return the domain from it when your source addresses a custom domain. `JitContext` and `DelegationChain` read it.
- **To use `lumo.Poppy`, set up a confidential application.** Add `poppy:verify` to its allowed scopes under **Applications**, and set `ClientId` and `ClientSecret`. Without both values, a call throws `LumoAuthConfigException` before any request is sent.
- **`ClientId`, `ClientSecret` and the public origin have no `LUMOAUTH_*` variable.** Set them in code, or under `LumoAuth:ClientId`, `LumoAuth:ClientSecret` and `LumoAuth:Poppy:PublicOrigin`.
- **Set `PublicOrigin` to the address that personal agents call.** Add the base path if a proxy removes one, for example `https://example.com/shop`. With a wrong value, every personal agent is refused with `invalid_session`, and the description names the URL (`htu`).
- **Call `UsePoppySessions()` after `UseRouting()`** if you call `UseRouting()` yourself. A request to a marked route fails with a 500 when `UsePoppySessions()` did not run for it.
- **Verify each request once.** A Session JWT is good for one verification. Set `AllowReplay` on a route only when your service checks the same request in several places. Do not cache a result.
- **In the Development environment, the developer exception page shows an SDK error**, as it does for every exception. Do not expose that environment to personal agents.
- No dependency changes in this release. The packages still target `net8.0`.

---

## Documentation & Tests

- Added a dated `1.7.0` section to `CHANGELOG.md` with the five new features.
- `README.md` has two new guides: "Use a custom domain" and "Verify requests from personal agents". It also has a reference section for `lumo.Poppy` and four new rows in the troubleshooting table.
- `src/LumoAuth.AspNetCore/README.md` describes `LumoAuth:CustomDomain` and the helpers for personal agents.
- No README names an SDK version any more. The root README said 1.0.0. It now points to NuGet and to this folder.
- Bumped `<LumoAuthVersion>` in `Directory.Build.props` to `1.7.0`. This sets `SdkVersion.Version` and the NuGet versions of both packages.
- Added `PoppyTests`. It runs every case of `vectors/poppy-verification.json` from the SDK contract: the request body, the verified and refused answers, the malformed answers, and the two Session calls.
- Added `CustomDomainTests` to `LumoAuth.Tests`. It runs every case of `vectors/custom-domain.json` from the SDK contract: every route in both forms, the derived addresses, the AAuth issuer and the accepted and refused values.
- Added `PoppySessionTests` and `CustomDomainTests` to `LumoAuth.AspNetCore.Tests`. They cover the three outcomes of `UsePoppySessions()`, the relay of a refusal, the public URL under a path base, and each part of the ASP.NET Core integration on a custom domain.
- `Routes.cs` is still generated from `sdk-contract/routes.json`. `RoutesTests` checks the three new routes.
- `dotnet test` passes: 167 tests in `LumoAuth.Tests` and 56 in `LumoAuth.AspNetCore.Tests`. None is skipped.
- Added the release notes for 1.6.0 (`release-notes/csharp-v1.6.0.md`).

---

## Commit Log (`csharp-v1.6.0..csharp-v1.7.0`)

- `d13760f` — `release: LumoAuth@1.7.0`
- `1422b27` — `Add Poppy session verification tests and enhance routing`
- `3a32996` — `fix: update release notes for LumoAuth .NET SDK v1.6.0 to clarify capability format changes`
- `ec4ad2c` — `Merge branch 'main' of github.com:LumoAuth/sdk-csharp`
- `df1c9e9` — `release: add release notes for LumoAuth .NET SDK v1.6.0 with updates to capabilities and endpoint paths`
- `60e714e` — `Merge pull request #6 from LumoAuth/release/csharp-1.6.0`

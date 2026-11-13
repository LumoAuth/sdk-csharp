# LumoAuth .NET SDK v1.5.0 (`csharp-v1.5.0`)

**Release Date:** November 13, 2026  
**Tag:** `csharp-v1.5.0`

## Packages Updated

| Package | Version |
| :--- | :--- |
| `LumoAuth` | `1.5.0` |
| `LumoAuth.AspNetCore` | `1.5.0` |

---

## Fixes

### `web.magicLink` Route Points to the Endpoint for Your Own Sign-In Form (`LumoAuth`)

The route `web.magicLink` (`Routes.WebMagicLink`) pointed to the hosted login page's form endpoint, `POST /orgs/{orgId}/magic-link`. That endpoint accepts a request only from the hosted page itself, so the server refused every request that your own code sent to it.

- `web.magicLink` now points to `POST /orgs/{orgId}/api/v1/oauth/magic-link` (`src/LumoAuth/Routes.cs`). This endpoint is for applications that render their own sign-in form.
- The comment of the `webauth` route group now reads "Sign-in helpers for applications that render their own sign-in form".
- `web.checkEmail` did not change.
- No SDK method calls this route. The fix matters only to code that does one of these things:
  - reads the route table: `Routes.Get(...)`, `Routes.All` or `lumo.Transport.Resolve(...)`
  - sends the route with `lumo.Transport.CallAsync(...)` or `lumo.Transport.CallElementAsync(...)`

How to call the new endpoint:

- Send a JSON body with `email` and `client_id`. `client_id` must name an active application of your organization. You can also send `return_to` (the page of your application to go to after sign-in) and `captcha_token`.
- Send the request with no credential: build it with `ApiRequest.Json(...).NoAuth()`. The server refuses a request that carries a token or an API key.
- The server answers `{"status": "sent"}` whether or not the address belongs to an account.
- When sign-in links are off for your organization, the server answers 404 with `magic_link_disabled`.

```csharp
using LumoAuth;
using LumoAuth.Internal;

var body = new Dictionary<string, object?>
{
    ["email"] = "ada@example.com",
    ["client_id"] = "your-client-id",
    ["return_to"] = "https://app.example.com/welcome",
};

// {orgId} is filled from the client's OrgId.
await lumo.Transport.CallElementAsync(
    Routes.WebMagicLink,
    null,
    ApiRequest.Json(body).NoAuth(),
    cancellationToken);
```

---

## Upgrade Notes

- **Code that used `web.magicLink` now reaches a working endpoint.** If your code sent the route with a form body or with a credential, change it to a JSON body sent with `NoAuth()`, as shown above.
- **No public API changed.** No method, type or option was added, removed or renamed.
- No dependency changes in this release. The packages still target `net8.0`.

---

## Documentation & Tests

- Added a dated `1.5.0` section to `CHANGELOG.md`.
- Added the release notes for 1.4.0 (`release-notes/csharp-v1.4.0.md`).
- Bumped `<LumoAuthVersion>` in `Directory.Build.props` to `1.5.0`. This sets `SdkVersion.Version` and the NuGet versions of `LumoAuth` and `LumoAuth.AspNetCore`.
- `sdk-contract` lists the new path for `web.magicLink` and version `1.5.0` for the C# SDK.
- No tests were added or changed in this release.

---

## Commit Log (`csharp-v1.4.0..csharp-v1.5.0`)

- `c1d50fd` — `release: LumoAuth@1.5.0`
- `4c05282` — `fix: update route for web.magicLink to correct endpoint and improve request handling`
- `6f44f12` — `fix: update route descriptions and correct endpoint path for magic link`
- `bcd98a6` — `feat: add release notes for LumoAuth .NET SDK v1.4.0 with usage reporting and capability matching updates`

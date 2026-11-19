# LumoAuth .NET SDK v1.6.0 (`csharp-v1.6.0`)

**Release Date:** November 18, 2026  
**Tag:** `csharp-v1.6.0`

## Packages Updated

| Package | Version |
| :--- | :--- |
| `LumoAuth` | `1.6.0` |
| `LumoAuth.AspNetCore` | `1.6.0` |

---

## Highlights & Fixes

### 1. Capabilities in `<resource>:<action>` Form (`LumoAuth`, `LumoAuth.AspNetCore`)

An agent capability is one of the agent's OAuth scope values. LumoAuth now writes every capability as `<resource>:<action>`, such as `invoices:read`, with the wildcard `invoices:*`. The SDK's capability matching follows the server again.

- `AgentCapability.Normalize()` now returns the server's canonical form, with `:` between the parts. It trims the name, lower-cases ASCII letters, turns every `.` into `:`, collapses runs of `:` and trims `:` from both ends.
- A `-` is now part of a name, not a separator. `pull-requests:comment` is one resource and one action, and `invoices-read` is a different capability from `invoices:read`.
- A name that ends in `:*` covers every action under that prefix, at any depth, but not the prefix itself. `invoices:*` covers `invoices:read` and `invoices:read:draft`, but not `invoices` and not `invoices-archive:read`.
- A `.` is still read as `:` when the SDK compares. A dotted permission slug such as `invoices.read` matches the held `invoices:read`, and a capability stored as `invoices.*` still covers `invoices:read`.
- The same rules apply in all of these places:
  - `AgentCapability.Normalize()`, `AgentCapability.Covers()` and `AgentCapability.AnyCovers()`
  - `LumoAgent.HasCapabilityAsync()` and `LumoAgent.RequireCapabilityAsync()`
  - the `ClaimsPrincipal.HasCapability()` extension in `LumoAuth.AspNetCore`

| Input to `AgentCapability.Normalize()` | 1.5.0 | 1.6.0 |
| :--- | :--- | :--- |
| `"Invoices:Read"` | `"invoices.read"` | `"invoices:read"` |
| `"Invoices.Read"` | `"invoices.read"` | `"invoices:read"` |
| `"invoices-read"` | `"invoices.read"` | `"invoices-read"` |

```csharp
AgentCapability.Normalize("Pull-Requests.Comment");    // "pull-requests:comment"
AgentCapability.Covers("users:*", "USERS.DELETE");     // true
AgentCapability.Covers("users:*", "users-delete");     // false: "-" is part of a name
AgentCapability.Covers("invoices:*", "invoices");      // false
```

### 2. Resource-First Default Scope for Delegation (`LumoAuth`)

- `ConsentUrlRequest.DefaultScopes` is now `["documents:read"]`. Earlier releases used `["read:documents"]`.
- `lumo.Delegation.ConsentUrl(…)` and `DelegationChain.ConsentUrl(…)` use this default when you pass no scopes.
- Every scope, capability and Ask action in the XML docs and `README.md` now puts the resource first: `documents:read`, `web:search`, `email:send`, `files:delete`.

### 3. `web.checkEmail` Points to the Email-First API (`LumoAuth`)

- The route `web.checkEmail` (`Routes.WebCheckEmail`) now points to `POST /orgs/{orgId}/api/v1/oauth/check-email` (`src/LumoAuth/Routes.cs`).
- Before, it pointed to `POST /orgs/{orgId}/check-email`. That path is the route of the hosted login page, and it does not answer other sites.
- No SDK method calls this route. The fix matters only to code that does one of these things:
  - reads the route table: `Routes.Get(...)`, `Routes.All` or `lumo.Transport.Resolve(...)`
  - sends the route with `lumo.Transport.CallAsync(...)` or `lumo.Transport.CallElementAsync(...)`

The endpoint is for applications that render their own sign-in form. It reports the sign-in methods that the organization offers, so that the form can show the next step after a person types an email address.

- **Send a JSON body** with `email` and `client_id`. `client_id` must name an active application of your organization.
- **Send the request with no credential:** build it with `ApiRequest.Json(...).NoAuth()`. LumoAuth refuses a request to this endpoint that carries a token or an API key.
- **A request from a browser must come from one of the application's allowed origins.**
- **The answer is the same for every address.** `exists` is always `true`, and `magic_link_enabled`, `passkey_enabled` and `password_enabled` hold the organization's methods. The answer does not say whether the address has an account, so show the same next step to everyone.

```csharp
using LumoAuth;
using LumoAuth.Internal;

var body = new Dictionary<string, object?>
{
    ["email"] = "ada@example.com",
    ["client_id"] = "your-client-id",
};

// {orgId} is filled from the client's OrgId.
JsonElement methods = await lumo.Transport.CallElementAsync(
    Routes.WebCheckEmail,
    null,
    ApiRequest.Json(body).NoAuth(),
    cancellationToken);

// {"exists": true, "magic_link_enabled": true, "passkey_enabled": false, "password_enabled": true}
```

---

## Upgrade Notes

- **`AgentCapability.Normalize()` returns a different string.** It now returns `invoices:read` where 1.5.0 returned `invoices.read`. Update any code that stores or compares its output.
- **A `-` no longer matches a `:` or a `.`.** `HasCapabilityAsync("invoices-read")` is now `false` for an agent that holds `invoices:read`, and a held `users:*` no longer covers `users-delete`. This also applies to `RequireCapabilityAsync()` and `ClaimsPrincipal.HasCapability()`. Write these names as `<resource>:<action>`.
- **Register capabilities and request scopes in `<resource>:<action>` form.** LumoAuth refuses the dot form (`invoices.read`) when you register a capability, request a scope for its API or call `AskAsync()` as an agent. The SDK does not check this before it sends the request.
- **Check your authorization policies on the `capability` claim.** `LumoAuth.AspNetCore` adds one `capability` claim for each capability, spelled exactly as LumoAuth returns it. `RequireClaim(LumoAuthDefaults.CapabilityClaimType, …)` compares exact strings and does not use the rules above. A capability held as `web:search` gives the claim value `web:search`, so a policy for `web.search` or `tool:search_web` does not match it. Use `ClaimsPrincipal.HasCapability()` to match the way the server does. The claim mapping did not change.
- **The default scope for delegation changed.** If your code calls `ConsentUrl(…)` without scopes and expects `read:documents`, pass `["read:documents"]`.
- **Requests built from `Routes.WebCheckEmail` now go to the API endpoint.** Send the JSON body above with `NoAuth()`, instead of the form fields of the hosted page.
- **No public API was added, removed or renamed.**
- No dependency changes in this release. The packages still target `net8.0`.

---

## Documentation & Tests

- Added a dated `1.6.0` section to `CHANGELOG.md` for the capability rules and the default delegation scope.
- `README.md` explains the `<resource>:<action>` form, the `prefix:*` wildcard and why `web-search` is a different capability. The ASP.NET Core example now requires the claim value `web:search`.
- Bumped `<LumoAuthVersion>` in `Directory.Build.props` to `1.6.0`. This sets `SdkVersion.Version` and the NuGet versions of `LumoAuth` and `LumoAuth.AspNetCore`.
- `AgentCapabilityTests` checks the new form, the `:*` wildcard and the rule for `-`. The contract tests run the shared cases in `sdk-contract/vectors/agent-capabilities.json`, which are now in the `<resource>:<action>` form.
- `CapabilityClaimsTests` checks that `ClaimsPrincipal.HasCapability()` reads `web.search` as `web:search` and refuses `invoices-approve` for a held `invoices:*`.
- Added `ConsentUrlDefaultsToDocumentsRead` to `DelegationChainTests`. `LumoAgentTests`, `ResourcesTests` and the ASP.NET Core tests now use resource-first scopes, capabilities and actions.
- `Routes.cs` is still generated from `sdk-contract/routes.json`, so the contract tests check the new check-email path.
- Added the release notes for 1.5.0 (`release-notes/csharp-v1.5.0.md`).

---

## Commit Log (`csharp-v1.5.0..csharp-v1.6.0`)

- `6f3af4f` — `release: LumoAuth@1.6.0`
- `8d41572` — `feat: update capability matching to use '<resource>:<action>' format and adjust related documentation`
- `a27920e` — `fix: update endpoint path for web.checkEmail to include API version`
- `b25099f` — `Merge branch 'main' of github.com:LumoAuth/sdk-csharp`
- `d6fb883` — `feat: add release notes for LumoAuth .NET SDK v1.5.0 with updates to web.magicLink route`
- `611a605` — `Merge pull request #5 from LumoAuth/release/csharp-1.5.0`

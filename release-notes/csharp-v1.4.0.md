# LumoAuth .NET SDK v1.4.0 (`csharp-v1.4.0`)

**Release Date:** November 6, 2026  
**Tag:** `csharp-v1.4.0`

## Packages Updated

| Package | Version |
| :--- | :--- |
| `LumoAuth` | `1.4.0` |
| `LumoAuth.AspNetCore` | `1.4.0` |

---

## Highlights & New Features

### 1. Token and Cost Usage Reporting (`LumoAuth`)

LumoAuth does not see an agent's model calls. Agents can now report the tokens and cost of their model calls, so that the token and cost limits of the agent's budget (`max_tokens_per_hour`, `max_tokens_per_day`, `max_cost_per_day_usd`, `max_cost_per_month_usd`) count real usage.

- Added `AgentsResource.ReportUsageAsync(long tokens, double costUsd = 0, CancellationToken cancellationToken = default)` (`src/LumoAuth/Resources/AgentsResource.cs`). It sends `{"tokens", "cost_usd"}` to `POST /orgs/{orgId}/api/v1/agents/me/usage`, registered as the new `Routes.AgentsReportUsage` route (`agents.reportUsage`) in `src/LumoAuth/Routes.cs`.
- Added `LumoAgent.ReportUsageAsync(...)` with the same parameters (`src/LumoAuth/LumoAgent.cs`). The budget in the result replaces the cached budget, so `CheckBudgetAsync()` reflects the report without another request.
- The SDK checks the report before it sends a request. It throws `LumoAuthValidationException` in these cases:
  - `tokens` is negative.
  - `costUsd` is negative, `NaN` or infinite.
  - Both values are zero.
- Added two records in `src/LumoAuth/Models/Agents.cs`:
  - `UsageReportResult` has `Recorded`, `Budget` and `Raw`. `Budget` is the agent's budget after the report, in the same shape as `BudgetPolicy` in UserInfo. When `Budget.Exhausted` is true, the next metered call (Ask API call, token request or JIT request) gets HTTP 429.
  - `RecordedUsage` has `Tokens` and `CostUsd`: the tokens and cost that the server added.
- A report is not a metered call. The server accepts it even when the budget is spent.
- Only agent credentials can report usage. A `LumoAuthClient` also has `Agents.ReportUsageAsync(...)`, but the server answers other tokens and portal test tokens with 403.
- The server limits how often each agent can report (429 `rate_limited`). If your agent calls models often, send fewer, larger reports.

```csharp
var response = await llm.ChatAsync(request);

await agent.ReportUsageAsync(response.Usage.TotalTokens, 0.0042);

// Uses the budget from the report; no extra request.
// Throws LumoAuthBudgetExceededException when the next Ask, token or JIT request would get 429.
await agent.CheckBudgetAsync();
```

### 2. Capability Matching Like the Server (`LumoAuth`, `LumoAuth.AspNetCore`)

Capability checks in the SDK compared strings exactly, so they could disagree with the server. The server stores `tool:search_web` as `tool.search_web`, and a held `invoices.*` covers `invoices.read`. The SDK now uses the server's rules.

- Added the static `AgentCapability` class (`src/LumoAuth/AgentCapability.cs`):
  - `AgentCapability.Normalize(capability)` returns the stored form. It trims the name, lower-cases ASCII letters, turns `:` and `-` into `.`, collapses runs of `.` and trims `.` from both ends. `"Invoices:Read"` and `"invoices-read"` both become `"invoices.read"`. A `null` or empty name becomes `""`.
  - `AgentCapability.Covers(capability, action)` says whether one capability covers an action, in any spelling of either. `*` covers every action. A name that ends in `.*` covers every action under that prefix at any depth, but not the prefix itself: `invoices.*` covers `invoices.read.draft`, not `invoices`.
  - `AgentCapability.AnyCovers(capabilities, action)` checks a list and ignores `null` entries.
  - `AgentCapability.Wildcard` is the bare wildcard, `"*"`.
- These checks now use the new rules:
  - `LumoAgent.HasCapabilityAsync()` and `LumoAgent.RequireCapabilityAsync()` (`src/LumoAuth/LumoAgent.cs`)
  - the `ClaimsPrincipal.HasCapability()` extension in `LumoAuth.AspNetCore` (`src/LumoAuth.AspNetCore/HttpRequestExtensions.cs`)
- `HasCapabilityAsync()` reads only the agent's registered capabilities. The Ask API (`agent.AskAsync()`) also applies your policies and the token's scope.

```csharp
AgentCapability.Normalize("Tool:Search-Web");          // "tool.search.web"
AgentCapability.Covers("users:*", "USERS-DELETE");     // true
AgentCapability.Covers("invoices.*", "invoices");      // false
```

### 3. `AgentBudget.Exhausted` Covers Every Limit (`LumoAuth`)

- Added `AgentBudget.ReportedExhausted` (`bool?`, JSON `exhausted`). The server sets it to `true` when any limit is reached: calls, tokens or cost, per hour, day or month. It is `null` when the server does not send it.
- `AgentBudget.Exhausted` now returns `ReportedExhausted` when the server sent it. Otherwise it compares the daily token cap with today's usage, as in 1.3.0.
- `LumoAgent.CheckBudgetAsync()` uses `Exhausted`, so it follows the same rules.
- The other budget fields, such as call and cost limits and their usage, are in `AgentBudget.Raw`.

---

## Upgrade Notes

- **Capability checks can now return `true` where 1.3.0 returned `false`.** An agent that holds `tool.search_web` now passes `HasCapabilityAsync("tool:search_web")`, and an agent that holds `tool.*` now passes `HasCapabilityAsync("tool.search_web")`. This change also applies to `RequireCapabilityAsync()` and to `ClaimsPrincipal.HasCapability()` in ASP.NET Core apps. The new answers match the server's. Review any code that relied on an exact string comparison.
- **Plain claim checks still compare exactly.** `LumoAuth.AspNetCore` still adds one `capability` claim per capability, in the stored form. `principal.HasClaim(...)` and authorization policies built with `RequireClaim(LumoAuthDefaults.CapabilityClaimType, ...)` therefore compare exact names and do not expand wildcards. Use `principal.HasCapability(...)`, for example in a policy's `RequireAssertion`, to get the server's rules.
- **`CheckBudgetAsync()` can now throw `LumoAuthBudgetExceededException` before the daily token cap is reached.** Call limits, hourly limits and cost limits also count now.
- No dependency changes in this release. The packages still target `net8.0`.

---

## Documentation & Tests

- Updated the README's agent section: a `ReportUsageAsync()` example and the capability matching rules.
- Added a dated `1.4.0` section to `CHANGELOG.md`.
- Added `AgentCapabilityTests` (`tests/LumoAuth.Tests`):
  - The shared contract cases in `sdk-contract/vectors/agent-capabilities.json`, which the contract repo also checks against the server's own matcher. Set `LUMO_SDK_CONTRACT` to point the tests at a contract checkout. Without one, the contract test is skipped.
  - Inline capability cases.
- Added three tests to `LumoAgentTests`: capability guards that match like the server, `ReportUsageAsync()` with the refreshed cached budget, and a budget guard that uses the server's verdict.
- Added a `ClaimsPrincipal.HasCapability()` test to `CapabilityClaimsTests` (ASP.NET Core tests).

---

## Commit Log (`csharp-v1.3.0..csharp-v1.4.0`)

- `5f78712` — `release: LumoAuth@1.4.0`
- `49f12e7` — `feat: add usage reporting and budget management for agents`
- `b2ea006` — `feat: implement capability matching to align with server behavior and add tests`
- `6a823c5` — `feat: add release notes for LumoAuth .NET SDK v1.3.0`

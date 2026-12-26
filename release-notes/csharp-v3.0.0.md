# LumoAuth .NET SDK v3.0.0 (`csharp-v3.0.0`)

**Release Date:** December 25, 2026  
**Tag:** `csharp-v3.0.0`

## Packages Updated

| Package | Version |
| :--- | :--- |
| `LumoAuth` | `3.0.0` |
| `LumoAuth.AspNetCore` | `3.0.0` |

Both packages have code changes. These notes cover every change since `csharp-v2.0.0`.

This is a major version. It adds enrollment by code, agent API keys, approvals that are bound to one exact call, transaction tokens and Cross App Access. It also makes approvals, bearer tokens and requests stricter by default. Read the [Upgrade Notes](#upgrade-notes) before you upgrade.

These changes affect the most applications:

- `AddLumoAuthBearer` needs an audience. Without one, the application does not start.
- Permission checks for callers with a bearer token for your API need an organization API key.
- A guarded route answers `503` or `502`, not `403`, when LumoAuth gave no decision.
- `Approvals.RequireAsync` returns only for an approval, and it redeems one use of that approval.
- A token goes to another origin only when you list that origin.

Enrollment, tool-call receipts and the redemption of approvals and JIT grants need a LumoAuth server that has these endpoints. `RequireAsync` redeems by default, so it needs the redemption endpoint too.

---

## Highlights & Fixes

### 1. Enroll an Agent by Code (`LumoAuth`)

`LumoAgent.EnrollAsync` gives a machine its agent identity without a secret in a configuration file. The machine creates a key pair and shows a link, a code and the fingerprint of the key. A person compares the fingerprint and approves the agent in the portal. The private key never leaves the machine.

```csharp
using var agent = await LumoAgent.EnrollAsync(new EnrollOptions
{
    OrgId = "acme-corp",
    Capabilities = ["invoices:read", "invoices:send"],
});
```

- **Later runs:** the same call finds the stored identity, makes no request and returns the agent at once. `new LumoAgent(options)` and `LumoAgent.FromEnvironment()` load it too.
- **Storage:** the files are under `~/.lumoauth`, or under `LUMOAUTH_HOME`. On Linux and macOS, the directories have mode `0700` and the files have mode `0600`.
- **Several agents on one machine:** give each one its own `Profile`, or set `LUMOAUTH_AGENT_PROFILE`.
- **DPoP:** an enrolled agent sends a proof with every request. The key of the proof is only in memory.
- **For your own interface:** the `OnCode` callback receives the link, the code and the fingerprint. `lumo.Agents.StartEnrollmentAsync` and `PollEnrollmentAsync` make the two requests separately.

See [Enroll the agent](../README.md#enroll-the-agent).

### 2. One Approval, One Action (`LumoAuth`)

`Approvals.RequireAsync` now returns only when the person approved and LumoAuth counted one use of the approval. Every other outcome throws. Pass the tool call as `Call`, and the approval is valid for that exact call only.

```csharp
var arguments = new { to = "board@acme.com", subject = "Q3 report" };

ApprovalResult approval = await agent.Approvals.RequireAsync(new ApprovalRequest
{
    TaskId = "q3-report",
    Reason = "Send the Q3 report to the board",
    OnBehalfOf = "ada@acme.com",
    Call = new ActionCall("send_email", arguments),
});
await SendEmailAsync(arguments);   // runs only after LumoAuth counted the use
```

- **The arguments stay in your process:** the SDK sends only a SHA-256 digest of the name and the arguments. `CallDigest.Of(name, arguments)` returns the same digest, and every LumoAuth SDK computes the same value.
- **Ask the owner:** leave `OnBehalfOf` out, and LumoAuth asks the owner of the agent. `ApprovalUrl` is the page where the owner answers. `WaitOptions.OnCreated` receives it before the wait starts.
- **State the facts:** `AuthorizationDetails` holds the type, the actions, the amount and the currency of the action. `ExpiresIn` sets the time to answer, in seconds.
- **Read the outcome as a value:** the new `Approvals.RequestAndWaitAsync` returns approved, denied, expired or pending, and it never redeems. Check `IsApproved` before you act.
- **Redeem in another process:** pass `new WaitOptions { Redeem = false }`, and call `Approvals.RedeemAsync(token, …)` right before the action.
- **JIT grants:** `Jit.RedeemAsync` does the same for a Just-in-Time grant, with `JitRedeemRequest.WithToken(jitToken)` or `JitRedeemRequest.ForGrant(grantId)`.
- **One request:** the SDK never repeats a redemption, because a second request could count a second use.

See [Ask a human for approval](../README.md#ask-a-human-for-approval).

### 3. Bearer Tokens Are Verified in Your Application (`LumoAuth.AspNetCore`)

The bearer scheme now verifies each access token locally and accepts only tokens for your API's audience. Earlier versions asked LumoAuth's UserInfo endpoint, which does not check that a token was issued for your API.

```csharp
builder.Services.AddLumoAuth(builder.Configuration);
builder.Services.AddAuthentication(LumoAuthDefaults.BearerScheme)
    .AddLumoAuthBearer(o => o.Audience = "https://api.example.com");
```

- **The checks:** the signature, the issuer, the type (`at+jwt`), the times and the audience. A DPoP-bound token also needs a valid proof. An opaque token is refused.
- **Scopes:** `RequiredScopes` applies to every request of the scheme. `User.HasScope("orders:read")` and `User.GetScopes()` read the scopes in your code.
- **DPoP:** the scheme accepts `Authorization: DPoP` with a proof. `RequireDpop` refuses every token that is not bound to a key. Set `PublicOrigin` behind a proxy that changes the host or the scheme, and share a `DpopReplayCache` between instances.
- **Protected resource metadata (RFC 9728):** set `ResourceMetadataUrl`, and every `401` challenge names that address.
- **Profile claims:** the principal comes from the claims of the token. `UserInfoClaims = true` adds the email address, the name and the roles, for a token that LumoAuth's own API accepts.

See [Protect an API with bearer tokens](../README.md#protect-an-api-with-bearer-tokens).

### 4. Clear Answers During an Outage (`LumoAuth.AspNetCore`)

`[RequirePermission]`, `[RequireRelation]`, `[RequireAbac]` and the matching endpoint methods answered `403` for every failed check. A caller could not tell an outage from a denial. The request still never passes, but the answer now states what happened:

| What happened | Answer |
| :--- | :--- |
| LumoAuth could not be reached, timed out, or answered 5xx or 429 | `503` with `{"error":"temporarily_unavailable"}` |
| LumoAuth refused your API key or the request, or its answer could not be read | `502` with `{"error":"server_error"}` |
| The SDK is not configured correctly | `500`, with a `LumoAuthConfigException` in the log |
| The person or agent does not have the permission | `403`, as before |

- **Browser sessions:** when LumoAuth refuses the refresh token, the session ends and the sign-in starts again. During an outage the answer is `503`, and the session stays. Both cases were a `500` before.
- **Pushed sign-in requests:** with the ASP.NET Core 8 handler, an outage gives `503` and not `502`.
- **Your own result handler:** `AddLumoAuth` registers `LumoAuthAuthorizationResultHandler`, which wraps a handler that you registered before. `LumoAuthCheckFailure.Get(context)` returns the record of a failed check.

See [Authorize endpoints and controllers](../README.md#authorize-endpoints-and-controllers).

### 5. More for Agents (`LumoAuth`)

- **Agent API keys:** `LumoAgentOptions.ApiKey` or `LUMOAUTH_AGENT_API_KEY` takes the key (`agk_…`) of an agent with the API key identity type. The SDK sends the key only to LumoAuth. Calls that need an access token, such as `McpTokenAsync`, throw `LumoAuthConfigException` for such an agent.
- **Check at start-up:** `agent.EnsureAuthenticatedAsync()` checks that the agent has a usable credential, and returns no token. An agent with an API key makes no request for it.
- **User authorization (agent CIBA):** `agent.RequireUserAuthorizationAsync` asks a named user to authorize one action. It returns a short-lived token for that action, and only after an approval.
- **Tool-call receipts:** `agent.ReportToolCallsAsync(receipts)` records the agent's tool calls in the audit log. A receipt holds a digest of the arguments, never the arguments. `AgentAskResult.ActionId` links a decision to its receipt.
- **Model usage:** with `ReportUsage = true` or `LUMOAUTH_REPORT_USAGE=1`, `agent.TrackUsage(answer)` adds up token counts for the agent's budgets. `agent.FlushUsageAsync()` reports them at once. Tracking is off by default.
- **Tasks of other tasks:** `CreateTaskRequest.ParentTaskId` names the task of the agent that handed the work over.
- **Limits:** status 429 has two new exceptions, `LumoAuthLimitExceededException` and `LumoAuthTooManyPendingApprovalsException`. Both derive from `LumoAuthRateLimitException`.

See [Build an AI agent](../README.md#build-an-ai-agent).

### 6. Transaction Tokens and Cross App Access (`LumoAuth`)

- **Transaction tokens:** `lumo.Auth.RequestTransactionTokenAsync(subjectToken, purpose, scopes)` exchanges the token of an incoming request for one that your internal services accept. `TransactionTokenVerifier.VerifyAsync(token)` checks it there. An agent calls `agent.RequestTransactionTokenAsync`.
- **Identity assertions (ID-JAG):** `lumo.Auth.RequestIdentityAssertionAsync(idToken, audience)` exchanges a user's ID token for an assertion for another authorization server. `lumo.Auth.RedeemIdentityAssertionAsync(assertion)` exchanges an assertion for an access token.

Both need a client credential. An administrator switches them on for the organization.

See [transaction tokens](../README.md#carry-the-user-and-the-purpose-through-a-call-chain-transaction-tokens) and [identity assertions](../README.md#get-access-to-another-application-without-a-second-consent-identity-assertions).

### 7. Trace Context on Every Request (both packages)

Every request to LumoAuth carries a W3C `traceparent` header, and LumoAuth stores the trace ID with its audit entries. The SDK continues `Activity.Current`, which OpenTelemetry and ASP.NET Core set, and starts a new trace when there is none. `TraceContext.Begin(traceparent)` gives several calls one trace. `TraceparentProvider` in the options takes your own source.

See [Put LumoAuth's decisions on your traces](../README.md#put-lumoauths-decisions-on-your-traces).

### 8. Safer Defaults for Requests, Keys and Logs (both packages)

- **Destinations:** a credential goes to LumoAuth and to the origins that you list. The HTTP clients of the ASP.NET Core package follow no redirects.
- **Decisions:** `Allowed` is true only for the JSON boolean `true`. The yes/no helpers return `false` for an answer that the SDK cannot read, such as the HTML page of a proxy.
- **Signing keys:** cached keys are read again after ten minutes, so a removed key stops working sooner. During an outage, the known keys are used for up to one hour after the last successful read.
- **Limits:** `Timeout` also covers the time to read an answer. An answer may have 32 MiB, and a discovery document or a key set 1 MiB.
- **Logs:** `ToString()` of a record shows raw JSON as `present` or `absent`. The HTTP log of the `LumoAuth` client has no paths and no headers.
- **Delegation:** a revocation in `DelegationChain` also stops an exchange that is still running. The chain renews a delegated token before it expires.

### 9. Other Fixes

- `JitContext` sends the calls of a DPoP-bound agent with the DPoP scheme and a proof. It sent the token as a bearer token before.
- `HttpRequest.ToIncomingRequestAsync()` reads a body without a stated length, which HTTP/2 allows. It returned an empty body before.
- `InMemoryDpopReplayCache` accepts each proof once, also when several requests arrive together. A full cache refuses new proofs until old ones expire.
- An option that you set in code always wins over the environment. `LUMOAUTH_AGENT_PRIVATE_KEY` no longer causes an error for an agent whose options name a client secret.

---

## Upgrade Notes

### ASP.NET Core

- **Set the audience of your API.** Use `AddLumoAuthBearer(o => o.Audience = …)`, `LumoAuth:Audience` or `LUMOAUTH_AUDIENCE`. The value is the Resource URI of your API. Clients must send it as `resource` when they ask for a token. Change the clients first, because the new version refuses tokens without your audience.
- **Configure an API key for permission checks.** For a token with your API as its only audience, `[RequirePermission]`, `[RequireRelation]` and `ILumoAuthorization` use `LumoAuth:ApiKey` and name the token's subject. The key needs the `authz:check` scope.
- **Replace `[RequireAbac]` on such routes.** ABAC needs a token that LumoAuth's own API accepts, so the check is denied for a token that is for your API alone. Use a permission check, a relationship check or the token's scopes.
- **Check where you read profile claims.** `ClaimTypes.Email`, the name and `roles` are present only when the token carries them. Turn on the JWT claims in the application's token settings, or set `UserInfoClaims = true` for tokens that LumoAuth's own API accepts.
- **Handle `503` and `502` from guarded routes.** Update clients, alerts and tests that expected `403` during an outage.
- **Register your own `IAuthorizationMiddlewareResultHandler` before `AddLumoAuth`.** If it must come later, read the failure in it:

  ```csharp
  if (authorizeResult.Forbidden && LumoAuthCheckFailure.Get(context) is { StatusCode: not 401 } failure)
  {
      await failure.WriteAsync(context);   // 503 or 502
      return;
  }
  ```

- **Name every server that gets the user's token.** `AddLumoAuthUserToken()` sends it to LumoAuth and to the server of the client's `BaseAddress`. For others, call `AddLumoAuthUserToken("https://invoices.example.com")`. A request to any other server throws `LumoAuthValidationException`.
- **Configure final addresses.** Redirects are no longer followed, so set `LumoAuth:BaseUrl` or `LumoAuth:CustomDomain` to the address that answers.
- **Raise the body limit if you need to.** `ToIncomingRequestAsync()` reads at most 1 MiB and throws `BadHttpRequestException` with status 413 for more. Pass a higher limit with `ToIncomingRequestAsync(maxBodyBytes)`.
- **Let `AddLumoAuthBearer` register the handler.** The constructor of `LumoAuthBearerHandler` has a new parameter, and `AddClaims` takes `AccessTokenClaims`.

### Approvals and agents

- **Remove your own redemption after `RequireAsync`.** A second redemption of an approval with one use fails with the code `grant_used`. If another process redeems, pass `new WaitOptions { Redeem = false }`.
- **Catch `LumoAuthApprovalDeniedException` for cancelled and unknown statuses.** They threw `LumoAuthApprovalTimeoutException` before. `e.Approval.Status` holds the status.
- **Allow the permissions that `CallWithEscalationAsync` may request.** Without `AllowedDetails` or `AllowDetails`, a `403` that asks for a permission throws `LumoAuthPermissionDeniedException`. List the origin of the API too:

  ```csharp
  // Before
  await jit.CallWithEscalationAsync("GET", "https://files.acme.com/report_q4.pdf");

  // Now
  await jit.CallWithEscalationAsync("GET", "https://files.acme.com/report_q4.pdf",
      options: new JitContext.RequestOptions
      {
          AllowedOrigins = ["https://files.acme.com"],
          AllowedDetails = [new { type = "file_access", actions = new[] { "read" }, identifier = "report_q4.pdf" }],
      });
  ```

- **List other origins for `DelegationChain` requests.** Pass them after the body:

  ```csharp
  await chain.RequestJsonAsync("session-1", "GET", "https://api.acme.com/documents", null, ["https://api.acme.com"]);
  ```

- **Use a separate `HttpClient` for each MCP server.** `McpAuthHandler` refuses a request to another origin than the one of its resource, and it follows no redirects.
- **Check a missing agent credential with `EnsureAuthenticatedAsync()`.** `new LumoAgent(options)` and `LumoAgent.FromEnvironment()` no longer throw for it. The first call that needs a token does.
- **Do not catch `LumoAuthValidationException` around the yes/no helpers.** `Permissions.CheckAsync`, `Agents.IsAllowedAsync` and the others return `false` for an unreadable answer. Call `CheckDetailedAsync` or `AskAsync` to get the exception.
- **Shorten long MCP names.** A server ID and a tool name may each have 80 bytes of UTF-8 text, and no control characters.
- **Validate a `traceparent` yourself if you need to.** An invalid `AgentCallOptions.Traceparent` is now ignored. `TraceContext.IsValid(value)` checks one.

### Requests, tokens and proofs

- **Start request paths with `/`.** `RequestAsync`, `RequestJsonAsync` and `RequestRawAsync` take such a path, or a full URL on the origin of the base URL. Everything else throws `LumoAuthValidationException`. Call other APIs with your own `HttpClient`.
- **Pass `null`, not an empty string.** An empty API key, token, secret, user ID or agent ID throws. In the configuration of ASP.NET Core, an empty value still counts as unset.
- **Check the clocks of DPoP clients.** A proof may be 60 seconds old, not 300. For a client whose clock runs behind, raise `ProofMaxAge` of `AccessTokenVerifierOptions`, or `DpopProofMaxAge` of the bearer scheme. The highest value is 300 seconds. The `jti` must have 16 to 512 characters.
- **Call `AAuthClaims.VerifyProofOfPossession` once for each request.** It accepts a signature once, and for at most 300 seconds. Share a `ReplayCache` in `ProofOfPossessionOptions` between the instances of an API.
- **Replace RSA keys below 2048 or above 8192 bits.** The SDK refuses them.
- **Do not send tokens that are bound to a client certificate.** `AccessTokenVerifier` refuses a token whose `cnf` has no `jkt`, because it cannot check the binding.

### Environment names

Every variable now has a name that starts with `LUMOAUTH_`. The earlier names still work when the new name is unset or empty, so a deployment needs no change. If both are set and differ, the SDK uses the new name and writes one line to standard error without the values.

| Earlier name | Name now |
| :--- | :--- |
| `AGENT_CLIENT_ID` | `LUMOAUTH_AGENT_CLIENT_ID` |
| `AGENT_CLIENT_SECRET` | `LUMOAUTH_AGENT_CLIENT_SECRET` |
| `AGENT_PRIVATE_KEY` | `LUMOAUTH_AGENT_PRIVATE_KEY` |
| `AGENT_KEY_ID` | `LUMOAUTH_AGENT_KEY_ID` |

`LUMO_ORG_ID`, `LUMO_CLIENT_ID` and `LUMO_CLIENT_SECRET` are accepted in the same way for the names with `LUMOAUTH_`. The constants `LumoAgentOptions.EnvClientId`, `EnvClientSecret`, `EnvPrivateKey` and `EnvKeyId` hold the new names.

`LumoAuthClient` now reads `LUMOAUTH_CLIENT_ID` and `LUMOAUTH_CLIENT_SECRET` when the options name no application. Unset them in a process that must not use that application.

### Packages

The dependencies of both packages did not change, and both still target `net8.0`. Upgrade the two packages together.

---

## Documentation & Tests

- `CHANGELOG.md` has a dated `3.0.0` section with a "Before / Now" line for most of the breaking changes.
- `README.md` has new sections on enrollment, API keys, usage tracking, tool-call receipts, agent CIBA, transaction tokens and identity assertions. The sections on bearer tokens, approvals and environment variables are rewritten. The README of each package is updated too.
- `Routes.cs` has 61 routes. The five new ones are `agents.startEnrollment`, `agents.pollEnrollment`, `agents.reportToolCalls`, `approvals.redeem` and `jit.redeem`.
- Added 22 test files. Many of them run the test vectors that all LumoAuth SDKs share.
- `dotnet test` passes at the tag: 546 tests in `LumoAuth.Tests` and 234 in `LumoAuth.AspNetCore.Tests` (780 total). None is skipped when `LUMO_SDK_CONTRACT` points at `sdk-contract`.
- The CI workflow pins its actions to commit hashes.

---

## Commit Log (`csharp-v2.0.0..csharp-v3.0.0`)

- `45e2553`: `release: LumoAuth@3.0.0`
- `6490df9`: `Fix CI workflow paths for sdk-contract repository`
- `6c0ba27`: `Enhance tests for LumoAuth SDK`
- `8ec50b6`: `Add comprehensive tests for trace context, transaction tokens, and usage tracking`
- `012352b`: `Merge branch 'main' of github.com:LumoAuth/sdk-csharp`
- `49c3bba`: `release: add release notes for LumoAuth .NET SDK v2.0.0 with new features and updates`
- `a070719`: `Merge pull request #9 from LumoAuth/release/csharp-2.0.0`

# Changelog

## Unreleased

### Changes

- **Approvals: the default wait lasts longer than the request stays open.** This holds for `RequireAsync`,
  `RequestAndWaitAsync` and `WaitForAsync`. The wait is
  now the `expires_in` of the request plus 5 seconds, and 125 seconds without one. It was 90
  seconds, so an approval in the last 30 seconds of a default request was never read. A time
  that you set yourself does not change.
- **JIT, documentation:** the calls that list pending requests and evaluate a task are calls of a
  reviewer. LumoAuth answers `401` to the credential of an agent. The evaluation does not close
  the task, and LumoAuth does not read `result` and `notes`.

## 3.0.0 — 2026-12-25

### Breaking changes

The next release is a major version. Each entry has a migration line.

- **`LumoAuth.AspNetCore`: an outage is no longer a 403.** `[RequirePermission]`, `[RequireRelation]`,
  `[RequireAbac]` and the matching endpoint methods answered 403 whenever the check threw, so a caller could not
  tell an outage from a denial. Now the caller gets **503** with `{"error":"temporarily_unavailable"}` when
  LumoAuth could not answer (no connection, a timeout, a status 5xx or 429; a `Retry-After` with a whole number
  of seconds is copied), and **502** with `{"error":"server_error"}` when LumoAuth refused the application's API
  key or request, or when its answer could not be read. Where the check ran with the caller's own token, a 401
  from LumoAuth gives the usual challenge of the scheme (401 for a bearer token) and a 403 stays a 403. An
  unknown subject (404) stays a 403. The request never passes in any of these cases. Both new answers carry
  `Cache-Control: no-store` and nothing of LumoAuth's answer. The reason is logged once at warning level,
  without a credential. `AddLumoAuth` registers `LumoAuthAuthorizationResultHandler`, which writes these
  answers for every authentication scheme, the cookie scheme included, and wraps a result handler that was
  registered before it. `LumoAuthCheckFailure.Get(context)` returns the record of the request.
  Before: a client or a test that expected 403 for a LumoAuth outage. / Now: expect 503 or 502. An application
  with its own `IAuthorizationMiddlewareResultHandler` registers it before `AddLumoAuth`, or reads
  `LumoAuthCheckFailure.Get(context)` in it and calls `WriteAsync`.
- **`LumoAuth.AspNetCore`: a session whose token cannot be renewed.** A guarded route of a browser session
  answered 500 when the renewal of the session's access token failed. Now a refused refresh token ends the
  session and starts the sign-in again, and an outage answers 503 while the session stays.
  Before: an exception page or a 500. / Now: the sign-in or a 503; no code change is needed.
- **`LumoAuth.AspNetCore`: a pushed sign-in request that LumoAuth cannot answer is a 503.** This is the path of the
  ASP.NET Core 8 handler with `UsePushedAuthorization`. A refused request stays a 502. Both now have a JSON body.
  Before: 502 for an outage too. / Now: 503, with `Retry-After` when LumoAuth sent one; no code change is needed.
- **`LumoAuth.AspNetCore`: a configuration error is a 500.** A `LumoAuthConfigException` in a guarded route's
  check was logged and answered with 403. Now it is thrown, so the error is seen at once.
  Before: 403. / Now: 500 and the exception in the log; correct the configuration that the message names.

- **Security:** `Approvals.RequireAsync` throws `LumoAuthApprovalDeniedException` for every status that is not
  `approved`, `denied`, `expired` or `pending`: a cancelled request, a status that this SDK version does not
  know, a missing status and a status that is not a string. The message names the status. It threw
  `LumoAuthApprovalTimeoutException` for these.
  Before: `catch (LumoAuthApprovalTimeoutException)` also caught a cancelled or unknown status. /
  Now: catch `LumoAuthApprovalDeniedException` for them; `e.Approval.Status` holds the status.
- **Security:** the `Allowed` member of every decision (`AgentAskResult`, `PermissionCheck`,
  `PermissionMultiCheck`, `ZanzibarCheck`, `AbacDecision`, `McpToolDecision`, `AgentMcpToolDecision`) is true
  only for the JSON boolean `true`. A value of another type reads as false. It threw
  `LumoAuthValidationException` for a string or a number.
  Before: `"allowed": "true"` threw. / Now: it reads as `false`; no code change is needed.
- **Security:** the yes/no helpers (`Permissions.CheckAsync`, `CheckAnyAsync`, `CheckAllAsync`,
  `Zanzibar.CheckAsync`, `Abac.IsAllowedAsync`, `Agents.IsAllowedAsync`, `LumoAgent.IsAllowedAsync`) return
  `false` for an answer that the SDK cannot read, such as a body that is not a JSON object. They threw
  `LumoAuthValidationException`. An API error and a network error still throw.
  Before: `catch (LumoAuthValidationException)` around a helper saw an unreadable answer. /
  Now: the helper returns `false`; call the detailed method (`CheckDetailedAsync`, `AskAsync`) to get the exception.
- **Security (`LumoAuth.AspNetCore`):** the bearer scheme verifies each access token locally and requires an
  audience. It asked LumoAuth's UserInfo endpoint, so it accepted every token that LumoAuth's own API accepts,
  whichever API the token was issued for. Now a token is accepted only when its signature, issuer, type
  (`at+jwt`), times and audience pass, and a DPoP-bound token only with a valid proof. An opaque token is refused.
  Before: `AddLumoAuthBearer()` / Now: `AddLumoAuthBearer(o => o.Audience = "https://api.example.com")`, or
  set `LumoAuth:Audience` or `LUMOAUTH_AUDIENCE` to the Resource URI of your API. Clients must ask for their
  token with that `resource`. Without an audience the application throws `LumoAuthConfigException` when it starts.
- **(`LumoAuth.AspNetCore`):** the principal of the bearer scheme comes from the claims of the token, not from
  UserInfo. The email address, the name and the roles are present only when the token carries them.
  Before: `ClaimTypes.Email` and `roles` came from UserInfo. / Now: turn on the JWT claims in the application's
  token settings, or set `AddLumoAuthBearer(o => o.UserInfoClaims = true)` for a token that LumoAuth's own API accepts.
- **(`LumoAuth.AspNetCore`):** for a bearer token whose audience is your API alone, `[RequirePermission]`,
  `[RequireRelation]` and `ILumoAuthorization` check with the application's API key and name the token's subject.
  They sent the caller's token to LumoAuth. `[RequireAbac]` is denied for such a token.
  Before: no API key was needed for checks of bearer callers. / Now: configure `LumoAuth:ApiKey` with the
  `authz:check` scope; use permission or relationship checks, or the token's scopes, in place of ABAC.
- **(`LumoAuth.AspNetCore`):** the answers of the bearer scheme changed. A refused token gets
  `WWW-Authenticate: Bearer realm="LumoAuth", error="invalid_token"` (it had no `error`), and the 503 answer has
  the body `{"error":"temporarily_unavailable"}` (it was empty).
  Before: a client matched the header text exactly. / Now: read the `error` parameter.
- **(`LumoAuth.AspNetCore`):** `LumoAuthBearerHandler` has a new constructor parameter (`LumoAuthBearerVerifiers`),
  and `LumoAuthBearerHandler.AddClaims` takes `AccessTokenClaims`.
  Before: code that created the handler itself passed four arguments. / Now: let `AddLumoAuthBearer` register it.
- `new LumoAgent(options)` and `LumoAgent.FromEnvironment()` no longer throw when no credential is configured. They
  load the enrollment that is stored on the machine. When none is stored, the first call that needs a token throws
  `LumoAuthConfigException`, and the message names `LumoAgent.EnrollAsync`.
  Before: `catch (LumoAuthConfigException)` around the constructor found a missing credential. / Now: call
  `await agent.EnsureAuthenticatedAsync()` at start-up to find it, or enroll the agent with `LumoAgent.EnrollAsync`.
- **Security:** `Approvals.RequireAsync` redeems one use of the approval before it returns, with one more request.
  An approval keeps the status `approved`, so code that only read the status could run the action twice. Now LumoAuth
  counts the use, and the result carries the answer in `ApprovalResult.Redemption`. When LumoAuth does not confirm
  the redemption, `RequireAsync` throws and the action does not run. The SDK never repeats the redemption.
  Before: `RequireAsync` returned after the approval and counted nothing. / Now: it returns after the redemption;
  code that redeems in another process passes `new WaitOptions { Redeem = false }` and calls `RedeemAsync` there.
- **Security:** a DPoP proof may be 60 seconds old by default. `AccessTokenVerifierOptions.ProofMaxAge` had a default
  of 300 seconds. The highest value is 300 seconds, and `new AccessTokenVerifier(options)` throws
  `LumoAuthConfigException` for a higher one. A proof may be 60 seconds ahead of the clock at most, also when
  `ClockSkew` is longer.
  Before: a proof of up to five minutes passed. / Now: set `ProofMaxAge = TimeSpan.FromSeconds(300)` for a client
  whose clock is that far behind, and no higher value.
- **Security:** the `jti` of a DPoP proof must be a string of 16 to 512 characters, in `AccessTokenVerifier` and in
  the ASP.NET Core bearer scheme. A shorter or longer value is refused as `DPOP_INVALID`, like a missing one.
  Before: a proof with any `jti` that was not empty passed. / Now: a client that writes its own proofs writes a
  random `jti` of 22 characters or more. `DpopProofSigner` writes 32.
- `Mcp.AuthorizeToolAsync` and `Agents.AuthorizeMcpToolAsync` count the server ID and the tool name in bytes of
  UTF-8 text, as LumoAuth does: 80 bytes at most for each. They counted 80 characters, for the tool name only.
  Before: a name of 41 to 80 characters outside ASCII was sent, and LumoAuth refused it. / Now: the SDK throws
  `LumoAuthValidationException` before the request. The SDK never shortens a name.
- `Mcp.AuthorizeToolAsync` and `Agents.AuthorizeMcpToolAsync` refuse a server ID or a tool name with a control
  character (U+0000 to U+001F and U+007F to U+009F), such as a line break or a tab. A space is still allowed.
  Before: such a name was sent, and LumoAuth refused it. / Now: the SDK throws `LumoAuthValidationException`
  before the request, and the message does not repeat the value.
- A malformed `AgentCallOptions.Traceparent` no longer throws. The value is ignored and never sent, and the request
  carries the trace of the client's `TraceparentProvider`, of `Activity.Current`, or a new one.
  Before: `LumoAuthValidationException` told you that the value was malformed. / Now: check it with
  `TraceContext.IsValid(value)` when you need to know.
- **Security:** a request address must be a path that starts with one `/`, or a full `http(s)` URL of the base
  URL's origin. An address without a leading slash was joined to the base URL as text, so `@other.example/x` named
  another host, and a full URL of another server got the client's API key or token. Both now throw
  `LumoAuthValidationException` before any request. This applies to `RequestAsync`, `RequestJsonAsync` and
  `RequestRawAsync` of `LumoAuthClient` and `LumoAgent`. Calls that are made for other servers
  (`JitContext.CallAsync`, `DelegationChain` requests, AAuth-signed requests, a workload grant for another
  authorization server) still reach them, and they no longer carry the client's `DefaultHeaders`.
  Before: `lumo.RequestAsync<T>("GET", "admin/users")` and a URL of another API were sent. / Now: write
  `lumo.OrgPath("/admin/users")`, and call another API with your own `HttpClient`.
- **Security (`LumoAuth.AspNetCore`):** the named `HttpClient` of the SDK (`LumoAuthDefaults.HttpClientName`) and
  the OpenID Connect backchannel no longer follow redirects, so an API key or a request body never goes on to
  another server.
  Before: a redirect answer of a proxy in front of LumoAuth was followed. / Now: configure the final address as
  `LumoAuth:BaseUrl` or `LumoAuth:CustomDomain`.
- The constants `LumoAgentOptions.EnvClientId`, `EnvClientSecret`, `EnvPrivateKey` and `EnvKeyId` hold the standard
  names `LUMOAUTH_AGENT_CLIENT_ID`, `LUMOAUTH_AGENT_CLIENT_SECRET`, `LUMOAUTH_AGENT_PRIVATE_KEY` and
  `LUMOAUTH_AGENT_KEY_ID`. They held `AGENT_CLIENT_ID`, `AGENT_CLIENT_SECRET`, `AGENT_PRIVATE_KEY` and `AGENT_KEY_ID`.
  The SDK still reads those four names when the standard name is unset or empty, so a deployment needs no change.
  Before: `Environment.SetEnvironmentVariable(LumoAgentOptions.EnvClientId, id)` set `AGENT_CLIENT_ID`. /
  Now: it sets `LUMOAUTH_AGENT_CLIENT_ID`. Rename the variables in your deployment when you can.
- `LumoAuthClient` reads `ClientId` and `ClientSecret` from `LUMOAUTH_CLIENT_ID` and `LUMOAUTH_CLIENT_SECRET` when
  the options name none. `lumo.Poppy` then authenticates with them, where it threw `LumoAuthConfigException`.
  Before: a client without `ClientId` never sent an application credential. / Now: unset the two variables in a
  process that must not use that application.
- `ApprovalResult.Status` is null when the answer carries a status that is not a string. Reading such an
  answer threw `LumoAuthValidationException`.
  Before: `StatusAsync` threw for `"status": 1`. / Now: it returns a result whose `Status` is null and whose `IsApproved` is false.
- **Security:** `JitContext.CallWithEscalationAsync` requests a permission only when you allow it. Set
  `RequestOptions.AllowedDetails` (a list) or `RequestOptions.AllowDetails` (a function that gets the details and the
  origin). The list is compared literally, and `*` is not a wildcard. Without the options, a 403 that asks for a
  permission throws `LumoAuthPermissionDeniedException` and LumoAuth gets no request. The URL must use `https`, or
  `http` on the same machine. The default justification names the API's origin.
  Before: the SDK requested what the API named. / Now: add `AllowedDetails` or `AllowDetails` to the call.
- **Security:** a token goes to another origin only when you list it. `JitContext.CallWithEscalationAsync` and the request
  methods of `DelegationChain` send the token to LumoAuth, and to the origins that you name. Another origin throws
  `LumoAuthValidationException`, and nothing is sent.
  Before: `chain.RequestJsonAsync("s1", "GET", "https://api.acme.com/x")` sent the delegated token. / Now: call
  `chain.RequestJsonAsync("s1", "GET", "https://api.acme.com/x", null, ["https://api.acme.com"])`, and set
  `RequestOptions.AllowedOrigins` for `CallWithEscalationAsync`.
- **Security:** `AddLumoAuthUserToken()` sends the user's token only to the server of the client's `BaseAddress` and to
  LumoAuth. A request to another server throws `LumoAuthValidationException`. The client follows no redirect.
  Before: every request of the client carried the token. / Now: name other servers with
  `AddLumoAuthUserToken("https://invoices.example.com")`.
- **Security:** `McpAuthHandler` refuses a request to another scheme, host or port than the one of its resource, with
  `LumoAuthValidationException`. It turns off redirects on its inner handler, and an inner handler that has already sent
  a request with redirects on throws `LumoAuthConfigException`.
  Before: such a request carried the MCP token, and a redirect was followed. / Now: use another `HttpClient` for other
  servers, and configure the final address of an MCP server that redirects.
- **Security:** an empty value is an error. This covers `CheckOptions.ForUser`, `ForAgent`, `UserId` and `AgentId`, the
  tokens of `WithAccessToken`, `UserInfoAsync`, `Mcp.TokenAsync` and `Jit.RedeemAsync`, the user of a connection token
  or a JIT task, and the credentials in the options. `WithAccessToken` no longer reads `LUMOAUTH_API_KEY`. A
  `TokenProvider` that returns an empty string throws; `null` still means that there is no token. In the configuration
  of ASP.NET Core, an empty value still counts as unset.
  Before: the call ran with the credential or for the subject of the application. / Now: it throws; pass `null` or leave
  the option out when you want that.
- **Security:** `AAuthClaims.VerifyProofOfPossession` accepts a signature once, at most 300 seconds after its time and at
  most 30 seconds before it. The signature must cover every part that `AAuthSigner` signs.
  Before: a second call with the same request passed. / Now: call it once per request, and share a `ReplayCache` in
  `ProofOfPossessionOptions` between the instances of an API.
- **Security:** `AccessTokenVerifier` refuses a token whose `cnf` has no `jkt`, with the reason `DPOP_NOT_BOUND`.
  Before: it was accepted as a bearer token. / Now: 401 in the ASP.NET Core bearer scheme; no code change is needed.
- **Security:** keys are cached for ten minutes at most, and a longer `ttl` counts as ten minutes. During an outage the
  old keys are used until one hour after the last successful read. RSA keys must have 2048 to 8192 bits.
  Before: one hour, and one more hour after each failed read. / Now: no code change is needed.
- **Security:** `HttpRequest.ToIncomingRequestAsync()` reads at most 1 MiB and throws `BadHttpRequestException` with
  status 413 for a larger body.
  Before: no limit. / Now: call `ToIncomingRequestAsync(maxBodyBytes)` for larger bodies.

### Added

- **Agent API keys.** `LumoAgentOptions.ApiKey` (or `LUMOAUTH_AGENT_API_KEY`) configures an agent of the API key
  identity type. The key (`agk_…`) is the credential of every request to LumoAuth, and the agent requests no token.
  `LumoAgent.UsesApiKey` tells you that the agent has one. The SDK sends the key only as `Authorization: Bearer` to
  LumoAuth's own origin and as the `client_id` of the agent CIBA poll. A key does not expire, so no public call
  returns it: `AuthenticateAsync`, `GetAccessTokenAsync` and `Client.ApiClientConfigAsync` throw
  `LumoAuthConfigException` for such an agent, and the message names the calls that work. A key is never a subject
  token or an actor token: `McpTokenAsync`, `McpAuthHandler`, `RequestWorkloadGrantAsync`,
  `RequestTransactionTokenAsync`, `DelegationChain`, `JitContext.DelegateOnBehalfOfAsync` and
  `JitContext.CallWithEscalationAsync` throw `LumoAuthConfigException` too, and the token exchange calls of
  `lumo.Auth` refuse a key in these roles. The HTTP layer checks a second time: it refuses a form whose
  `subject_token`, `actor_token` or `assertion` starts with `agk_`, and a request to another origin that carries such
  a value in `Authorization`, `X-API-Key` or a form. A key with `Dpop`, a key next to a second credential method and
  a value that is not `agk_` followed by printable ASCII characters are configuration errors. No message holds the
  value. `agent.RequestAsync` sends your own request to LumoAuth's API with the key.
- `LumoAgent.EnsureAuthenticatedAsync()` checks at start-up that the agent can call LumoAuth, and returns no
  credential. An agent with a secret, a private key or an enrollment signs in. An agent with an API key makes no
  request.
- **The digest of one exact call.** `CallDigest.Of(name, arguments)` returns `call_sha256`: the lower-case hex
  SHA-256 of the RFC 8785 canonical JSON of `{"arguments": …, "name": …}`. LumoAuth and every LumoAuth SDK compute
  the same value. `CallDigest.Canonical(name, arguments)` returns the canonical text, and `CallDigest.IsDigest(value)`
  checks the form. The receipt digest of `ToolCallReceipt.ArgumentsSha256` uses the same canonical routine.
- **An approval for one exact call.** `ApprovalRequest.Call = new ActionCall(name, arguments)` binds the approval to
  the call. The SDK sends only the digest, as `call_sha256` in `authorization_details`, and `RequireAsync` redeems
  with it. `ApprovalRedeemRequest.Call` does the same for `RedeemAsync`. The name has 1 to 128 characters.
  `WaitOptions.Redeem = false` switches the redemption of `RequireAsync` off, and `WaitOptions.OnCreated` runs once
  with the created request, before the first poll. `WaitOptions` has a constructor without arguments, which keeps the
  default interval and wait. `RequestAndWaitAsync` sends the same digest and never redeems.
- **Redemption of a JIT grant.** `Jit.RedeemAsync(JitRedeemRequest)` asks LumoAuth to count one use of a grant right
  before the action. `JitRedeemRequest.WithToken(jitToken)` sends the JIT token as the credential, with no
  credential of the client and no DPoP proof. `JitRedeemRequest.ForGrant(grantId)` uses the agent's own credential.
  `Call` or `CallSha256`, and `Amount` with `Currency`, state what is about to run. The call returns a
  `JitRedemption` only for 200 with `redeemed` as the JSON boolean `true`, throws for every other answer and is
  never repeated by the SDK.
- **Typed limit errors.** A 429 with the body code `limit_exceeded` throws `LumoAuthLimitExceededException`, with
  `Limit`, `LimitId` and `RetryAfter`. A 429 with `too_many_pending_approvals` throws
  `LumoAuthTooManyPendingApprovalsException`, with `Scope`, `MaxPending`, `Pending` and `RetryAfter`. Both derive
  from `LumoAuthRateLimitException`, on every endpoint, and their message is LumoAuth's description. `RetryAfter`
  reads `retry_after` of the body first, then the header. New constants `ErrorCodes.LimitExceeded` and
  `ErrorCodes.TooManyPendingApprovals`.
  Before: `catch (LumoAuthRateLimitException)` caught both answers. / Now: it still does; catch the new classes first
  to read the rule or the ceiling.
- `AgentAskResult.ActionId` holds the `action_id` of an Ask answer. Pass it as `ToolCallReceipt.ActionId`, so that
  the decision and the receipt of the call are one record.
- **(`LumoAuth.AspNetCore`):** `LumoAuthBearerOptions.ResourceMetadataUrl` names the protected resource metadata of
  the API (RFC 9728). When it is set, every 401 challenge carries `resource_metadata="…"`. A value that is not an
  absolute `http(s)` URL stops the application at start-up. `LumoAuthBearerOptions.DpopProofMaxAge` sets the age of
  a DPoP proof: 60 seconds by default, 300 at most, and a higher value stops the application at start-up.
- **Approval by the agent's owner.** `ApprovalRequest.OnBehalfOf` is optional. Without it the SDK sends no
  `on_behalf_of` member, and LumoAuth asks the agent's owner. `ApprovalResult` has `Delivery` and `ApprovalUrl`
  from the create call.
- **Approvals with facts, and redemption.** `ApprovalRequest.AuthorizationDetails` states the action as one object,
  which the SDK sends unchanged, and `ApprovalRequest.ExpiresIn` sets the time to answer in whole seconds.
  `Approvals.RedeemAsync(token, new ApprovalRedeemRequest { CallSha256, Amount, Currency })` redeems one use right
  before the action. It returns an `ApprovalRedemption` only when LumoAuth answered 200 with `redeemed` as the JSON
  boolean `true`, throws for every other answer and is never repeated by the SDK. `ApprovalResult` has `MaxUses`,
  `UsesRemaining`, `RedeemableUntil` and `AuthorizationDetails`. `RequireAsync` redeems one use by itself, with the
  amount and the currency of the facts (see Breaking changes).
- **W3C Trace Context on every request.** Each request to LumoAuth carries a `traceparent` header with no code from
  you. The SDK continues `System.Diagnostics.Activity.Current` (OpenTelemetry, ASP.NET Core) and starts a trace when
  there is none. One call uses one trace ID for all its requests: `Approvals.RequireAsync`, `LumoAgent.EnrollAsync`,
  the device and CIBA polls, a `JitContext`, and a retry after `use_dpop_nonce`. New: `TraceContext.NewTraceparent()`,
  `TraceContext.TraceIdOf(value)`, `TraceContext.IsValid(value)`, `TraceContext.Begin(traceparent)` for one trace
  over several calls, and the option `TraceparentProvider` on `LumoAuthOptions`, `LumoAgentOptions` and
  `EnrollOptions`. In `LumoAuth.AspNetCore` the OpenID Connect backchannel sends the header too. The SDK adds the
  header only to requests for LumoAuth's own origin.
- **Agent enrollment by code.** `LumoAgent.EnrollAsync(EnrollOptions)` gives an agent its identity with no secret in
  a configuration file: the machine creates a P-256 key pair, a person approves on a portal page, and the identity is
  stored in `~/.lumoauth/agents/<region host>/<organization>/` (`<profile>.json` and `<profile>.key.pem`, modes 0600
  in directories of mode 0700). Later calls, `new LumoAgent(options)` and `LumoAgent.FromEnvironment()` load it and
  make no request. `lumo.Agents.StartEnrollmentAsync` and `lumo.Agents.PollEnrollmentAsync` are the two requests for a
  tool with its own interface. New types: `EnrollOptions`, `EnrollmentCapability`, `EnrollmentPrompt`,
  `StartEnrollmentRequest`, `EnrollmentStart`, `EnrollmentPoll`, `EnrollmentResult`, `StoredEnrollment`,
  `AgentEnrollmentStore`, `EnrollmentPaths`. New members: `LumoAgentOptions.Profile` and `Home`,
  `LumoAgent.Enrollment`, `AgentsResource.KeyFingerprint`. An enrolled agent sends a DPoP proof of a key that lives in
  memory with every request.
- **Standard environment names.** Every value has a `LUMOAUTH_` name that all LumoAuth SDKs read:
  `LUMOAUTH_CLIENT_ID`, `LUMOAUTH_CLIENT_SECRET`, `LUMOAUTH_AGENT_CLIENT_ID`, `LUMOAUTH_AGENT_CLIENT_SECRET`,
  `LUMOAUTH_AGENT_PRIVATE_KEY`, `LUMOAUTH_AGENT_KEY_ID`, `LUMOAUTH_AGENT_API_KEY`, `LUMOAUTH_AGENT_PROFILE`,
  `LUMOAUTH_HOME`, `LUMOAUTH_AGENT_ID`, `LUMOAUTH_AUDIENCE` and `LUMOAUTH_REPORT_USAGE`, next to `LUMOAUTH_URL`,
  `LUMOAUTH_ORG_ID`, `LUMOAUTH_CUSTOM_DOMAIN` and `LUMOAUTH_API_KEY`. The SDK reads the standard name first. When it
  is unset or empty, the SDK reads the name of an earlier release: `AGENT_CLIENT_ID`, `AGENT_CLIENT_SECRET`,
  `AGENT_PRIVATE_KEY`, `AGENT_KEY_ID`, `LUMO_ORG_ID`, `LUMO_CLIENT_ID` and `LUMO_CLIENT_SECRET`.
  When both names hold different values, the standard name is used, and one line on the standard error stream gives
  the two names and never a value. New class
  `LumoAuthEnvironment` with the names, `Get(name)` and `IsOn(name)`; new constants `LumoAuthOptions.EnvClientId` and
  `EnvClientSecret`; new `WorkloadAttestationRequest.ForConfiguredAgent(token)` for the agent of `LUMOAUTH_AGENT_ID`.
- **(`LumoAuth.AspNetCore`):** each value can be set as a member of the `LumoAuth` section (`LumoAuth:OrgId`, or the
  environment variable `LumoAuth__OrgId`) or under its standard name (`LUMOAUTH_ORG_ID`), as an environment variable
  or as a key of any configuration source. The section wins. `AddLumoAuth` registers a `LumoAgent` when
  `LUMOAUTH_AGENT_CLIENT_ID`, `LUMOAUTH_AGENT_CLIENT_SECRET`, `LUMOAUTH_AGENT_PRIVATE_KEY` or `LUMOAUTH_AGENT_API_KEY`
  has a value. OpenID Connect sign-in uses `LumoAuth:ClientId` / `LUMOAUTH_CLIENT_ID` with its secret when
  `LumoAuth:Login:ClientId` is not set.
- **Identity assertions (Cross App Access, ID-JAG).** `lumo.Auth.RequestIdentityAssertionAsync(idToken, audience)`
  returns an `IdentityAssertion`, and `lumo.Auth.RedeemIdentityAssertionAsync(assertion)` presents one for an access
  token. New constants `AuthResource.IdentityAssertionTokenType`, `IdentityAssertionTyp` and
  `IdentityAssertionGrantProfile`.
- `LumoAuthOptions.ClientId` and `ClientSecret` are now also the default application credential of the transaction
  token and identity assertion calls.
- **Transaction tokens.** `lumo.Auth.RequestTransactionTokenAsync(subjectToken, purpose, scopes)` and
  `agent.RequestTransactionTokenAsync(...)` exchange the token of an incoming request for a transaction token.
  `TransactionTokenVerifier.VerifyAsync(token)` checks one in an internal service and returns
  `TransactionTokenClaims`. New constants `AuthResource.TransactionTokenType` and `AuthResource.TransactionTokenTyp`.
- **Agent CIBA.** `agent.RequireUserAuthorizationAsync(request)` asks a named user to authorize one action and returns
  the JIT token only after an approval. `agent.StartUserAuthorizationAsync` and `agent.PollUserAuthorizationAsync` are
  the two steps on their own. New types: `UserAuthorizationRequest`, `UserAuthorizationStart`,
  `UserAuthorizationToken`, `UserAuthorizationPoll`, `UserAuthorizationWaitOptions`.
- **Usage tracking, off by default.** With `LumoAgentOptions.ReportUsage = true` or `LUMOAUTH_REPORT_USAGE=1`,
  `agent.TrackUsage(tokens, costUsd)` and `agent.TrackUsage(modelAnswer)` add the usage of your model calls to a
  pending total, and the SDK reports the total after 60 seconds, at 100000 pending tokens, on
  `agent.FlushUsageAsync()` and when the agent is disposed. `UsageTracker.TokensFrom(answer)` reads the token count of
  a model answer. `LumoAgent` now also implements `IAsyncDisposable`. Without the switch the SDK reports nothing about
  model usage by itself.
- **Tool-call receipts.** `agent.ReportToolCallsAsync(receipts)` and `lumo.Agents.ReportToolCallsAsync(receipts)` tell
  LumoAuth which tool calls an agent made. New types: `ToolCallReceipt` (twelve members, none for arguments or
  results), `ToolCallDecision`, `ToolCallOutcome`. `ToolCallReceipt.ForCall(tool, decision, arguments)` keeps only the
  digest of the arguments, and `ToolCallReceipt.ArgumentsSha256(arguments)` computes the digest that every LumoAuth
  SDK computes. Receipts are checked before the first request and sent in requests of 50. Nothing is reported unless
  you call the method.
- **A task as a step of another task.** `CreateTaskRequest.ParentTaskId` and `CreateTaskRequest.ChildOf(parentTaskId)`
  send `parent_task_id` with `Jit.CreateTaskAsync` and `JitContext.CreateTaskAsync`. `JitTask.ParentTaskId` and
  `JitContext.ParentTaskId` hold the parent that LumoAuth recorded.
- `Approvals.RequestAndWaitAsync(request, options, cancellationToken)` creates an approval request, waits
  and returns the outcome as a value: approved, denied, expired, or pending when the wait ended. Check
  `IsApproved` on the result. A status that the SDK does not know throws `LumoAuthValidationException`.
  `Approvals.RequireAsync` stays the call for a guard: it returns only an approved result.
- `ApprovalResult.IsExpired`, and `LumoAuthApprovalDeniedException(ApprovalResult, string)`.
- `ApprovalRequest` refuses an `Impact` that is not one of the four values before any request.
- `Approver.UserId` reads a numeric user ID as text.
- **(`LumoAuth.AspNetCore`):** `LumoAuthBearerOptions.Audience`, `RequiredScopes`, `RequireDpop`, `PublicOrigin`,
  `DpopReplayCache`, `UserInfoClaims` and `ScopeClaimType`; `LumoAuthBearerOptions.EnvAudience`;
  `LumoAuthDefaults.ScopeClaimType`; `ClaimsPrincipal.GetScopes()` and `HasScope(scope)`;
  `LumoAuthPrincipal.TokenIsForThisApiOnly`. The bearer scheme accepts the `DPoP` scheme with a proof, answers 403
  with `insufficient_scope` for a missing required scope, and issues one `scope` claim for each scope.
- `ProofOfPossessionOptions` (`MaxAge`, `ReplayCache`, `TimeProvider`), a `JwksCache` constructor with a `TimeProvider`,
  `JitContext.RequestOptions.AllowedDetails` and `AllowDetails`, `AddLumoAuthUserToken(params string[] origins)`, and
  `ToIncomingRequestAsync(maxBodyBytes)`.

### Changed

- **Security:** the type of an access token is `at+jwt` or its long name `application/at+jwt` (RFC 9068), in exactly
  this spelling. `AccessTokenVerifier` accepted both names in any mix of capitals, and now refuses `AT+JWT` with the
  reason `wrong_type`. The ASP.NET Core bearer scheme accepts the same two values. LumoAuth writes `at+jwt`.
- An `ApprovalRequest` without `OnBehalfOf` is a request to the agent's owner. It threw `LumoAuthValidationException`
  ("onBehalfOf is required") before any request. An empty value, or one of white space alone, still throws.
- An option always wins over the environment. `new LumoAgent(new LumoAgentOptions { ClientSecret = ... })` or
  `{ ApiKey = ... }` no longer reads a private key from the environment, so it no longer throws
  `LumoAuthConfigException` when `LUMOAUTH_AGENT_PRIVATE_KEY` is set too. Two methods in the options still throw.
- **Security:** a DPoP proof is refused when its `jti` cannot be recorded. An exception of `IDpopReplayCache.TryAdd`
  left `AccessTokenVerifier.VerifyAsync` as it was.
  Before: a cache that failed gave its own exception to your code. / Now: `LumoAuthTokenException` with the reason
  `DPOP_INVALID`, and 401 in the ASP.NET Core bearer scheme.
- **Security:** the verifier keeps each accepted `jti` for the proof age plus 60 seconds: 120 seconds by default and
  360 with a proof age of 300. The time was the proof age plus `ClockSkew`.
  Before: an `IDpopReplayCache` got that time as `ttl`. / Now: it gets the longer one; no code change is needed.
- A tool-call receipt counts the 200 characters of `Tool` as characters. It counted UTF-16 units, so a name with
  emoji was refused too early.
  Before: 101 emoji threw `LumoAuthValidationException`. / Now: 200 are accepted, as LumoAuth accepts them.
- One trace ID covers the redemption inside `Approvals.RequireAsync`, next to the create request and the polls.
- **Security:** an ID that is exactly `.` or `..` is refused as a part of a path before any request.
- **Security:** a credential with a line break, a control character or a non-ASCII character is refused, and no error
  shows it.
- **Security:** `Timeout` also covers the time to read an answer. An answer above 32 MiB, or 1 MiB for a discovery
  document or a key set, throws `LumoAuthNetworkException`. `RequestRawAsync` still gives you the stream without a limit.
- **Security:** `ToString()` of a record shows its complete JSON (`Raw`, `Claims`, `Header`) as `present` or `absent`.
  `UserAuthorizationRequest.IdTokenHint` and the query of `AAuthTokenResponse.AuthorizationUri` are hidden too.
- **Security (`LumoAuth.AspNetCore`):** the HTTP log of the `LumoAuth` client has the method, the origin, the status and
  the time of a request, and no path or headers. A path can hold an approval token. The log category is
  `System.Net.Http.HttpClient.LumoAuth`. The client of `AddLumoAuthUserToken()` hides its secret headers.
- An error of the network or of an unreadable answer names the origin or the route, and no longer the path.
- The `HttpClient` of `ApiClientConfigAsync()` sends only to LumoAuth, follows no redirect and has the configured timeout.
- `JitTokenVerifier.Covers` refuses a malformed entry, such as `actions` that is not a list of strings.
- `DelegationChain` renews a delegated token with its scopes before it expires. `HasDelegation` returns false for one that
  has expired.

### Fixed

- A 2xx answer whose body is not JSON, such as the HTML page of a proxy, counts as an answer that cannot be read.
  The yes/no helpers return `false` for it, as the entry above says. They threw `LumoAuthValidationException`
  for this one kind of body.
- `RoutesTests` expects the 61 routes of the current registry, with `jit.redeem`.
- `ApprovalResult.AuthorizationDetails` of a `RequireAsync` result holds the facts of the redemption when the status
  answer did not repeat them.
- **Security:** `InMemoryDpopReplayCache` accepts a key once when several requests arrive together, and it keeps its limit.
  A full cache refuses new proofs until old ones expire.
- **Security:** a revocation or a new user token in `DelegationChain` also stops an exchange or a consent that is under
  way. The tokens of that call are dropped.
- `JitContext` of a DPoP-bound agent sends its calls with the DPoP scheme and a proof. It sent the token as a bearer token.
- `ToIncomingRequestAsync` reads a body without a stated length, which HTTP/2 allows. It returned an empty body.

## 2.0.0 — 2026-12-16

- **Security:** the return address of a sign-in (`returnTo`) is refused when it contains a backslash, a tab
  or a line break. A browser reads such a path as the address of another site, so a link to your
  login route could send the person there after the sign-in.
- **Security (`LumoAuth.AspNetCore`):** a sign-out revokes the refresh token of the session, and with it the
  access tokens issued with it. Before, the app only deleted its cookie, and the tokens stayed valid until
  they expired. A sign-out of the app's cookie alone does it too. When LumoAuth cannot be reached, the
  person is signed out all the same.
- **Fixed (`LumoAuth.AspNetCore`):** in an application with cookie sign-in and bearer tokens,
  `[RequirePermission]`, `[RequireAbac]`, `[RequireRelation]` and `ILumoAuthorization` check each request
  with the token of the scheme that signed it in. They read the token of the default scheme, so a bearer
  call got 403, or was checked with the token of a browser session that came along.
- **Changed (`LumoAuth.AspNetCore`):** a token in the `Authorization` header that no authentication scheme
  verified is never used. ABAC checks took it when the scheme had saved none. An authentication scheme of
  your own that verifies a token must save it: `properties.StoreTokens(...)` with the name `access_token`
  (`SaveToken` with `AddJwtBearer`, on by default). Without a saved token an ABAC check is denied, and a
  warning is logged. `AddLumoAuthBearer(o => o.SaveToken = false)` needs no change.
- **Fixed (`LumoAuth.AspNetCore`):** the bearer scheme answers 503 (`Cache-Control: no-store`) when LumoAuth
  cannot be asked about a token. It answered 401. No token is accepted meanwhile, and the cause is in the log.

- **New:** Workload Authorization Grant (draft-carleton-workload-authz-grant-02).
  `agent.RequestWorkloadGrantAsync(audience)` asks LumoAuth for a grant that names the agent at another
  authorization server, and `agent.RedeemWorkloadGrantAsync(grant, resource, tokenEndpoint: ...)`
  presents it there for an access token. The same calls are on `lumo.Auth`
  (`RequestWorkloadGrantAsync`, `RedeemWorkloadGrantAsync`). A grant is valid for a few minutes and
  works once. The grant is the only credential of the redeem call: the SDK sends no client ID, no
  secret and no API key with it, and it follows no redirect. New record `WorkloadGrant` and constants
  `AuthResource.WorkloadGrantTokenType`, `WorkloadGrantAssertionType`, `WorkloadGrantProfile` and
  `JwtBearerGrant`. See "Get tokens from another authorization server" in the README.

## 1.8.0 — 2026-11-28

- **New:** device authorization grant (RFC 8628): `lumo.Auth.DeviceAuthorizationAsync` and
  `PollDeviceTokenAsync`. Polling waits the server's interval (5 seconds by default), adds 5 seconds
  on `slow_down`, keeps polling on `authorization_pending` and stops at the deadline; `access_denied`
  raises `LumoAuthApprovalDeniedException` and `expired_token` (or the deadline)
  `LumoAuthApprovalTimeoutException`, both with the new `OAuthError`. New `TokenPollOptions`
  (`Interval`, `ExpiresIn`, `ClientId`, `Client`, `TimeProvider`).
- **New:** pushed authorization requests (RFC 9126): `PushAuthorizationRequestAsync` (the parameters,
  or a signed request object) and `AuthorizationUrl(clientId, requestUri)`. A DPoP signer binds the
  code to its key.
- **New (`LumoAuth.AspNetCore`):** `LumoAuth:Login:UsePushedAuthorization`. With the OpenID Connect
  handler of ASP.NET Core 9 and newer it sets the handler's `PushedAuthorizationBehavior` to
  `Require`; with the ASP.NET Core 8 handler the integration pushes the request itself. Either way the
  browser carries only `client_id` and `request_uri`.
- **New (`LumoAuth.AspNetCore`):** FAPI 2 sign-in end to end. `LumoAuth:Login:PrivateKey`, `KeyId` and
  `SigningAlgorithm` (or `ClientAssertionSigner`) give `private_key_jwt` on the pushed request, the code
  exchange and every refresh, with a new assertion each; `UseSignedRequestObject` pushes a signed request
  object; `ResponseMode = "jwt"` (or `query.jwt`, `form_post.jwt`) makes the integration verify the signed
  answer (JARM) before the code is used and refuse an unsigned one; `UseDpop` (and `DpopPrivateKey`)
  binds the tokens with DPoP proofs on PAR, the code exchange, the refresh and UserInfo. An `iss` answer
  parameter must name the organization's issuer (RFC 9207). New `LumoAuthSessionTokens` (renews the
  session's token with the same client authentication and DPoP key, and keeps the ID token, so the
  sign-out keeps `id_token_hint`) and `IHttpClientBuilder.AddLumoAuthUserToken()`; `ILumoAuthorization`
  uses the same token. On ASP.NET Core 8 the pushed request is sent in the redirect event, so it works
  with `AuthenticationMethod = FormPost` too, and the redirect carries only `client_id` and
  `request_uri`; with pushed requests the handler's telemetry parameters are off. New
  `ServerSideStateDataFormat.ReserveForPushedRequest` and `LumoAuthClient.WithAccessToken(token, dpop)`.
- **New:** FAPI 2 sign-in with the framework-neutral `AuthorizationCodeFlow`. New `Client` (for example
  `private_key_jwt`, with a new assertion for each request), `UsePushedAuthorization`, `RequestObjectKey`
  (a signed request object), `ResponseMode` (`jwt`, `query.jwt` or `form_post.jwt`: `CompleteAsync`
  verifies the signed answer before it uses the code and the state, and refuses an unsigned one), `Dpop`
  (proofs on the pushed request, the code exchange, the refresh and UserInfo; a `use_dpop_nonce` answer
  is retried once with a new assertion) and `StartAsync`. `ClientFor` sends a DPoP-bound token with the
  DPoP scheme and a proof; `RevokeAsync` authenticates with `Client`. `Start` throws
  `LumoAuthConfigException` for a flow that pushes its requests. New `RevokeRequest.Client`.
- **Changed:** `AuthorizationCodeFlow.CompleteAsync` refuses an `iss` answer parameter that names another
  issuer (RFC 9207), and `RefreshAsync` keeps the ID token when the refresh answer has none, so a later
  sign-out still sends `id_token_hint`.
- **New:** `authorization_details` (RFC 9396) in every call that starts a user authorization:
  `AuthorizationUrlRequest` and `DeviceAuthorizationRequest` take `AuthorizationDetails` (a list of objects
  with a `type`); the SDK sends it as JSON text in query and form
  parameters and as a JSON array claim in a signed request object. `AuthorizationCodeFlow.AuthorizationDetails`
  and `StartAsync(returnTo, authorizationDetails)` set it for the sign-in. The SDK checks only that each entry
  is an object with a non-empty string `type` (`LumoAuthValidationException`). `TokenResponse` and
  `TokenIntrospection` expose `AuthorizationDetails` (every field kept), like the access-token verifier's
  claims. `RefreshTokenRequest.AuthorizationDetails`, `CodeExchangeRequest.AuthorizationDetails` and
  `AuthorizationCodeFlow.RefreshAsync(session, authorizationDetails)` ask for part of the approval (null: all
  of it; an empty list: none). New `AuthorizationDetails.ToJson` and `ToParameter`.
- **New (`LumoAuth.AspNetCore`):** `LumoAuth:Login` `AuthorizationDetails` (set in code) for every sign-in,
  and `AuthenticationProperties.SetAuthorizationDetails(...)` for one challenge; a pushed request object
  carries them as a JSON array claim. The log line of a refused pushed request now names the OAuth error
  code (for example `invalid_authorization_details`).
- **New (`LumoAuth.AspNetCore`):** `MapLumoAuthSignOut()`, a sign-out route (GET and POST, `/logout` by
  default) that another site cannot trigger. A GET signs out at once only when `Sec-Fetch-Site` is
  `same-origin` or `none`; otherwise it answers a confirmation page whose button posts to the same route. A
  POST needs ASP.NET Core's antiforgery token, or an `Origin` in `LumoAuthSignOutOptions.AllowedOrigins`
  (empty by default); anything else gets 403. The sign-out ends LumoAuth's session too, with
  `id_token_hint`. `AddLumoAuthOpenIdConnect` registers the antiforgery services.
- **Docs:** the README's ASP.NET Core sign-out example used `app.MapPost("/logout", …)` without an
  antiforgery check, so another site could sign the person out with a form. It now uses
  `MapLumoAuthSignOut()`.
- **Changed:** an application's CIBA request (`BackchannelAuthorizeAsync`) refuses `authorization_details` in
  `BackchannelAuthenticationRequest.Extra` with `LumoAuthValidationException`. LumoAuth reads it only on an
  agent's approval request, so on an application's request it was ignored without an error; use
  `LumoAgent.Approvals.RequireAsync` to ask a person to approve an agent's action.
- **New:** OpenID CIBA for an application (poll mode): `BackchannelAuthorizeAsync` and
  `PollBackchannelTokenAsync` (grant `urn:openid:params:grant-type:ciba`, the polling rules of the
  device grant).
- **New:** token introspection (RFC 7662): `IntrospectAsync(token, client)`; `Active == false` is a
  result. New `TokenIntrospection` (`Aud` reads a string or a list).
- **New:** dynamic client registration (RFC 7591) and its read (RFC 7592): `RegisterClientAsync`
  (with an initial access token, or the client's own credential) and `GetClientConfigurationAsync`.
  New `ClientMetadata` and `ClientRegistration` (the secret and the registration access token never
  print).
- **New:** signed request objects (JAR, RFC 9101): `CreateRequestObject` (`typ: oauth-authz-req+jwt`,
  `iss`, `aud`, `iat`, `nbf`, `exp` at most 10 minutes later, `jti`). Signed authorization responses
  (JARM): `VerifyAuthorizationResponseAsync` checks the signature against the issuer's keys, `iss`,
  `aud`, `exp` and the state. `AuthorizationUrlRequest` gains `ResponseMode`, `Nonce` and `Resource`.
- **New:** client authentication with a key or an attestation. `ClientAuthentication.PrivateKeyJwt(clientId,
  ClientAssertionSigner)`, `ClientAuthentication.Attestation(attestation, instanceKey)` (the two
  `OAuth-Client-Attestation` headers, a new proof with `exp` for each attempt, `client_id` in the
  body), `ClientAuthentication.PublicClient(clientId)`, `ClientCredentialsAsync(ClientAuthentication)`,
  `Client` on `CodeExchangeRequest` and `RefreshTokenRequest`, and `lumo.Auth.ClientAttestationHeaders`.
  An assertion and an attestation proof are signed again for the retry after `use_dpop_nonce`.
- **New:** JOSE signers on the platform crypto (`LumoAuth.Jose`): `JwtSigningKey` (ES256, ES384,
  ES512, EdDSA, RS256 to RS512, PS256 to PS512; PEM in PKCS#8, SEC 1 or PKCS#1), `ClientAssertionSigner`
  (`private_key_jwt`, `typ: client-authentication+jwt`), `DpopProofSigner` (RFC 9449, nonce memory
  per origin) and `Jws`. No new dependency.
- **New:** `LumoAgent` authenticates with a private key (`LumoAgentOptions.PrivateKey`, `KeyId`,
  `ClientAssertionSigner`, `Issuer`; `AGENT_PRIVATE_KEY`, `AGENT_KEY_ID`) and binds its tokens to a
  DPoP key (`LumoAgentOptions.Dpop`, `TokenType`); `CreateClientAssertion()`. For a private key
  agent `ClientSecret` is empty, and a leftover `AGENT_CLIENT_SECRET` is not read.
- **New:** `LumoAuthOptions.Dpop`: the bearer token travels as `Authorization: DPoP` with a proof,
  the token calls of `lumo.Auth` carry a proof, and a `use_dpop_nonce` answer is retried once.
  `lumo.Mcp.TokenDetailedAsync` gets a DPoP-bound token when the client has a signer.
- **New:** token vault for agents: `Agents.ListConnectionsAsync` and `GetConnectionTokenAsync`
  (also on `LumoAgent`), with `AgentConnections`, `AgentConnection` and `ConnectionToken`.
- **New:** `traceparent` on `AskAsync`, `IsAllowedAsync` and `AuthorizeMcpToolAsync`
  (`AgentCallOptions.Traceparent`; a malformed value is refused before any request).
- **New:** workload attestation: `Agents.AttestAsync(WorkloadAttestationRequest)` (no client
  credential, optional `Scopes`, DPoP with one nonce retry). The route `agents.attest` is now in the
  registry.
- **New:** local verification of access tokens (`LumoAuth.Tokens.AccessTokenVerifier`: `at+jwt`, the
  issuer's keys from discovery, `iss`, `aud`, `exp`/`nbf`, `token_use=test` refused, and the DPoP
  proof of a bound token with a replay cache), JIT tokens (`JitTokenVerifier`, the rules of the other
  SDKs) and the issuer's keys (`IssuerKeySet`). Refusals are the new `LumoAuthTokenException` (a
  `LumoAuthValidationException`) with `Reason` and `OAuthError`.
- **New:** `LumoAuth.Mcp.McpAuthHandler`, a `DelegatingHandler` for the official MCP SDK for .NET
  (`ModelContextProtocol`): it adds the agent's MCP token, renews it, signs DPoP proofs for a bound
  token, and after a 401 that names `resource_metadata` reads that document once from the server's
  own origin and gets a new token only when the document names the same resource.
- **Changed:** a body code now chooses the exception class whatever the status, as the contract's
  `body_code_map` says: `invalid_client` gives `LumoAuthAuthenticationException` (also on 400),
  `unauthorized_client` and `access_denied` give `LumoAuthPermissionDeniedException` (also on 400,
  and on 401 for `access_denied`). Code that caught `LumoAuthApiException` keeps working.
- **Changed:** `Routes.cs` has the 56 routes of the contract (new: `oauth.deviceAuthorization`,
  `oauth.par`, `oauth.backchannelAuthorize`, `oauth.introspect`, `oauth.registerClient`,
  `oauth.getClientConfiguration`, `agents.listConnections`, `agents.getConnectionToken`,
  `agents.attest`).

- **Fixed:** `ToString()` of the types that hold a credential no longer prints it. A record prints
  every member, so a log line or an exception message with a request, a token answer or a key pair
  carried its secrets. `CodeExchangeRequest`, `RefreshTokenRequest`, `RevokeRequest`,
  `TokenExchangeRequest`, `TokenResponse`, `McpToken`, `ApprovalResult`, `PoppyRequest`,
  `AAuthTokenResponse`, `SignOptions`, `Keypair`, `Pkce.Pair`,
  `AuthorizationCodeFlow.PendingLogin`, `HttpTransport.Config`, `LumoAuthClient.ApiClientConfig` and
  (in `LumoAuth.AspNetCore`) `LumoAuthPrincipal` show each secret as `present` or `absent`, header
  maps by name only, and an authorization URL without its query. Members that are not secret stay
  readable; properties and equality are unchanged. New `ModelHelpers.Presence` and
  `ModelHelpers.HeaderNames`.
- **Fixed:** the consent flow of `DelegationChain`. It built the authorization URL with the agent's
  client ID, which LumoAuth refuses ("Unknown Application"), and redeemed the code, refreshed and
  revoked with the agent's credentials. New `DelegationChain(agent, ConsentApplication)`: the URL
  uses the application's client ID and redirect URI, `openid`, the scopes, `offline_access` (unless
  `OfflineAccess = false`), PKCE (S256) and a random `state`;
  `HandleConsentCallbackAsync(sessionId, code, state)` checks the state, and the application
  redeems the code (with its secret when it is confidential), refreshes the person's token and
  revokes it. `RevokeAsync` ends the grant at LumoAuth as the application; without an application
  it only forgets local state (`RevokesAtServer(sessionId)` says which). `DelegationChain(agent)`
  is new for `SetUserToken`. `DelegationChain(agent, redirectUri)` is obsolete, and its
  `ConsentUrl` throws `LumoAuthConfigException`. A call `new DelegationChain(agent, null)` no
  longer compiles (two constructors match): pass a typed value.
- **Fixed (`LumoAuth.AspNetCore`):** role claims. LumoAuth names each role in the `roles` claim by
  an identifier such as `ROLE_TENANT_ROLE_ACCOUNT-MANAGER`, so `[Authorize(Roles = "account-manager")]`
  never matched. The bearer scheme and the OpenID Connect sign-in now add the role's slug in lower
  case (`account-manager`) next to the identifier, which they keep. `ROLE_USER` and
  `ROLE_TENANT_ADMIN` are unchanged. New `LumoAuthRoles` does the same mapping for your own code.
- **Fixed (`LumoAuth.AspNetCore`):** `UsePoppySessions()` answered 500 when LumoAuth could not
  verify a request (LumoAuth unreachable, an answer of an unexpected shape, or a 401, 403, 404 or
  429 about the application's own call; LumoAuth answers 404 while the Personal Agent Protocol is
  switched off). It now answers `503` with the fixed body
  `{"error":"temporarily_unavailable",…}`, relays nothing of LumoAuth's answer and logs the reason
  as an error. New `HttpResponse.WritePoppyUnavailableAsync()` gives the same answer in your own
  code. A configuration error is still thrown.
- **New:** `DelegationChain.ExchangeForResourceAsync(sessionId, resource, scopes)` and
  `DelegateToSubAgentForResourceAsync(sessionId, subAgentToken, resource, scopes)` bind the
  delegated token to an API (RFC 8707 `resource`, the token's `aud`), as the other SDKs do. The
  session's token for the agent stays as it is.
- **Fixed:** `DelegationResource.MaxDelegationDepth` is 5, the number of actors that LumoAuth
  allows (it said 3). `DelegationChain` now recognises LumoAuth's answer for a chain that is too
  deep (400 `invalid_request`, "Delegation chain too deep: act nesting depth 6 exceeds the maximum
  of 5") and throws `LumoAuthValidationException` with the limit, as it did for the older
  `delegation_depth_exceeded` code.
- **New:** client authentication for a token exchange of a confidential application:
  `TokenExchangeRequest.Client` with `ClientAuthentication.SecretBasic(...)`, `SecretPost(...)` or
  `PrivateKeyJwt(clientId, assertionFunction)` (the application signs the assertion; the SDK asks
  for a new one for each request). Until now the exchange sent no client authentication, so only
  an agent with its actor token could use it.
- **Fixed (`LumoAuth.AspNetCore`):** `AddLumoAuthWebAppAuthentication` and `AddLumoAuthOpenIdConnect`
  could not sign anybody in. ASP.NET Core's OpenID Connect handler sent its encrypted sign-in data
  as `state` (300 to 900 characters), and LumoAuth refuses a `state` longer than 255 characters.
  The handler now keeps that data on the server (`ServerSideStateDataFormat`: encrypted with data
  protection, in the app's `IDistributedCache`, one use per key, for at most
  `RemoteAuthenticationTimeout`) and sends a 32-character `state`. An in-memory cache is added
  when the app registers none; an app on more than one server registers a shared one. A
  `StateDataFormat` set in the `configure` callback is used instead.
- **Fixed (`LumoAuth.AspNetCore`):** a sign-out through the OpenID Connect scheme, which is the
  default sign-out scheme of `AddLumoAuthWebAppAuthentication` (`HttpContext.SignOutAsync()`), ended
  the LumoAuth session but kept the app's cookie, so the person stayed signed in to the app. It now
  also signs out of the handler's sign-in scheme (the cookie). An event handler of the app for
  `OnRedirectToIdentityProviderForSignOut` still runs. The README says that a sign-in-only app sets
  `CredentialOptional = true`.
- **Fixed:** a 429 answer with the body code `budget_exceeded` (a spent agent budget) now throws
  `LumoAuthBudgetExceededException`. It extends `LumoAuthRateLimitException`, so `RetryAfter`
  works and code that catches the rate-limit error keeps working; `Code` is `budget_exceeded`,
  `StatusCode` 429 and `Budget` null (`Budget` is now `AgentBudget?`). `CheckBudgetAsync` throws
  the same class as before (`BUDGET_EXCEEDED`, status 0, with the budget). Until now the server's
  refusal was a plain `LumoAuthRateLimitException`.
- **New:** `AgentAskResult.DecidedBy` (`capability`, `pdp` or `deny_override`, with constants).
- **New:** `AgentBudget` has every limit and counter that LumoAuth sends: `MaxApiCallsPerHour`,
  `MaxApiCallsPerDay`, `MaxTokensPerHour`, `MaxCostPerDayUsd`, `MaxCostPerMonthUsd`, `HardLimitUsd`
  (null when not set), `ApiCallsThisHour`, `ApiCallsToday`, `TokensUsedThisHour`, `CostTodayUsd`,
  `CostThisMonthUsd`, and the settings `MaxSteps` and `TimeoutSeconds`. It is read leniently, `Raw`
  now holds the whole object also inside UserInfo, a limit beyond the `int` range no longer breaks
  UserInfo, and `Exhausted` without the server's verdict compares every limit with its window.
- **Tests:** the routes contract test leaves out the routes that `features.json` lists under
  `known_missing_routes` (`agents.attest`).
- **Fixed:** `Abac.CheckAsync` no longer throws `LumoAuthValidationException` for a decision that a
  policy made, and `Abac.AttributeDefinitionsAsync` no longer throws for any definition. LumoAuth
  sends the IDs of matched policies and attribute definitions as numbers; `AbacMatchedPolicy.Id` and
  `AbacAttributeDefinition.Id` read them as text (`81` reads as `"81"`).
- **New:** `AbacAttributeDefinition` has the fields that LumoAuth sends: `DefaultValue`,
  `IsRequired`, `IsSystem`, `BuiltIn`, `CreatedAt` and `UpdatedAt`. `IsActive` is obsolete: LumoAuth
  does not send it, so it is always false.
- **Docs:** `Abac.MyAttributesAsync` and `Abac.ResourceAttributesAsync` return the answer as LumoAuth
  sends it, with the values under `attributes`. The README example shows it.

## 1.7.0 — 2026-11-26

- **New:** custom domains. Set `CustomDomain` on `LumoAuthOptions`, `LumoAgentOptions` or
  `AAuthClientOptions`, or set `LUMOAUTH_CUSTOM_DOMAIN`, when your organization serves LumoAuth on
  its own domain, such as `auth.acme.com`. Every request then goes to that domain, and no path
  carries the `/orgs/{orgId}` segment. The organization ID is not needed, the OAuth and OpenID Connect issuer is
  the bare domain (`lumo.Issuer`), and the base URL is not used. Before this change, an SDK that pointed at
  a custom domain got 404 on every organization route. `LumoAuth.AspNetCore` reads
  `LumoAuth:CustomDomain` for the bearer scheme, the OpenID Connect sign-in (authority, issuer and
  discovery document), the authorization checks, the health check and the routes for personal
  agents. `lumo.OrgPath("/x")` returns `/api/v1/x` on a custom domain. A value with a path, a
  query, a fragment or credentials throws `LumoAuthConfigException` when the client is created.
  Nothing changes for a client without a custom domain.
- **New:** `AAuthClient.GetIssuerAsync()` returns the AAuth issuer in every configuration. The
  AAuth issuer keeps the platform form (`https://app.lumoauth.dev/orgs/acme-corp/api/v1`) on a
  custom domain, so the client reads it there from the issuer metadata document of the domain and
  keeps it. `AAuthClientOptions.Issuer` sets it without a request, and
  `AAuthVerifier.DiscoverIssuerAsync(customDomain)` reads it for a resource server. On a custom
  domain the `AAuthClient.Issuer` property throws `LumoAuthConfigException` until the issuer is
  configured or read. Without a custom domain it returns the same value as before.
- **New:** `lumo.Poppy` verifies the requests that personal agents send to your own API (Personal
  Agent Protocol). `VerifyRequestAsync` forwards the method, the public URL and the protocol's
  headers of a request, and returns a `PoppyVerification`. A verified result says which personal
  agent, user and Session the request is from. A refusal carries the response to relay unchanged.
  `GetSessionStatusAsync` returns the state of a Session and `EndSessionAsync` ends one.
  `PoppyResource.BuildVerifyBody` builds the request body without sending it. A status other than
  200 throws the usual API exception, and a 200 answer of any other shape throws
  `LumoAuthValidationException`. It is never returned as verified.
- **New:** `LumoAuthOptions.ClientId` and `ClientSecret` hold the credentials of a confidential
  application whose allowed scopes include `poppy:verify`. Only the `lumo.Poppy` calls use them,
  over HTTP Basic, and those calls never send the API key or a bearer token. A client that has
  both values needs no other credential.
- **New (`LumoAuth.AspNetCore`):** `app.UsePoppySessions()` protects the routes that personal
  agents call. Mark them with `[RequirePoppySession("orders:read")]` on controllers and actions,
  or with `.RequirePoppySession("orders:read")` on minimal API endpoints and route groups. A
  verified request reaches the handler, which reads the result with
  `HttpContext.GetPoppyVerification()`. A refusal is relayed unchanged, and an SDK error becomes a
  500 that carries nothing of the error. The URL is built from `LumoAuth:Poppy:PublicOrigin`
  (`LumoAuthPoppyOptions`) and the raw path of the request, never from the `Host` header.
  `HttpResponse.WritePoppyRefusalAsync` relays a refusal from your own code.

## 1.6.0 — 2026-11-18

- **Changed:** capability matching (`AgentCapability`, `LumoAgent.HasCapabilityAsync` /
  `RequireCapabilityAsync` and the ASP.NET Core `ClaimsPrincipal.HasCapability` extension) follows
  the server's `<resource>:<action>` form, such as `invoices:read` and `invoices:*`. LumoAuth
  refuses the dot form (`invoices.read`) when you register a capability, request a scope for its
  API or call `AskAsync` as an agent; the matcher reads a `.` as `:` only when it compares, for
  example with a dotted permission slug. A `-` is now part of a name: `invoices-read` no longer
  matches `invoices:read`, and `invoices:*` no longer covers `invoices-archive:read`.
- **Changed:** `ConsentUrlRequest.DefaultScopes` (the delegation consent scope when none is given)
  is now `documents:read` (was `read:documents`), resource first like every other scope.

## 1.5.0 — 2026-11-13

- **Fixed:** the route `web.magicLink` (`Routes.WebMagicLink`) now points to
  `POST /orgs/{orgId}/api/v1/oauth/magic-link`, the endpoint for applications that render their
  own sign-in form. It used to point to `POST /orgs/{orgId}/magic-link`. That path is the form
  endpoint of the hosted login page, and it accepts a request only from the hosted page itself, so
  the server refused every request that came from your own code. No SDK method calls this route.
  The change matters only to code that reads the route table (`Routes.Get`, `Routes.All`,
  `lumo.Transport.Resolve`) or sends the route with `lumo.Transport.CallAsync(...)`. The new
  endpoint takes a JSON body with `email` and `client_id`, plus the optional `return_to` and
  `captcha_token`. Send it with no credential (`ApiRequest.Json(...).NoAuth()`): the server refuses
  a request that carries a token or an API key. It answers `{"status": "sent"}` whether or not the
  address belongs to an account. When sign-in links are off for the organization, it answers 404
  with `magic_link_disabled`. `web.checkEmail` did not change.

## 1.4.0 — 2026-11-06

- **New:** `LumoAgent.ReportUsageAsync(tokens, costUsd)` and `Agents.ReportUsageAsync(...)`
  (`POST /agents/me/usage`) report the model tokens and cost that the agent used, returning a
  `UsageReportResult` (`Recorded`, `Budget`). LumoAuth does not see model calls, so token and cost
  limits count only reported usage. The returned budget also refreshes `CheckBudgetAsync()`.
- **Fixed:** `LumoAgent.CheckBudgetAsync()` and `AgentBudget.Exhausted` use the server's own verdict
  when UserInfo reports `exhausted` (any limit, any window: calls, tokens or cost per hour, day or
  month); the new `AgentBudget.ReportedExhausted` carries it. Without it (older servers), the daily
  token cap is compared with today's usage, as before.
- **Fixed:** `LumoAgent.HasCapabilityAsync` / `RequireCapabilityAsync` and
  `ClaimsPrincipal.HasCapability` match capability names the way the server does. The server stores
  capabilities in lower case with `.` between the parts, so a check for `tool:search_web` used to
  fail against the stored `tool.search_web`, and a held wildcard such as `invoices.*` never matched
  `invoices.read`. The new static `AgentCapability` class (`Normalize`, `Covers`, `AnyCovers`) holds
  the rules, tested against `sdk-contract/vectors/agent-capabilities.json`.

## 1.3.0 — 2026-11-05

- **Changed:** aligned the `LumoAuth` and `LumoAuth.AspNetCore` NuGet packages (`LumoAuthVersion` in
  `Directory.Build.props` and `SdkVersion.Version`) with the LumoAuth `1.3.0` SDK release train.

## 1.2.0 — 2026-10-30

- **New:** per-tool MCP checks. `Mcp.AuthorizeToolAsync(serverId, subjectType, subjectId, tool)` lets
  an MCP server ask whether a user or agent may run one tool. The MCP server calls it with its own
  client-credentials token (scope `mcp:authorize`) and never forwards the caller's token.
  `Agents.AuthorizeMcpToolAsync(serverId, tool)` (also on `LumoAgent`) lets an agent ask about
  itself. Both take the registered MCP server ID, not its Resource URI. A deny returns a decision
  with `Allowed` set to false and does not throw. New models: `McpToolDecision`,
  `AgentMcpToolDecision`, `McpSubject`, `McpToolResource` and the `McpSubjectType` constants.
- MCP token docs now say that the token works only at the one MCP server that it names. LumoAuth's
  own API rejects it, and a server that requires DPoP needs a DPoP-bound exchange.

## 1.1.0 — 2026-10-26

- **Fix:** an approval prompt that reaches no device is no longer an error with no detail. When the
  user has no enrolled push device, the server answers 202 `email_fallback_sent` without an approval
  token. `Approvals.CreateAsync` now returns that result (`IsEmailFallbackSent`, a null `Token`, the
  server's `Message`) instead of throwing `LumoAuthValidationException`. `RequireAsync` throws the
  new `LumoAuthApprovalNotDeliveredException` (code `APPROVAL_NOT_DELIVERED`) with the `Reason`
  `email_fallback_sent` and does not poll. A 428 `no_enrolled_device` reply throws the same exception
  with the `Reason` `no_enrolled_device` from both calls. The exception also carries `TaskId`.
- **Fix:** MCP tokens are now bound to the MCP server. `Mcp.TokenAsync`, `TokenDetailedAsync` and
  `LumoAgent.McpTokenAsync` send the server ID as the RFC 8707 `resource` parameter (and still as
  `audience`). LumoAuth sets `aud` from `resource` only, so the old tokens were not bound. The server
  ID must now be the server's absolute http(s) URL, for example `https://mcp.example.com/mcp`;
  other IDs such as `urn:mcp:…` throw `LumoAuthValidationException`.
- **Fix:** `Jit.PendingAsync` reads the `data` field of the server reply. It used to look for
  `requests`, so it threw on every real reply.
- **ASP.NET Core fix:** ABAC checks (`[RequireAbac]`, `ILumoAuthorization.AbacAsync`) never use the
  API key, which the ABAC routes refuse with 401. They use the saved user token, or else the
  incoming `Authorization: Bearer` token. Without either, the check is denied and a warning names
  the cause. `LumoAuthPrincipal` gains `UserAccessToken`.
- `Approver` docs note that the status reply sends only `user_id`; `ApprovalResult` gains `Message`.
- **Fix:** checks about another subject now work. `CheckOptions.ForUser` used to send `user_id`,
  which the server ignores, so every such check answered for the API key's owner. The SDK now sends
  `"subject": {"type": "user", "id": …}`. The new `CheckOptions.ForAgent` names an agent. Check
  responses expose `SubjectType` and `SubjectId`.
- **Fix:** ABAC checks now reach the policy engine. The SDK used to send `resource_type`,
  `resource_id` and `context`, so every check failed with 400. It now sends `resourceType`,
  `resourceId` and `environment`. A bulk check sends `checks` with one shared `environment`; the
  new `CheckBulkAsync(checks, environment)` overload sets it, and checks with different `Context`
  values throw `LumoAuthValidationException`. `AbacDecision` gains `ResourceType`, `Action`,
  `ResourceId`, `UserId`, `Index` and `Error`, and `AbacMatchedPolicy.Priority` is nullable.
- **ASP.NET Core:** when no token was saved, `ILumoAuthorization` and the policy handler check a
  LumoAuth agent subject (`agent_<id>`) as that agent, instead of as a user.
- `LumoAuthPermissionDeniedException.RequiredScopes` lists the OAuth scopes that a 403 scope
  refusal names in `details.required_scopes`. It is empty for a plain denial.
- XML docs and README describe the scopes that user access tokens need: `authz:read` for
  `Permissions.ListAsync` / `ListSlugsAsync` (also for roles in `Agents.MeAsync`), `abac:read` /
  `abac:write` for `Abac`, and `jit:approve` for `Jit.PendingAsync`. Organization API keys cannot
  hold these scopes.
- Docs note server behaviour from 2026-10: `Agents.AskAsync` context keys `ip`, `userAgent`,
  `requestMethod` and `requestPath` are server-owned (yours move to `pep`); approvals refuse portal
  test tokens and the no-device email no longer carries a sign-in link; token exchange refuses
  inactive subjects and JIT task tokens.

## 1.0.0 — 2026-10-08

First release of the hand-written .NET SDK and the ASP.NET Core integration.

- `LumoAuth`: `LumoAuthClient` with the `Auth`, `Permissions`, `Zanzibar`,
  `Abac`, `Agents`, `Approvals`, `Jit`, `Delegation` and `Mcp` namespaces;
  `LumoAgent`, `JitContext`, `DelegationChain`; AAuth RFC 9421 signing, token
  flows and resource-side verification (`AAuthClient`, `AAuthVerifier`,
  `JwksCache`); framework-neutral authorization-code + PKCE sign-in
  (`AuthorizationCodeFlow`); the twelve-class error taxonomy.
- `LumoAuth.AspNetCore`: `AddLumoAuth(configuration)` with `LumoAuth:*`
  binding, `LumoAuthClient` / `LumoAgent` / `AAuthClient` singletons, the
  `LumoAuthBearer` authentication scheme, `AddLumoAuthWebAppAuthentication`
  (cookie + OpenID Connect), `[RequirePermission]` / `[RequireRelation]` /
  `[RequireAbac]` with a policy provider, `ILumoAuthorization`, a health check
  and `HttpRequest.ToIncomingRequestAsync()` for proof-of-possession checks.

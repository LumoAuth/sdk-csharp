using LumoAuth.Errors;
using LumoAuth.Internal;
using LumoAuth.Models;

namespace LumoAuth.Resources;

/// <summary>
/// Agent identity: the Ask API for preflight authorization, self-inspection, and registration.
/// <code>
/// AgentAskResult decision = await lumo.Agents.AskAsync("document:read", new { id = "doc_99" });
/// if (!decision.Allowed) throw new InvalidOperationException(decision.Reason);
/// </code>
/// </summary>
public sealed class AgentsResource
{
    private readonly HttpTransport _http;
    private readonly AuthResource _auth;

    public AgentsResource(HttpTransport http, AuthResource auth)
    {
        _http = http;
        _auth = auth;
    }

    /// <summary>
    /// Asks whether the agent may perform an action. Writes an audit record either way.
    /// <c>ip</c>, <c>userAgent</c>, <c>requestMethod</c> and <c>requestPath</c> in the context always
    /// describe the request LumoAuth received; values you pass under those names are kept under
    /// <c>pep</c>, the same rule as ABAC.
    /// </summary>
    /// <summary>
    /// Report the model tokens and cost that the agent used. LumoAuth does not see the agent's
    /// model calls, so token and cost limits (<c>max_tokens_per_day</c>, <c>max_cost_per_month_usd</c>,
    /// ...) count only the usage reported here. Report after each model call, or batch a few. The
    /// report is not a metered call and is accepted when the budget is spent; the result's budget
    /// says whether it is. Agent credentials only.
    /// </summary>
    public async Task<UsageReportResult> ReportUsageAsync(long tokens, double costUsd = 0, CancellationToken cancellationToken = default)
    {
        if (tokens < 0)
        {
            throw new LumoAuthValidationException("tokens must not be negative");
        }
        if (costUsd < 0 || !double.IsFinite(costUsd))
        {
            throw new LumoAuthValidationException("costUsd must be a non-negative number");
        }
        if (tokens == 0 && costUsd == 0)
        {
            throw new LumoAuthValidationException("report tokens or costUsd greater than zero");
        }
        var body = new Dictionary<string, object?>(StringComparer.Ordinal) { ["tokens"] = tokens, ["cost_usd"] = costUsd };
        return await _http.CallAsync<UsageReportResult>(Routes.AgentsReportUsage, null, ApiRequest.Json(body), cancellationToken).ConfigureAwait(false)
               ?? throw new LumoAuthValidationException("the usage endpoint returned no body");
    }

    public Task<AgentAskResult> AskAsync(string action, object? context = null, CancellationToken cancellationToken = default)
        => AskAsync(action, context, null, cancellationToken);

    /// <summary>
    /// <see cref="AskAsync(string, object?, CancellationToken)"/> with per-call options:
    /// <see cref="AgentCallOptions.Traceparent"/> sends the W3C <c>traceparent</c> header, so the audit entries of the
    /// decision carry the caller's trace ID.
    /// </summary>
    public async Task<AgentAskResult> AskAsync(string action, object? context, AgentCallOptions? options, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(action))
        {
            throw new LumoAuthValidationException("an action is required");
        }
        var body = new Dictionary<string, object?>(StringComparer.Ordinal) { ["action"] = action };
        if (context is not null)
        {
            body["context"] = context;
        }
        var request = ApiRequest.Json(body).Header("traceparent", options?.TraceparentHeader());
        return await _http.CallAsync<AgentAskResult>(Routes.AgentsAsk, null, request, cancellationToken).ConfigureAwait(false)
               ?? throw new LumoAuthValidationException("the ask endpoint returned no body");
    }

    /// <summary><see cref="AskAsync(string, object?, CancellationToken)"/> reduced to a boolean.</summary>
    public Task<bool> IsAllowedAsync(string action, object? context = null, CancellationToken cancellationToken = default)
        => IsAllowedAsync(action, context, null, cancellationToken);

    /// <summary><see cref="AskAsync(string, object?, AgentCallOptions?, CancellationToken)"/> reduced to a boolean.</summary>
    public async Task<bool> IsAllowedAsync(string action, object? context, AgentCallOptions? options, CancellationToken cancellationToken = default)
    {
        return (await AskAsync(action, context, options, cancellationToken).ConfigureAwait(false)).Allowed;
    }

    // ── Token vault ───────────────────────────────────────────────────

    /// <summary>
    /// The token vault connections that the calling agent may use (Google, Slack, GitHub, a custom provider, …), with the
    /// state of their credentials. No secret is part of the answer. Agent credentials only.
    /// </summary>
    public async Task<AgentConnections> ListConnectionsAsync(CancellationToken cancellationToken = default)
    {
        return await _http.CallAsync<AgentConnections>(Routes.AgentsListConnections, null, null, cancellationToken).ConfigureAwait(false)
               ?? throw new LumoAuthValidationException("the connections endpoint returned no body");
    }

    /// <summary>
    /// A live access token of an outside provider from the token vault. For a user-delegated connection, name the user
    /// (<paramref name="userId"/>: the user ID or email): LumoAuth gives the token only when that user allowed this agent on
    /// their linked account, and the agent may act for users. For a machine connection, leave it out.
    /// <para>Refusals keep LumoAuth's code: <see cref="LumoAuthNotFoundException"/> with <c>grant_not_found</c> (the user has not
    /// linked the account) or <c>connection_not_found</c>; <see cref="LumoAuthPermissionDeniedException"/> with
    /// <c>agent_not_allowed</c>, <c>delegation_not_allowed</c>, <c>delegation_not_permitted</c> or <c>insufficient_scope</c> (a
    /// narrowed agent token); <see cref="LumoAuthApiException"/> 409 with <c>grant_revoked</c>, <c>grant_expired</c> or
    /// <c>refresh_failed</c> (the user must link again). Never log the token.</para>
    /// </summary>
    public async Task<ConnectionToken> GetConnectionTokenAsync(string connectionId, string? userId = null, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(connectionId))
        {
            throw new LumoAuthValidationException("a connection ID is required (conn_...)");
        }
        var body = new Dictionary<string, object?>(StringComparer.Ordinal);
        if (!string.IsNullOrWhiteSpace(userId))
        {
            body["user_id"] = userId;
        }
        var parameters = new Dictionary<string, string>(StringComparer.Ordinal) { ["connectionId"] = connectionId };
        var token = await _http.CallAsync<ConnectionToken>(Routes.AgentsGetConnectionToken, parameters, ApiRequest.Json(body), cancellationToken).ConfigureAwait(false);
        if (token is null || string.IsNullOrWhiteSpace(token.AccessToken))
        {
            throw new LumoAuthValidationException("the connection token endpoint returned no access_token");
        }
        return token;
    }

    // ── Workload attestation ──────────────────────────────────────────

    /// <summary>
    /// Workload attestation (<c>POST /agents/{agentId}/attest</c>): the agent's runtime presents a cloud-issued OIDC token
    /// and gets a 15-minute access token for the agent, with no client secret in the environment. No client credential
    /// is sent (the attestation token is the credential), so a client with <c>CredentialOptional</c> is enough. With a
    /// DPoP signer in the options the request carries a proof (one retry on <c>use_dpop_nonce</c>) and the token is bound
    /// to its key (<c>TokenType == "DPoP"</c>). A refused attestation is <see cref="LumoAuthAuthenticationException"/>
    /// (<c>attestation_rejected</c>); a spent budget <see cref="LumoAuthBudgetExceededException"/>.
    /// </summary>
    public async Task<WorkloadAttestation> AttestAsync(WorkloadAttestationRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (string.IsNullOrWhiteSpace(request.AgentId) || string.IsNullOrWhiteSpace(request.AttestationToken))
        {
            throw new LumoAuthValidationException("the agent ID and the attestation token are required");
        }
        var body = new Dictionary<string, object?>(StringComparer.Ordinal) { ["attestation_token"] = request.AttestationToken };
        var scope = ModelHelpers.JoinScopes(request.Scopes.Where(s => !string.IsNullOrWhiteSpace(s)));
        if (scope.Length > 0)
        {
            body["scope"] = scope;
        }
        var parameters = new Dictionary<string, string>(StringComparer.Ordinal) { ["agentId"] = request.AgentId };
        var result = await _http.CallAsync<WorkloadAttestation>(Routes.AgentsAttest, parameters, ApiRequest.Json(body).NoAuth().WithDpopProof(), cancellationToken).ConfigureAwait(false);
        if (result is null || string.IsNullOrWhiteSpace(result.AccessToken))
        {
            throw new LumoAuthValidationException("the attestation endpoint returned no access_token");
        }
        return result;
    }

    /// <summary>
    /// The calling agent's own identity, capabilities, and workspace. For an agent credential the
    /// capabilities are the agent's capability roles. A user access token without the
    /// <c>authz:read</c> scope gets an empty list.
    /// </summary>
    public async Task<AgentIdentity> MeAsync(CancellationToken cancellationToken = default)
    {
        return await _http.CallAsync<AgentIdentity>(Routes.AgentsMe, null, null, cancellationToken).ConfigureAwait(false)
               ?? throw new LumoAuthValidationException("the agents/me endpoint returned no body");
    }

    /// <summary>
    /// Asks whether the calling agent may run one tool on a registered MCP server. The agent
    /// authenticates with its own credential, as for <see cref="MeAsync"/>.
    /// <para>A deny comes back as a result with <see cref="AgentMcpToolDecision.Allowed"/> set to false.
    /// It does not throw. A 403 without an <c>allowed</c> field (for example <c>agent_required</c>) throws
    /// <see cref="LumoAuthPermissionDeniedException"/>, and an unknown server throws
    /// <see cref="LumoAuthNotFoundException"/>.</para>
    /// </summary>
    /// <param name="serverId">The registered MCP server ID, for example <c>mcp_0123456789abcdef01234567</c>. Not the resource URI.</param>
    /// <param name="tool">The tool name.</param>
    /// <param name="cancellationToken">Cancels the request.</param>
    /// <exception cref="LumoAuthValidationException">an argument is empty or malformed; no request is sent</exception>
    public Task<AgentMcpToolDecision> AuthorizeMcpToolAsync(string serverId, string tool, CancellationToken cancellationToken = default)
        => AuthorizeMcpToolAsync(serverId, tool, null, cancellationToken);

    /// <summary><see cref="AuthorizeMcpToolAsync(string, string, CancellationToken)"/> with per-call options (<c>traceparent</c>).</summary>
    public async Task<AgentMcpToolDecision> AuthorizeMcpToolAsync(string serverId, string tool, AgentCallOptions? options, CancellationToken cancellationToken = default)
    {
        McpResource.ValidateToolTarget(serverId, tool);
        var body = new Dictionary<string, object?>(StringComparer.Ordinal) { ["server_id"] = serverId, ["tool"] = tool };
        var element = await McpResource.DecisionAsync(_http, Routes.AgentsAuthorizeMcpTool, null, body, cancellationToken, options?.TraceparentHeader()).ConfigureAwait(false);
        return Json.Convert<AgentMcpToolDecision>(element, Routes.AgentsAuthorizeMcpTool)
               ?? throw new LumoAuthValidationException("the agent MCP authorize endpoint returned no body");
    }

    /// <summary>Creates or updates the agent's record in the organization directory.</summary>
    public async Task<AgentRegistration> RegisterAsync(RegisterAgentRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        return await _http.CallAsync<AgentRegistration>(Routes.AgentsRegister, null, ApiRequest.Json(request.ToBody()), cancellationToken).ConfigureAwait(false)
               ?? throw new LumoAuthValidationException("the register endpoint returned no body");
    }

    /// <summary>The agent's claims from the UserInfo endpoint: capabilities and the budget policy.</summary>
    public Task<UserInfo> InfoAsync(CancellationToken cancellationToken = default) => _auth.UserInfoAsync(null, cancellationToken);

    /// <summary>The capability slugs granted to the agent.</summary>
    public async Task<IReadOnlyList<string>> CapabilitiesAsync(CancellationToken cancellationToken = default)
    {
        return (await InfoAsync(cancellationToken).ConfigureAwait(false)).Capabilities;
    }

    /// <summary>The agent's budget policy; <see cref="AgentBudget.None"/> when there is none.</summary>
    public async Task<AgentBudget> BudgetAsync(CancellationToken cancellationToken = default)
    {
        return (await InfoAsync(cancellationToken).ConfigureAwait(false)).BudgetPolicy ?? AgentBudget.None;
    }
}

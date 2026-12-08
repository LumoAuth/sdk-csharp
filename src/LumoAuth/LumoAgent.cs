using System.Text.Json;
using LumoAuth.Errors;
using LumoAuth.Models;
using LumoAuth.Resources;

namespace LumoAuth;

/// <summary>
/// The client for an AI agent acting under its own identity.
/// <para>It owns an OAuth 2.0 client-credentials token and refreshes it transparently, so no call
/// has to be preceded by an explicit login:</para>
/// <code>
/// var agent = LumoAgent.FromEnvironment(); // AGENT_CLIENT_ID, AGENT_CLIENT_SECRET, LUMOAUTH_*
///
/// bool allowed = await agent.IsAllowedAsync("document:read", new { id = "doc_99" });
/// await agent.RequireCapabilityAsync("web:search");          // throws LumoAuthPermissionDeniedException
/// ApprovalResult approval = await agent.Approvals.RequireAsync(new ApprovalRequest
/// {
///     TaskId = "wire-001", Reason = "Wire $4,500 to INV-7741", OnBehalfOf = "ada@acme.com", Impact = ApprovalImpact.High,
/// });
/// </code>
/// For the AAuth protocol (cryptographic agent identity and RFC 9421 message signing) use
/// <see cref="AAuth.AAuthClient"/> instead.
/// <para>A <c>LumoAgent</c> is safe for concurrent use; concurrent callers share one in-flight
/// token request, and the token is renewed a minute before it expires.</para>
/// </summary>
public sealed class LumoAgent : IConfidentialClient, IDisposable
{
    /// <summary>Subtracted from expires_in so the agent refreshes before the token actually expires.</summary>
    internal static readonly TimeSpan RefreshBuffer = TimeSpan.FromSeconds(60);

    private readonly SemaphoreSlim _refreshLock = new(1, 1);
    private readonly IReadOnlyList<string> _scopes;
    private volatile string? _accessToken;
    private DateTimeOffset _refreshAt = DateTimeOffset.MinValue;
    private volatile IReadOnlyList<string> _tokenScopes = Array.Empty<string>();
    private volatile AgentIdentity? _identity;
    private volatile UserInfo? _info;
    private volatile string? _tokenType;
    private readonly Jose.ClientAssertionSigner? _signer;
    private readonly bool _ownsSigner;
    private readonly string? _assertionAudience;

    /// <summary>An agent from explicit options; unset members fall back to environment variables. No network call is made until the first request.</summary>
    /// <exception cref="LumoAuthConfigException">no client ID and secret are available</exception>
    public LumoAgent(LumoAgentOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        CustomDomain = Internal.CustomDomain.Normalize(LumoAuthOptions.FirstNonBlank(options.CustomDomain, LumoAuthOptions.Env(LumoAuthOptions.EnvCustomDomain)));
        BaseUrl = CustomDomain ?? LumoAuthOptions.FirstNonBlank(options.BaseUrl, LumoAuthOptions.Env(LumoAuthOptions.EnvBaseUrl), LumoAuthOptions.DefaultBaseUrl)!.TrimEnd('/');
        OrgId = LumoAuthOptions.FirstNonBlank(options.OrgId, LumoAuthOptions.Env(LumoAuthOptions.EnvOrgId));
        var clientId = LumoAuthOptions.FirstNonBlank(options.ClientId, LumoAuthOptions.Env(LumoAgentOptions.EnvClientId));
        _signer = options.ClientAssertionSigner;
        if (_signer is null && LumoAuthOptions.FirstNonBlank(options.PrivateKey, LumoAuthOptions.Env(LumoAgentOptions.EnvPrivateKey)) is { } pem)
        {
            _signer = Jose.ClientAssertionSigner.FromPem(pem, LumoAuthOptions.FirstNonBlank(options.KeyId, LumoAuthOptions.Env(LumoAgentOptions.EnvKeyId)));
            _ownsSigner = true;
        }
        // A private key JWT agent has no secret: an AGENT_CLIENT_SECRET left in the environment must not become a second method.
        var clientSecret = _signer is not null
            ? LumoAuthOptions.FirstNonBlank(options.ClientSecret)
            : LumoAuthOptions.FirstNonBlank(options.ClientSecret, LumoAuthOptions.Env(LumoAgentOptions.EnvClientSecret));
        if (clientId is null || (clientSecret is null && _signer is null))
        {
            throw new LumoAuthConfigException(
                "agent credentials are required: set AGENT_CLIENT_ID and AGENT_CLIENT_SECRET (or AGENT_PRIVATE_KEY for a private key JWT agent), "
                + "or pass ClientId with ClientSecret, PrivateKey or ClientAssertionSigner in the options");
        }
        if (clientSecret is not null && _signer is not null)
        {
            throw new LumoAuthConfigException("pass a client secret or a private key, not both: an agent authenticates with one method");
        }
        ClientId = clientId;
        ClientSecret = clientSecret ?? "";
        _assertionAudience = LumoAuthOptions.FirstNonBlank(options.Issuer);
        RedirectUri = options.RedirectUri;
        _scopes = options.Scopes?.ToArray() ?? Array.Empty<string>();
        Client = new LumoAuthClient(new LumoAuthOptions
        {
            BaseUrl = BaseUrl,
            OrgId = OrgId,
            CustomDomain = CustomDomain,
            TokenProvider = ct => GetAccessTokenAsync(ct)!,
            Timeout = options.Timeout,
            HttpClient = options.HttpClient,
            SkipCertValidation = options.SkipCertValidation,
            UserAgent = options.UserAgent,
            Dpop = options.Dpop,
            BearerTokenType = () => _tokenType,
        });
        Dpop = options.Dpop;
    }

    /// <summary>An agent with explicit credentials.</summary>
    public LumoAgent(string clientId, string clientSecret, string? orgId = null, string? baseUrl = null)
        : this(new LumoAgentOptions { ClientId = clientId, ClientSecret = clientSecret, OrgId = orgId, BaseUrl = baseUrl })
    {
    }

    /// <summary>An agent configured entirely from environment variables.</summary>
    public static LumoAgent FromEnvironment() => new(new LumoAgentOptions());

    // ── Namespaces ────────────────────────────────────────────────────

    public AgentsResource Agents => Client.Agents;

    public JitResource Jit => Client.Jit;

    public DelegationResource Delegation => Client.Delegation;

    public ApprovalsResource Approvals => Client.Approvals;

    public McpResource Mcp => Client.Mcp;

    public PermissionsResource Permissions => Client.Permissions;

    /// <summary>The underlying general-purpose client, for the other namespaces (Zanzibar, ABAC, Auth) and the escape hatch.</summary>
    public LumoAuthClient Client { get; }

    /// <summary>Where requests go: the custom domain when one is set, otherwise the instance URL.</summary>
    public string BaseUrl { get; }

    public string? OrgId { get; }

    /// <summary>The organization's custom domain as <c>https://host[:port]</c>, or null when none is set.</summary>
    public string? CustomDomain { get; }

    public string ClientId { get; }

    /// <summary>The client secret; empty for an agent that authenticates with a private key.</summary>
    public string ClientSecret { get; }

    public string? RedirectUri { get; }

    /// <summary>The signer of the agent's client assertions, or null for an agent with a secret.</summary>
    public Jose.ClientAssertionSigner? ClientAssertionSigner => _signer;

    /// <summary>The DPoP proof signer of the agent, or null.</summary>
    public Jose.IDpopProofProvider? Dpop { get; }

    /// <summary>
    /// The <c>token_type</c> of the last authentication: <c>DPoP</c> when the token is bound to <see cref="Dpop"/>'s key,
    /// otherwise <c>Bearer</c>; null before the first one. Present the token with that scheme.
    /// </summary>
    public string? TokenType => _tokenType;

    /// <summary>
    /// A new single-use <c>private_key_jwt</c> client assertion of this agent, addressed to the organization's issuer
    /// (or the configured <see cref="LumoAgentOptions.Issuer"/>).
    /// </summary>
    /// <exception cref="LumoAuthConfigException">the agent has no private key</exception>
    public string CreateClientAssertion()
    {
        if (_signer is null)
        {
            throw new LumoAuthConfigException("this agent signs no client assertions: give it a PrivateKey or a ClientAssertionSigner");
        }
        return _signer.Create(ClientId, _assertionAudience ?? Client.Issuer);
    }

    /// <summary>How the agent authenticates at the token endpoint.</summary>
    private ClientAuthentication Authentication()
        => _signer is not null ? ClientAuthentication.PrivateKeyJwt(ClientId, _signer, _assertionAudience) : ClientAuthentication.SecretPost(ClientId, ClientSecret);

    // ── Authentication ────────────────────────────────────────────────

    /// <summary>
    /// Performs the client-credentials grant and caches the token. Every API call does this on
    /// demand, so call it directly only to fail fast at startup or to request non-default scopes.
    /// </summary>
    public async Task<string> AuthenticateAsync(IEnumerable<string>? requestedScopes = null, CancellationToken cancellationToken = default)
    {
        var requested = requestedScopes?.ToArray() is { Length: > 0 } explicitScopes ? explicitScopes : _scopes;
        var token = await Client.Auth.ClientCredentialsAsync(Authentication(), requested, cancellationToken).ConfigureAwait(false);
        var expiresIn = token.ExpiresIn > 0 ? TimeSpan.FromSeconds(token.ExpiresIn) : TimeSpan.FromHours(1);
        await _refreshLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            _tokenType = string.IsNullOrEmpty(token.TokenType) ? "Bearer" : token.TokenType;
            _accessToken = token.AccessToken;
            _refreshAt = DateTimeOffset.UtcNow + expiresIn - RefreshBuffer;
            _tokenScopes = token.Scopes;
            return token.AccessToken;
        }
        finally
        {
            _refreshLock.Release();
        }
    }

    /// <summary>
    /// A valid access token, authenticating or refreshing when the cached one is missing or within
    /// a minute of expiry. Doubles as the token provider for the underlying client. Concurrent
    /// callers collapse onto a single token request.
    /// </summary>
    public async ValueTask<string> GetAccessTokenAsync(CancellationToken cancellationToken = default)
    {
        var cached = CachedToken();
        if (cached is not null)
        {
            return cached;
        }
        await _refreshLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            cached = CachedToken();
            if (cached is not null)
            {
                return cached;
            }
            var requested = _tokenScopes.Count > 0 ? _tokenScopes : _scopes;
            var token = await Client.Auth.ClientCredentialsAsync(Authentication(), requested, cancellationToken).ConfigureAwait(false);
            var expiresIn = token.ExpiresIn > 0 ? TimeSpan.FromSeconds(token.ExpiresIn) : TimeSpan.FromHours(1);
            _tokenType = string.IsNullOrEmpty(token.TokenType) ? "Bearer" : token.TokenType;
            _accessToken = token.AccessToken;
            _refreshAt = DateTimeOffset.UtcNow + expiresIn - RefreshBuffer;
            _tokenScopes = token.Scopes;
            return token.AccessToken;
        }
        finally
        {
            _refreshLock.Release();
        }
    }

    private string? CachedToken()
    {
        var token = _accessToken;
        return !string.IsNullOrEmpty(token) && DateTimeOffset.UtcNow < _refreshAt ? token : null;
    }

    /// <summary>The scopes granted by the last authentication.</summary>
    public IReadOnlyList<string> TokenScopes => _tokenScopes;

    // ── Ask API and self-inspection ───────────────────────────────────

    /// <summary>Asks whether the agent may perform an action: the preflight check before an LLM tool call.</summary>
    public Task<AgentAskResult> AskAsync(string action, object? context = null, CancellationToken cancellationToken = default)
        => Client.Agents.AskAsync(action, context, cancellationToken);

    /// <summary>
    /// <see cref="AskAsync(string, object?, CancellationToken)"/> with per-call options: <see cref="AgentCallOptions.Traceparent"/>
    /// puts the caller's trace ID on the audit entries of the decision.
    /// <code>
    /// await agent.AskAsync("invoice:refund", new { id = "INV-1001" }, new AgentCallOptions { Traceparent = Activity.Current?.Id });
    /// </code>
    /// </summary>
    public Task<AgentAskResult> AskAsync(string action, object? context, AgentCallOptions? options, CancellationToken cancellationToken = default)
        => Client.Agents.AskAsync(action, context, options, cancellationToken);

    /// <summary><see cref="AskAsync(string, object?, CancellationToken)"/> reduced to a boolean.</summary>
    public Task<bool> IsAllowedAsync(string action, object? context = null, CancellationToken cancellationToken = default)
        => Client.Agents.IsAllowedAsync(action, context, cancellationToken);

    /// <summary><see cref="AskAsync(string, object?, AgentCallOptions?, CancellationToken)"/> reduced to a boolean.</summary>
    public Task<bool> IsAllowedAsync(string action, object? context, AgentCallOptions? options, CancellationToken cancellationToken = default)
        => Client.Agents.IsAllowedAsync(action, context, options, cancellationToken);

    /// <summary>The token vault connections that this agent may use. See <see cref="AgentsResource.ListConnectionsAsync"/>.</summary>
    public Task<AgentConnections> ListConnectionsAsync(CancellationToken cancellationToken = default)
        => Client.Agents.ListConnectionsAsync(cancellationToken);

    /// <summary>
    /// A live access token of an outside provider from the token vault, for <paramref name="userId"/> on a user-delegated
    /// connection. See <see cref="AgentsResource.GetConnectionTokenAsync"/>. Never log the token.
    /// </summary>
    public Task<ConnectionToken> GetConnectionTokenAsync(string connectionId, string? userId = null, CancellationToken cancellationToken = default)
        => Client.Agents.GetConnectionTokenAsync(connectionId, userId, cancellationToken);

    /// <summary>The agent's own identity, capabilities, and workspace, cached after the first call.</summary>
    public async Task<AgentIdentity> IdentityAsync(bool refresh = false, CancellationToken cancellationToken = default)
    {
        var cached = _identity;
        if (cached is not null && !refresh)
        {
            return cached;
        }
        var fresh = await Client.Agents.MeAsync(cancellationToken).ConfigureAwait(false);
        _identity = fresh;
        return fresh;
    }

    /// <summary>The agent's UserInfo claims (capabilities, budget policy), cached after the first call.</summary>
    public async Task<UserInfo> InfoAsync(bool refresh = false, CancellationToken cancellationToken = default)
    {
        var cached = _info;
        if (cached is not null && !refresh)
        {
            return cached;
        }
        var fresh = await Client.Agents.InfoAsync(cancellationToken).ConfigureAwait(false);
        _info = fresh;
        return fresh;
    }

    /// <summary>
    /// Report the model tokens and cost that the agent just used, for example the usage that the
    /// model provider returned. LumoAuth does not see model calls, so token and cost limits count
    /// only reported usage. The budget in the result also replaces the cached one, so
    /// <see cref="CheckBudgetAsync"/> reflects the report without another request.
    /// <code>
    /// await agent.ReportUsageAsync(response.Usage.TotalTokens, 0.0042);
    /// await agent.CheckBudgetAsync();   // LumoAuthBudgetExceededException once the budget is spent
    /// </code>
    /// </summary>
    public async Task<UsageReportResult> ReportUsageAsync(long tokens, double costUsd = 0, CancellationToken cancellationToken = default)
    {
        var result = await Client.Agents.ReportUsageAsync(tokens, costUsd, cancellationToken).ConfigureAwait(false);
        var cached = _info;
        if (cached is not null)
        {
            _info = cached with { BudgetPolicy = result.Budget };
        }
        return result;
    }

    /// <summary>The agent's capability slugs.</summary>
    public async Task<IReadOnlyList<string>> CapabilitiesAsync(CancellationToken cancellationToken = default)
        => (await InfoAsync(false, cancellationToken).ConfigureAwait(false)).Capabilities;

    /// <summary>
    /// Whether the agent holds a capability. Names match as on the server: <c>"Web:Search"</c>
    /// matches the held <c>web:search</c>, and a held <c>web:*</c> covers it (see
    /// <see cref="AgentCapability.Covers"/>). This checks only the agent's registered capabilities;
    /// the Ask API also applies your policies and the token's scope.
    /// </summary>
    public async Task<bool> HasCapabilityAsync(string capability, CancellationToken cancellationToken = default)
        => AgentCapability.AnyCovers(await CapabilitiesAsync(cancellationToken).ConfigureAwait(false), capability);

    /// <summary>
    /// The guard for a capability-gated method: returns normally when the agent holds the
    /// capability and throws <see cref="LumoAuthPermissionDeniedException"/> (with status 0, since no
    /// request was made) when it does not.
    /// </summary>
    public async Task RequireCapabilityAsync(string capability, CancellationToken cancellationToken = default)
    {
        if (!await HasCapabilityAsync(capability, cancellationToken).ConfigureAwait(false))
        {
            throw LumoAuthPermissionDeniedException.Local(
                $"agent lacks the required capability {capability} - update the agent registration to include it");
        }
    }

    /// <summary>The agent's budget policy; <see cref="AgentBudget.None"/> when there is none.</summary>
    public async Task<AgentBudget> BudgetAsync(CancellationToken cancellationToken = default)
        => (await InfoAsync(false, cancellationToken).ConfigureAwait(false)).BudgetPolicy ?? AgentBudget.None;

    /// <summary>
    /// Throws <see cref="LumoAuthBudgetExceededException"/> when the agent's daily token budget is
    /// spent. Budget state is cached with the rest of the agent info; call <c>InfoAsync(refresh: true)</c>
    /// first for a live reading.
    /// </summary>
    public async Task CheckBudgetAsync(CancellationToken cancellationToken = default)
    {
        var budget = await BudgetAsync(cancellationToken).ConfigureAwait(false);
        if (budget.Exhausted)
        {
            throw new LumoAuthBudgetExceededException(budget);
        }
    }

    /// <summary>Creates or updates this agent's record in the organization directory, using its own client ID when the request has none.</summary>
    public Task<AgentRegistration> RegisterAsync(RegisterAgentRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        var effective = string.IsNullOrWhiteSpace(request.ClientId) ? request with { ClientId = ClientId } : request;
        return Client.Agents.RegisterAsync(effective, cancellationToken);
    }

    /// <summary>
    /// Exchanges the agent's token for one bound to a secured MCP server. <paramref name="serverId"/> is
    /// the MCP server's registered Resource URI (its RFC 8707 resource identifier), for example
    /// <c>https://mcp.example.com/mcp</c>. The token names exactly this one server. It works only at
    /// that MCP server, and LumoAuth's own API rejects it. With a <see cref="LumoAgentOptions.Dpop"/> signer the
    /// token is DPoP-bound, as a server with "Require DPoP" needs. To call an MCP server with the official MCP SDK,
    /// use <see cref="Mcp.McpAuthHandler"/>, which also renews the token.
    /// </summary>
    public Task<string> McpTokenAsync(string serverId, CancellationToken cancellationToken = default)
        => Client.Mcp.TokenAsync(serverId, null, cancellationToken);

    /// <summary>
    /// Asks whether this agent may run one tool on a registered MCP server. A deny returns a result
    /// with <c>Allowed</c> set to false and does not throw. See <see cref="AgentsResource.AuthorizeMcpToolAsync(string, string, CancellationToken)"/>.
    /// </summary>
    public Task<AgentMcpToolDecision> AuthorizeMcpToolAsync(string serverId, string tool, CancellationToken cancellationToken = default)
        => Client.Agents.AuthorizeMcpToolAsync(serverId, tool, cancellationToken);

    /// <summary><see cref="AuthorizeMcpToolAsync(string, string, CancellationToken)"/> with per-call options (<c>traceparent</c>).</summary>
    public Task<AgentMcpToolDecision> AuthorizeMcpToolAsync(string serverId, string tool, AgentCallOptions? options, CancellationToken cancellationToken = default)
        => Client.Agents.AuthorizeMcpToolAsync(serverId, tool, options, cancellationToken);

    // ── Workload Authorization Grant ──────────────────────────────────

    /// <summary>
    /// Asks LumoAuth for a grant that names this agent at another authorization server (a Workload Authorization
    /// Grant, draft-carleton-workload-authz-grant-02). The organization lists that server in the portal under
    /// Agents › Agent platforms and names the agents that get a grant for it. Present the grant at the server's token
    /// endpoint to get an access token there:
    /// <code>
    /// WorkloadGrant grant = await agent.RequestWorkloadGrantAsync("https://auth.tickets.example");
    /// TokenResponse token = await agent.RedeemWorkloadGrantAsync(
    ///     grant, "https://tickets.example/mcp", tokenEndpoint: "https://auth.tickets.example/oauth/token");
    /// </code>
    /// <para>The agent signs in first when it holds no token. Use the agent's normal token: LumoAuth refuses a
    /// scope-narrowed agent token here (<see cref="AuthenticateAsync"/> with scopes, or
    /// <see cref="LumoAgentOptions.Scopes"/>). When the agent's token is DPoP-bound, the request carries a proof of
    /// its key.</para>
    /// <para>A grant is valid for a few minutes and works once. The agent keeps none: request one each time a token
    /// is needed.</para>
    /// </summary>
    /// <param name="audience">The issuer identifier of the other authorization server, exactly as it is listed. A trailing slash counts.</param>
    /// <param name="scopes">Some of the scopes that are listed for that server. Without them the grant carries all of them.</param>
    /// <param name="cancellationToken">Cancels the request.</param>
    /// <exception cref="LumoAuthValidationException">an empty audience (no request is sent), or an answer that is not a grant</exception>
    /// <exception cref="LumoAuthApiException">
    /// LumoAuth refused: <c>invalid_target</c> (the server is not listed, or the agent is not named for it),
    /// <c>invalid_scope</c>, <c>invalid_grant</c> or <c>budget_exceeded</c>; or the agent could not sign in
    /// </exception>
    public async Task<WorkloadGrant> RequestWorkloadGrantAsync(string audience, IEnumerable<string>? scopes = null, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(audience))
        {
            throw new LumoAuthValidationException("audience is required: the issuer identifier of the authorization server");
        }
        var token = await GetAccessTokenAsync(cancellationToken).ConfigureAwait(false);
        // A DPoP-bound agent token is accepted only with a proof of its key. A token that LumoAuth did not bind needs none.
        var bound = Dpop is not null && string.Equals(_tokenType, Jose.DpopProofSigner.Scheme, StringComparison.OrdinalIgnoreCase);
        return await Client.Auth.RequestWorkloadGrantCoreAsync(token, audience, scopes, null, bound, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Presents a grant at a token endpoint and gets an access token for <paramref name="resource"/>. The same call as
    /// <see cref="AuthResource.RedeemWorkloadGrantAsync(string, string, IEnumerable{string}?, string?, CancellationToken)"/>:
    /// the grant is the only credential, and the agent's own token is not sent. An agent with a
    /// <see cref="LumoAgentOptions.Dpop"/> signer sends a DPoP proof, so the issued token is bound to the agent's key
    /// when the authorization server supports DPoP: check <see cref="TokenResponse.TokenType"/>, and when it is
    /// <c>DPoP</c>, send the token with the DPoP scheme and a proof from <c>agent.Dpop.CreateProof(method, url, accessToken)</c>.
    /// The answer never holds a refresh token.
    /// </summary>
    /// <param name="assertion">The grant.</param>
    /// <param name="resource">The one API or MCP server that the token is for (RFC 8707).</param>
    /// <param name="scopes">Narrows what the authorization server would give.</param>
    /// <param name="tokenEndpoint">
    /// The token endpoint of the authorization server that the grant is for (absolute <c>https</c>). Without it, the
    /// token endpoint of this agent's own organization.
    /// </param>
    /// <param name="cancellationToken">Cancels the request.</param>
    /// <exception cref="LumoAuthValidationException">an empty grant or resource, or a token endpoint that is not an acceptable URL; no request is sent</exception>
    /// <exception cref="LumoAuthApiException">the authorization server refused the grant</exception>
    public Task<TokenResponse> RedeemWorkloadGrantAsync(string assertion, string resource, IEnumerable<string>? scopes = null, string? tokenEndpoint = null, CancellationToken cancellationToken = default)
        => Client.Auth.RedeemWorkloadGrantAsync(assertion, resource, scopes, tokenEndpoint, cancellationToken);

    /// <summary>
    /// <see cref="RedeemWorkloadGrantAsync(string, string, IEnumerable{string}?, string?, CancellationToken)"/> with the
    /// <see cref="WorkloadGrant"/> that <see cref="RequestWorkloadGrantAsync"/> returned.
    /// </summary>
    public Task<TokenResponse> RedeemWorkloadGrantAsync(WorkloadGrant grant, string resource, IEnumerable<string>? scopes = null, string? tokenEndpoint = null, CancellationToken cancellationToken = default)
        => Client.Auth.RedeemWorkloadGrantAsync(grant, resource, scopes, tokenEndpoint, cancellationToken);

    // ── Generic requests ──────────────────────────────────────────────

    /// <summary>Sends an authenticated request to any endpoint. See <see cref="LumoAuthClient.RequestAsync{T}"/>.</summary>
    public Task<T?> RequestAsync<T>(string method, string path, object? body = null, CancellationToken cancellationToken = default) where T : class
        => Client.RequestAsync<T>(method, path, body, cancellationToken);

    public Task<JsonElement?> RequestJsonAsync(string method, string path, object? body = null, CancellationToken cancellationToken = default)
        => Client.RequestJsonAsync(method, path, body, cancellationToken);

    public Task<HttpResponseMessage> RequestRawAsync(string method, string path, object? body = null, CancellationToken cancellationToken = default)
        => Client.RequestRawAsync(method, path, body, cancellationToken);

    public void Dispose()
    {
        Client.Dispose();
        _refreshLock.Dispose();
        if (_ownsSigner)
        {
            _signer?.Dispose();
        }
    }
}

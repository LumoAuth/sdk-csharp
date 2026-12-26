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
/// var agent = LumoAgent.FromEnvironment(); // the stored enrollment, or LUMOAUTH_AGENT_CLIENT_ID with LUMOAUTH_AGENT_CLIENT_SECRET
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
public sealed partial class LumoAgent : IConfidentialClient, IDisposable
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
    private readonly Jose.DpopProofSigner? _ownedDpop;
    private readonly string? _missingCredential;
    private readonly string? _apiKey;

    /// <summary>
    /// An agent from explicit options; unset members fall back to environment variables. No network call is made until the first request.
    /// <para>An agent with no client secret, no private key and no API key loads the enrollment that
    /// <see cref="EnrollAsync"/> stored on this machine for its region, organization and profile. When there is none, the
    /// first call that needs a token throws <see cref="LumoAuthConfigException"/>.</para>
    /// </summary>
    /// <exception cref="LumoAuthConfigException">Two credential methods are configured, a credential has no client ID, or the stored enrollment cannot be used.</exception>
    public LumoAgent(LumoAgentOptions options) : this(options, null)
    {
    }

    /// <summary>An agent for one stored enrollment, whatever credential the environment names.</summary>
    internal LumoAgent(LumoAgentOptions options, StoredEnrollment? enrollment)
    {
        ArgumentNullException.ThrowIfNull(options);
        var customDomain = Internal.CustomDomain.Normalize(LumoAuthOptions.FirstNonBlank(options.CustomDomain, LumoAuthOptions.Env(LumoAuthOptions.EnvCustomDomain)));
        var baseUrl = LumoAuthOptions.FirstNonBlank(options.BaseUrl, LumoAuthOptions.Env(LumoAuthOptions.EnvBaseUrl));
        var orgId = LumoAuthOptions.FirstNonBlank(options.OrgId, LumoAuthOptions.Env(LumoAuthOptions.EnvOrgId));
        var clientId = LumoAuthOptions.FirstNonBlank(options.ClientId, LumoAuthOptions.Env(LumoAgentOptions.EnvClientId));
        string? clientSecret = null;
        string? apiKey = null;
        // A credential that is given and empty is an error. A fallback to the environment or to a stored enrollment
        // would run the agent as another identity.
        foreach (var (value, name) in new[] { (options.ClientSecret, nameof(options.ClientSecret)), (options.PrivateKey, nameof(options.PrivateKey)), (options.ApiKey, nameof(options.ApiKey)) })
        {
            if (value is not null && string.IsNullOrWhiteSpace(value))
            {
                throw new LumoAuthConfigException($"{name} is set and empty. Give it a value, or leave it out (null)");
            }
        }
        var dpop = options.Dpop;
        if (enrollment is null)
        {
            _signer = options.ClientAssertionSigner;
            // An option always wins over the environment: a key in the environment is not read next to a secret or an
            // API key that the options name.
            var namesAnother = !string.IsNullOrWhiteSpace(options.ClientSecret) || !string.IsNullOrWhiteSpace(options.ApiKey);
            if (_signer is null && LumoAuthOptions.FirstNonBlank(options.PrivateKey, namesAnother ? null : LumoAuthOptions.Env(LumoAgentOptions.EnvPrivateKey)) is { } pem)
            {
                _signer = Jose.ClientAssertionSigner.FromPem(pem, LumoAuthOptions.FirstNonBlank(options.KeyId, LumoAuthOptions.Env(LumoAgentOptions.EnvKeyId)));
                _ownsSigner = true;
            }
            // An agent has one method. A secret or an API key that is left in the environment must not become a second one.
            clientSecret = _signer is not null
                ? LumoAuthOptions.FirstNonBlank(options.ClientSecret)
                : LumoAuthOptions.FirstNonBlank(options.ClientSecret, options.ApiKey is null ? LumoAuthOptions.Env(LumoAgentOptions.EnvClientSecret) : null);
            apiKey = LumoAuthOptions.FirstNonBlank(options.ApiKey)
                     ?? (_signer is null && clientSecret is null ? LumoAuthOptions.Env(LumoAgentOptions.EnvApiKey) : null);
            var methods = (clientSecret is null ? 0 : 1) + (_signer is null ? 0 : 1) + (apiKey is null ? 0 : 1);
            if (methods > 1)
            {
                throw new LumoAuthConfigException("pass one of ClientSecret, PrivateKey and ApiKey: an agent authenticates with one method");
            }
            // The value is in neither message: a key of another kind is a secret too.
            // The form is ^agk_[\x21-\x7e]+$: the prefix, then one or more printable ASCII characters and no space.
            if (apiKey is not null && !(apiKey.StartsWith(ApiKeyPrefix, StringComparison.Ordinal) && apiKey.Length > ApiKeyPrefix.Length && apiKey.All(c => c is >= '\x21' and <= '\x7e')))
            {
                throw new LumoAuthConfigException(
                    "ApiKey (LUMOAUTH_AGENT_API_KEY) must be an agent API key, which starts with agk_ and holds printable ASCII characters without a space. "
                    + "An organization API key (lmk_) belongs in LumoAuthClient, as LumoAuthOptions.ApiKey");
            }
            if (apiKey is not null && dpop is not null)
            {
                throw new LumoAuthConfigException(
                    "an agent with an API key cannot use DPoP: the key is the credential of every request, and no proof goes with it. "
                    + "Remove Dpop, or give the agent a private key or an enrollment");
            }
            if (methods == 0)
            {
                enrollment = customDomain is null && orgId is null
                    ? AgentEnrollmentStore.FindOnly(options.Profile, options.Home)
                    : AgentEnrollmentStore.Load(baseUrl, orgId, customDomain, options.Profile, options.Home);
                if (enrollment is null)
                {
                    var where = customDomain is null && orgId is null
                        ? Path.Combine(AgentEnrollmentStore.HomeDirectory(options.Home), "agents")
                        : AgentEnrollmentStore.PathsFor(baseUrl, orgId, customDomain, options.Profile, options.Home).Json;
                    _missingCredential =
                        "this agent has no credential. The SDK looked for a client secret (ClientSecret or LUMOAUTH_AGENT_CLIENT_SECRET), "
                        + "a private key (PrivateKey or LUMOAUTH_AGENT_PRIVATE_KEY), an API key (ApiKey or LUMOAUTH_AGENT_API_KEY) "
                        + $"and a stored enrollment ({where}). Enroll the agent once with LumoAgent.EnrollAsync, or set one of these values";
                }
            }
            else if (clientId is null && apiKey is null)
            {
                throw new LumoAuthConfigException(
                    "the agent's client ID is required with a client secret or a private key: set LUMOAUTH_AGENT_CLIENT_ID or pass ClientId in the options");
            }
        }
        if (enrollment is not null)
        {
            if (clientId is not null && clientId != enrollment.AgentId && clientId != enrollment.ClientId)
            {
                throw new LumoAuthConfigException(
                    $"the configured client ID is not the agent of the stored enrollment {enrollment.Path}. Remove LUMOAUTH_AGENT_CLIENT_ID, or name the profile of that agent with LUMOAUTH_AGENT_PROFILE");
            }
            _signer = new Jose.ClientAssertionSigner(AgentEnrollmentStore.LoadKey(enrollment));
            _ownsSigner = true;
            clientId = enrollment.AgentId;
            _assertionAudience = enrollment.Issuer;
            if (customDomain is null && orgId is null)
            {
                customDomain = Internal.CustomDomain.Normalize(enrollment.CustomDomain);
                baseUrl = enrollment.BaseUrl;
                orgId = enrollment.OrgId;
            }
            if (dpop is null)
            {
                // LumoAuth issues DPoP-bound tokens only to an enrolled agent. The proof key lives in memory for this process.
                _ownedDpop = Jose.DpopProofSigner.Generate();
                dpop = _ownedDpop;
            }
            Enrollment = enrollment;
        }
        if (apiKey is not null)
        {
            // The key is the credential: no token is requested, and a key is not bound to a proof key.
            _tokenType = "Bearer";
        }
        _apiKey = apiKey;
        ReportsUsage = options.ReportUsage ?? LumoAuthEnvironment.IsOn(LumoAuthEnvironment.ReportUsage);
        CustomDomain = customDomain;
        BaseUrl = customDomain ?? (baseUrl ?? LumoAuthOptions.DefaultBaseUrl).TrimEnd('/');
        OrgId = orgId;
        ClientId = clientId ?? "";
        ClientSecret = clientSecret ?? "";
        _assertionAudience ??= LumoAuthOptions.FirstNonBlank(options.Issuer);
        RedirectUri = options.RedirectUri;
        _scopes = options.Scopes?.ToArray() ?? Array.Empty<string>();
        Client = new LumoAuthClient(new LumoAuthOptions
        {
            BaseUrl = BaseUrl,
            OrgId = OrgId,
            CustomDomain = CustomDomain,
            // An API-key agent has no token. Its key lives in the transport, which sends it to LumoAuth and returns it to no caller.
            TokenProvider = apiKey is null ? ct => GetAccessTokenAsync(ct)! : null,
            AgentApiKey = apiKey,
            IgnoreEnvironmentApiKey = true,
            Timeout = options.Timeout,
            HttpClient = options.HttpClient,
            SkipCertValidation = options.SkipCertValidation,
            UserAgent = options.UserAgent,
            Dpop = dpop,
            BearerTokenType = () => _tokenType,
            TraceparentProvider = options.TraceparentProvider,
        });
        Dpop = dpop;
    }

    /// <summary>An agent with explicit credentials.</summary>
    public LumoAgent(string clientId, string clientSecret, string? orgId = null, string? baseUrl = null)
        : this(new LumoAgentOptions { ClientId = clientId, ClientSecret = Internal.SafeValues.Required(clientSecret, nameof(clientSecret)), OrgId = orgId, BaseUrl = baseUrl })
    {
    }

    /// <summary>
    /// An agent configured from environment variables alone. Without a credential in the environment it loads the
    /// enrollment that <see cref="EnrollAsync"/> stored on this machine.
    /// </summary>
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
    /// <exception cref="LumoAuthConfigException">The agent has no credential and no stored enrollment.</exception>
    private ClientAuthentication Authentication()
    {
        if (_missingCredential is not null)
        {
            throw new LumoAuthConfigException(_missingCredential);
        }
        if (_apiKey is not null)
        {
            // An API-key agent names itself with its key where a token request needs a client.
            return ClientAuthentication.AgentApiKey(_apiKey);
        }
        return _signer is not null ? ClientAuthentication.PrivateKeyJwt(ClientId, _signer, _assertionAudience) : ClientAuthentication.SecretPost(ClientId, ClientSecret);
    }

    /// <summary>
    /// Refuses a call that needs the agent's OAuth access token or its client authentication when the agent has an
    /// API key. The key is the credential of LumoAuth's own API: it is never sent as a subject token or an actor
    /// token, and never to another server.
    /// </summary>
    internal void RequireOAuthCredential(string call)
    {
        if (_apiKey is not null)
        {
            throw new LumoAuthConfigException(
                $"{call} needs an access token of the agent, and this agent has an API key and no access token. The key is never used in the place of a token: "
                + "it is not a subject token or an actor token, it goes to no other server, and no call returns it. "
                + "These calls work with the key: AskAsync, IsAllowedAsync, CapabilitiesAsync, BudgetAsync, Approvals, ReportToolCallsAsync, ReportUsageAsync, "
                + "the JIT task and request calls, Jit.RedeemAsync with a grant ID, the user authorization calls, and RequestAsync for LumoAuth's own API. "
                + "For this call, give the agent a private key or an enrollment (LumoAgent.EnrollAsync)");
        }
    }

    /// <summary>The first characters of every agent API key.</summary>
    internal const string ApiKeyPrefix = Internal.HttpTransport.AgentApiKeyPrefix;

    /// <summary>The key of an API-key agent, for a client that the SDK itself builds for this agent (<see cref="JitContext"/>). Never public.</summary>
    internal string? OwnApiKey => _apiKey;

    /// <summary>
    /// Exchanges the token of an incoming request for a transaction token, as
    /// <see cref="AuthResource.RequestTransactionTokenAsync"/> does. The agent authenticates as itself.
    /// </summary>
    /// <exception cref="LumoAuthConfigException">The agent has an API key, or no credential.</exception>
    public Task<TransactionToken> RequestTransactionTokenAsync(string subjectToken, string? purpose = null, IEnumerable<string>? scopes = null, string? subjectTokenType = null, CancellationToken cancellationToken = default)
    {
        RequireOAuthCredential("RequestTransactionTokenAsync");
        return Client.Auth.RequestTransactionTokenAsync(subjectToken, purpose, scopes, subjectTokenType, Authentication(), cancellationToken);
    }

    /// <summary>The stored enrollment that this agent loaded, or null for an agent with another credential. It holds no secret.</summary>
    public StoredEnrollment? Enrollment { get; }

    /// <summary>
    /// Whether the agent authenticates with an agent API key (<c>agk_…</c>). The agent sends the key only to LumoAuth,
    /// and no error, log line or debug form holds it.
    /// </summary>
    public bool UsesApiKey => _apiKey is not null;

    // ── Authentication ────────────────────────────────────────────────

    /// <summary>
    /// Checks that the agent can call LumoAuth, and throws when it cannot. Call it once at start-up. An agent with a
    /// secret, a private key or an enrollment signs in, unless it already holds a token. An agent with an API key has
    /// no token to get: the call checks the configuration and makes no request. The call returns no credential.
    /// </summary>
    /// <exception cref="LumoAuthConfigException">The agent has no credential and no stored enrollment.</exception>
    /// <exception cref="LumoAuthApiException">LumoAuth refused the agent's sign-in.</exception>
    public async Task EnsureAuthenticatedAsync(CancellationToken cancellationToken = default)
    {
        if (_missingCredential is not null)
        {
            throw new LumoAuthConfigException(_missingCredential);
        }
        if (_apiKey is null)
        {
            await GetAccessTokenAsync(cancellationToken).ConfigureAwait(false);
        }
    }

    /// <summary>
    /// Performs the client-credentials grant, caches the token and returns it. Every API call signs in on
    /// demand, so call it directly only to request non-default scopes. To check the agent at start-up, call
    /// <see cref="EnsureAuthenticatedAsync"/>, which also works for an agent with an API key.
    /// </summary>
    /// <exception cref="LumoAuthConfigException">
    /// The agent has an API key, so it has no access token, and the SDK returns the key to no caller. Or the agent has
    /// no credential.
    /// </exception>
    public async Task<string> AuthenticateAsync(IEnumerable<string>? requestedScopes = null, CancellationToken cancellationToken = default)
    {
        RequireOAuthCredential("AuthenticateAsync");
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
    /// a minute of expiry. Concurrent callers collapse onto a single token request.
    /// </summary>
    /// <exception cref="LumoAuthConfigException">
    /// The agent has an API key. A key is not an access token, and the SDK never hands it out for a use outside
    /// LumoAuth's own API.
    /// </exception>
    public async ValueTask<string> GetAccessTokenAsync(CancellationToken cancellationToken = default)
    {
        RequireOAuthCredential("GetAccessTokenAsync");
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
    /// <exception cref="LumoAuthConfigException">The agent has an API key: an MCP token is exchanged for an access token of the agent.</exception>
    public Task<string> McpTokenAsync(string serverId, CancellationToken cancellationToken = default)
    {
        RequireOAuthCredential("McpTokenAsync");
        return Client.Mcp.TokenAsync(serverId, null, cancellationToken);
    }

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
        RequireOAuthCredential("RequestWorkloadGrantAsync");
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

    /// <summary>
    /// Tells LumoAuth which tool calls the agent made and how each was decided, and returns the number that LumoAuth
    /// recorded. See <see cref="AgentsResource.ReportToolCallsAsync"/>. A receipt never holds arguments or results.
    /// </summary>
    public Task<int> ReportToolCallsAsync(IEnumerable<ToolCallReceipt> receipts, CancellationToken cancellationToken = default)
        => Client.Agents.ReportToolCallsAsync(receipts, cancellationToken);

    // ── Generic requests ──────────────────────────────────────────────

    /// <summary>Sends an authenticated request to any endpoint. See <see cref="LumoAuthClient.RequestAsync{T}"/>.</summary>
    public Task<T?> RequestAsync<T>(string method, string path, object? body = null, CancellationToken cancellationToken = default) where T : class
        => Client.RequestAsync<T>(method, path, body, cancellationToken);

    public Task<JsonElement?> RequestJsonAsync(string method, string path, object? body = null, CancellationToken cancellationToken = default)
        => Client.RequestJsonAsync(method, path, body, cancellationToken);

    public Task<HttpResponseMessage> RequestRawAsync(string method, string path, object? body = null, CancellationToken cancellationToken = default)
        => Client.RequestRawAsync(method, path, body, cancellationToken);

    /// <summary>
    /// Releases the agent. With usage tracking on, the pending usage is reported first, and the call waits at most
    /// ten seconds for it. Prefer <c>await using</c> (<see cref="DisposeAsync"/>) in async code.
    /// </summary>
    public void Dispose()
    {
        if (ReportsUsage && !_disposed && (PendingUsageTokens > 0 || _pendingCostUsd > 0))
        {
            try
            {
                Task.Run(() => ReportPendingAsync(quietly: true, CancellationToken.None)).Wait(TimeSpan.FromSeconds(10));
            }
            catch (AggregateException)
            {
                // Usage reporting never stops the agent's work, and it does not stop its end either.
            }
        }
        DisposeCore();
    }

    private bool _disposed;

    private void DisposeCore()
    {
        if (_disposed)
        {
            return;
        }
        _disposed = true;
        Client.Dispose();
        _refreshLock.Dispose();
        if (_ownsSigner)
        {
            _signer?.Dispose();
        }
        _ownedDpop?.Dispose();
    }
}

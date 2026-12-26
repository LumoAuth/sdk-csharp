using System.Text.Json;
using LumoAuth.Errors;
using LumoAuth.Internal;
using LumoAuth.Resources;

namespace LumoAuth;

/// <summary>
/// The general-purpose LumoAuth API client.
/// <para>Curated resource namespaces cover the common surface, the ones an application actually
/// reaches for. Everything else (admin CRUD, SCIM, audit logs) is available through the
/// <see cref="RequestAsync{T}"/> escape hatch or the generated OpenAPI client
/// (<c>LumoAuth.ApiClient</c>), which <see cref="ApiClientConfigAsync"/> configures for you.</para>
/// <code>
/// var lumo = new LumoAuthClient(new LumoAuthOptions { OrgId = "acme-corp", ApiKey = apiKey });
///
/// bool ok = await lumo.Permissions.CheckAsync("document.edit", CheckOptions.ForUser(userId));
/// AbacDecision decision = await lumo.Abac.CheckAsync(new AbacCheck("document", "read", "doc-123"));
/// </code>
/// The connection options fall back to environment variables (<c>LUMOAUTH_URL</c>, <c>LUMOAUTH_ORG_ID</c>,
/// <c>LUMOAUTH_API_KEY</c>, <c>LUMOAUTH_CUSTOM_DOMAIN</c>), so <see cref="FromEnvironment"/> is enough in a configured environment.
/// <para>A <c>LumoAuthClient</c> is immutable and safe for concurrent use. Build one per credential
/// and share it (register it as a singleton).</para>
/// </summary>
public sealed class LumoAuthClient : IDisposable
{
    /// <summary>The LumoAuth cloud instance, used when neither the options nor <c>LUMOAUTH_URL</c> supply one.</summary>
    public const string DefaultBaseUrl = LumoAuthOptions.DefaultBaseUrl;

    private readonly HttpTransport _http;
    private readonly string? _clientId;
    private readonly string? _clientSecret;

    /// <summary>A client from explicit options; unset members fall back to <c>LUMOAUTH_*</c> environment variables.</summary>
    /// <exception cref="LumoAuthConfigException">no credential is configured and <see cref="LumoAuthOptions.CredentialOptional"/> is false</exception>
    public LumoAuthClient(LumoAuthOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        var config = options.ToTransportConfig();
        var hasClientCredentials = !string.IsNullOrWhiteSpace(options.ClientId) && !string.IsNullOrWhiteSpace(options.ClientSecret);
        if (!options.CredentialOptional && config.ApiKey is null && config.TokenProvider is null && config.AgentApiKey is null && !hasClientCredentials)
        {
            throw new LumoAuthConfigException(
                "a credential is required: set ApiKey (or LUMOAUTH_API_KEY), AccessToken, TokenProvider, ClientId with ClientSecret, or CredentialOptional");
        }
        _clientId = LumoAuthOptions.FirstNonBlank(options.ClientId, LumoAuthOptions.Env(LumoAuthOptions.EnvClientId));
        _clientSecret = LumoAuthOptions.FirstNonBlank(options.ClientSecret, LumoAuthOptions.Env(LumoAuthOptions.EnvClientSecret));
        _http = new HttpTransport(config);
        Auth = new AuthResource(_http, _clientId, _clientSecret);
        Permissions = new PermissionsResource(_http);
        Zanzibar = new ZanzibarResource(_http);
        Abac = new AbacResource(_http);
        Agents = new AgentsResource(_http, Auth);
        Delegation = new DelegationResource(Auth);
        Jit = new JitResource(_http);
        Approvals = new ApprovalsResource(_http);
        Mcp = new McpResource(_http, Auth);
        Poppy = new PoppyResource(_http, _clientId, _clientSecret);
    }

    /// <summary>A client credentialed with an API key, the common backend case.</summary>
    public LumoAuthClient(string apiKey, string? orgId = null, string? baseUrl = null)
        : this(new LumoAuthOptions { ApiKey = SafeValues.Required(apiKey, nameof(apiKey)), OrgId = orgId, BaseUrl = baseUrl })
    {
    }

    /// <summary>A client configured entirely from <c>LUMOAUTH_*</c> environment variables.</summary>
    public static LumoAuthClient FromEnvironment() => new(new LumoAuthOptions());

    // ── Namespaces ────────────────────────────────────────────────────

    /// <summary>
    /// OAuth 2.1 and OpenID Connect: authorization URLs (also pushed and signed requests), code exchange, refresh, client
    /// credentials, token exchange, device authorization, CIBA, introspection, revocation, client registration, JARM, UserInfo.
    /// </summary>
    public AuthResource Auth { get; }

    /// <summary>RBAC checks for the authenticated principal.</summary>
    public PermissionsResource Permissions { get; }

    /// <summary>Relationship-based (ReBAC) checks.</summary>
    public ZanzibarResource Zanzibar { get; }

    /// <summary>Attribute-based policy evaluation and attribute management.</summary>
    public AbacResource Abac { get; }

    /// <summary>Agent identity: ask, self-inspection, registration.</summary>
    public AgentsResource Agents { get; }

    /// <summary>RFC 8693 token exchange (Chain of Agency).</summary>
    public DelegationResource Delegation { get; }

    /// <summary>Just-in-Time permissions: ephemeral tasks and scoped tokens.</summary>
    public JitResource Jit { get; }

    /// <summary>Push approvals for agent actions.</summary>
    public ApprovalsResource Approvals { get; }

    /// <summary>Audience-scoped tokens for secured MCP servers.</summary>
    public McpResource Mcp { get; }

    /// <summary>Personal Agent Protocol: verifies the requests that personal agents send to your API, and looks up or ends their Sessions.</summary>
    public PoppyResource Poppy { get; }

    // ── Configuration ─────────────────────────────────────────────────

    /// <summary>Where requests go, without a trailing slash: the custom domain when one is set, otherwise the instance URL.</summary>
    public string BaseUrl => _http.BaseUrl;

    /// <summary>The organization's custom domain as <c>https://host[:port]</c>, or null when none is set.</summary>
    public string? CustomDomain => _http.CustomDomain;

    /// <summary>
    /// The organization's OAuth and OpenID Connect issuer, the <c>iss</c> of those tokens: the bare
    /// custom domain when one is set, otherwise <c>{BaseUrl}/orgs/{OrgId}/api/v1</c>. The AAuth
    /// issuer is not this value on a custom domain: see <see cref="AAuth.AAuthClient.GetIssuerAsync"/>.
    /// </summary>
    /// <exception cref="LumoAuthConfigException">no custom domain and no org ID are configured</exception>
    public string Issuer => _http.Issuer;

    /// <summary>The configured organization slug, when there is one.</summary>
    public string? OrgId => _http.OrgId;

    /// <summary>The transport behind every namespace. Internal; exposed for framework integrations.</summary>
    public HttpTransport Transport => _http;

    // ── Escape hatches ────────────────────────────────────────────────

    /// <summary>
    /// Sends an authenticated request to any LumoAuth endpoint and decodes the JSON response into
    /// <typeparamref name="T"/>. The path is joined to the base URL; an absolute URL is used as-is.
    /// On a custom domain, give the path without <c>/orgs/{orgId}</c>, or build it with
    /// <see cref="OrgPath"/>. A path that starts with the segment of this client's own organization
    /// loses that segment when the org ID is configured.
    /// Non-2xx responses become the typed exceptions in <see cref="LumoAuth.Errors"/>.
    /// <code>
    /// var page = await lumo.RequestAsync&lt;UsersPage&gt;("GET", lumo.OrgPath("/admin/users?page=2"));
    /// </code>
    /// </summary>
    public Task<T?> RequestAsync<T>(string method, string path, object? body = null, CancellationToken cancellationToken = default) where T : class
    {
        return _http.SendAsync<T>(method, path, body is null ? ApiRequest.Empty() : ApiRequest.Json(body), cancellationToken);
    }

    /// <summary><see cref="RequestAsync{T}"/> returning the decoded JSON element, or null for an empty body.</summary>
    public Task<JsonElement?> RequestJsonAsync(string method, string path, object? body = null, CancellationToken cancellationToken = default)
    {
        return _http.SendElementAsync(method, path, body is null ? ApiRequest.Empty() : ApiRequest.Json(body), cancellationToken);
    }

    /// <summary>
    /// <see cref="RequestAsync{T}"/> without response handling: the caller gets the full response and
    /// disposes it. Transport failures are still wrapped; HTTP statuses are left untouched.
    /// </summary>
    public Task<HttpResponseMessage> RequestRawAsync(string method, string path, object? body = null, CancellationToken cancellationToken = default)
    {
        return _http.SendRawAsync(method, path, body is null ? ApiRequest.Empty() : ApiRequest.Json(body), cancellationToken);
    }

    /// <summary>
    /// Prefixes a path with this client's org-scoped API base, so callers building requests by hand
    /// do not hardcode the layout: <c>lumo.OrgPath("/admin/users")</c> is <c>/orgs/acme-corp/api/v1/admin/users</c>
    /// on the platform host and <c>/api/v1/admin/users</c> on a custom domain.
    /// </summary>
    public string OrgPath(string path) => _http.OrgPath(path);

    /// <summary>
    /// What the generated OpenAPI client (the <c>LumoAuth.ApiClient</c> package) needs to talk to
    /// this instance: the base path and exactly one credential header. The generated client is not
    /// a dependency of this SDK, so configure it yourself:
    /// <code>
    /// var cfg = await lumo.ApiClientConfigAsync();
    /// var configuration = new LumoAuth.ApiClient.Client.Configuration { BasePath = cfg.BasePath };
    /// foreach (var (name, value) in cfg.DefaultHeaders) configuration.DefaultHeaders[name] = value;
    /// var agents = new LumoAuth.ApiClient.Api.AdminAgentsApi(cfg.HttpClient, configuration);
    /// </code>
    /// Pass <c>cfg.HttpClient</c>, as above. It follows no redirect and sends only to this instance, so the credential
    /// goes nowhere else. When you gave the SDK your own <see cref="System.Net.Http.HttpClient"/>, you get that one back.
    /// The call resolves the current bearer token, so refresh it per token lifetime when using
    /// short-lived agent tokens.
    /// <para>The generated client builds every path with <c>/orgs/{orgId}</c>, as the OpenAPI
    /// document gives it. A custom domain answers 404 on those paths, so use the generated client
    /// with the platform URL and the org ID, not with a custom domain.</para>
    /// </summary>
    public async Task<ApiClientConfig> ApiClientConfigAsync(CancellationToken cancellationToken = default)
    {
        if (_http.HasAgentApiKey)
        {
            // The headers of this answer leave the SDK. A key that does not expire is never handed out.
            throw new LumoAuthConfigException(
                "an agent with an API key has no access token for the generated API client. Call LumoAuth through the agent (RequestAsync, RequestJsonAsync), "
                + "or give the agent a private key or an enrollment");
        }
        var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var bearer = await _http.GetBearerTokenAsync(cancellationToken).ConfigureAwait(false);
        if (bearer is not null)
        {
            headers["Authorization"] = "Bearer " + bearer;
        }
        else if (_http.ApiKey is not null)
        {
            headers["X-API-Key"] = _http.ApiKey;
        }
        else
        {
            throw new LumoAuthConfigException("no credential available for the generated API client - configure ApiKey or a TokenProvider");
        }
        return new ApiClientConfig(_http.BaseUrl, headers, _http.GeneratedClientHttpClient);
    }

    /// <summary>
    /// Settings for the generated OpenAPI client.
    /// </summary>
    /// <param name="BasePath">the server URL, without a trailing slash</param>
    /// <param name="DefaultHeaders">exactly one credential header: X-API-Key or Authorization</param>
    /// <param name="HttpClient">the HTTP client to give to each API class</param>
    public sealed record ApiClientConfig(string BasePath, IReadOnlyDictionary<string, string> DefaultHeaders, HttpClient HttpClient)
    {
        /// <summary>The credential header shows by name only.</summary>
        private bool PrintMembers(System.Text.StringBuilder builder)
        {
            builder.Append("BasePath = ").Append(BasePath).Append(", DefaultHeaders = ").Append(Models.ModelHelpers.HeaderNames(DefaultHeaders));
            return true;
        }
    }

    /// <summary>
    /// A client with the same connection settings but a different credential: the way to run checks as a specific user.
    /// The new client has this token and no API key.
    /// </summary>
    /// <exception cref="LumoAuthValidationException">The token is null, empty or white space.</exception>
    public LumoAuthClient WithAccessToken(string accessToken) => WithAccessToken(accessToken, _http.Dpop);

    /// <summary>
    /// <see cref="WithAccessToken(string)"/> for a token bound to <paramref name="dpop"/>'s key: the client sends it with the
    /// DPoP scheme and a proof.
    /// </summary>
    public LumoAuthClient WithAccessToken(string accessToken, Jose.IDpopProofProvider? dpop)
    {
        return new LumoAuthClient(new LumoAuthOptions
        {
            BaseUrl = BaseUrl,
            OrgId = OrgId,
            CustomDomain = CustomDomain,
            AccessToken = SafeValues.Required(accessToken, nameof(accessToken)),
            IgnoreEnvironmentApiKey = true,
            ClientId = _clientId,
            ClientSecret = _clientSecret,
            HttpClient = _http.HttpClient,
            Timeout = _http.Timeout,
            Dpop = dpop,
        });
    }

    /// <summary>
    /// A client with the same connection settings and no credential, whose token calls carry proofs of <paramref name="dpop"/>
    /// (null: none). For the token-endpoint calls of a sign-in, which authenticate the application, never the client's
    /// credential. It shares this client's <see cref="System.Net.Http.HttpClient"/>.
    /// </summary>
    internal LumoAuthClient ForTokenCalls(Jose.IDpopProofProvider? dpop)
    {
        return new LumoAuthClient(new LumoAuthOptions
        {
            BaseUrl = BaseUrl,
            OrgId = OrgId,
            CustomDomain = CustomDomain,
            CredentialOptional = true,
            IgnoreEnvironmentApiKey = true,
            HttpClient = _http.HttpClient,
            Timeout = _http.Timeout,
            Dpop = dpop,
        });
    }

    /// <summary>Disposes the <see cref="System.Net.Http.HttpClient"/> only when the SDK created it; a client you supplied is left alone.</summary>
    public void Dispose()
    {
        if (_http.OwnsHttpClient)
        {
            _http.HttpClient.Dispose();
        }
    }
}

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
/// Every option falls back to an environment variable (<c>LUMOAUTH_URL</c>, <c>LUMOAUTH_ORG_ID</c>,
/// <c>LUMOAUTH_API_KEY</c>), so <see cref="FromEnvironment"/> is enough in a configured environment.
/// <para>A <c>LumoAuthClient</c> is immutable and safe for concurrent use. Build one per credential
/// and share it (register it as a singleton).</para>
/// </summary>
public sealed class LumoAuthClient : IDisposable
{
    /// <summary>The LumoAuth cloud instance, used when neither the options nor <c>LUMOAUTH_URL</c> supply one.</summary>
    public const string DefaultBaseUrl = LumoAuthOptions.DefaultBaseUrl;

    private readonly HttpTransport _http;

    /// <summary>A client from explicit options; unset members fall back to <c>LUMOAUTH_*</c> environment variables.</summary>
    /// <exception cref="LumoAuthConfigException">no credential is configured and <see cref="LumoAuthOptions.CredentialOptional"/> is false</exception>
    public LumoAuthClient(LumoAuthOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        var config = options.ToTransportConfig();
        if (!options.CredentialOptional && config.ApiKey is null && config.TokenProvider is null)
        {
            throw new LumoAuthConfigException(
                "a credential is required: set ApiKey (or LUMOAUTH_API_KEY), AccessToken, TokenProvider, or CredentialOptional");
        }
        _http = new HttpTransport(config);
        Auth = new AuthResource(_http);
        Permissions = new PermissionsResource(_http);
        Zanzibar = new ZanzibarResource(_http);
        Abac = new AbacResource(_http);
        Agents = new AgentsResource(_http, Auth);
        Delegation = new DelegationResource(Auth);
        Jit = new JitResource(_http);
        Approvals = new ApprovalsResource(_http);
        Mcp = new McpResource(_http, Auth);
    }

    /// <summary>A client credentialed with an API key, the common backend case.</summary>
    public LumoAuthClient(string apiKey, string? orgId = null, string? baseUrl = null)
        : this(new LumoAuthOptions { ApiKey = apiKey, OrgId = orgId, BaseUrl = baseUrl })
    {
    }

    /// <summary>A client configured entirely from <c>LUMOAUTH_*</c> environment variables.</summary>
    public static LumoAuthClient FromEnvironment() => new(new LumoAuthOptions());

    // ── Namespaces ────────────────────────────────────────────────────

    /// <summary>OAuth 2.1: authorization URLs, code exchange, refresh, client credentials, token exchange, revocation, UserInfo.</summary>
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

    // ── Configuration ─────────────────────────────────────────────────

    /// <summary>The configured instance URL, without a trailing slash.</summary>
    public string BaseUrl => _http.BaseUrl;

    /// <summary>The configured organization slug, when there is one.</summary>
    public string? OrgId => _http.OrgId;

    /// <summary>The transport behind every namespace. Internal; exposed for framework integrations.</summary>
    public HttpTransport Transport => _http;

    // ── Escape hatches ────────────────────────────────────────────────

    /// <summary>
    /// Sends an authenticated request to any LumoAuth endpoint and decodes the JSON response into
    /// <typeparamref name="T"/>. The path is joined to the base URL; an absolute URL is used as-is.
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
    /// do not hardcode the layout: <c>lumo.OrgPath("/admin/users")</c> is <c>/orgs/acme-corp/api/v1/admin/users</c>.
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
    /// </code>
    /// The call resolves the current bearer token, so refresh it per token lifetime when using
    /// short-lived agent tokens.
    /// </summary>
    public async Task<ApiClientConfig> ApiClientConfigAsync(CancellationToken cancellationToken = default)
    {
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
        return new ApiClientConfig(_http.BaseUrl, headers, _http.HttpClient);
    }

    /// <summary>
    /// Settings for the generated OpenAPI client.
    /// </summary>
    /// <param name="BasePath">the server URL, without a trailing slash</param>
    /// <param name="DefaultHeaders">exactly one credential header: X-API-Key or Authorization</param>
    /// <param name="HttpClient">this client's underlying HTTP client</param>
    public sealed record ApiClientConfig(string BasePath, IReadOnlyDictionary<string, string> DefaultHeaders, HttpClient HttpClient);

    /// <summary>A client with the same connection settings but a different credential: the way to run checks as a specific user.</summary>
    public LumoAuthClient WithAccessToken(string accessToken)
    {
        return new LumoAuthClient(new LumoAuthOptions
        {
            BaseUrl = BaseUrl,
            OrgId = OrgId,
            AccessToken = accessToken,
            HttpClient = _http.HttpClient,
            Timeout = _http.Timeout,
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

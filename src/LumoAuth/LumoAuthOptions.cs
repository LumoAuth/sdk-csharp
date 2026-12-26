namespace LumoAuth;

/// <summary>
/// Settings for a <see cref="LumoAuthClient"/>. Every unset member falls back to an environment
/// variable (<c>LUMOAUTH_URL</c>, <c>LUMOAUTH_ORG_ID</c>, <c>LUMOAUTH_API_KEY</c>,
/// <c>LUMOAUTH_CUSTOM_DOMAIN</c>), so an empty
/// options object is enough in a configured deployment. The plain members bind from configuration
/// (<c>appsettings.json</c>, the <c>LumoAuth</c> section) in ASP.NET Core.
/// <code>
/// var lumo = new LumoAuthClient(new LumoAuthOptions
/// {
///     OrgId = "acme-corp",
///     ApiKey = Environment.GetEnvironmentVariable("LUMOAUTH_API_KEY"),
///     Timeout = TimeSpan.FromSeconds(10),
/// });
/// </code>
/// </summary>
public sealed class LumoAuthOptions
{
    /// <summary>The LumoAuth cloud instance, used when neither the options nor <c>LUMOAUTH_URL</c> supply one.</summary>
    public const string DefaultBaseUrl = "https://app.lumoauth.dev";

    public const string EnvBaseUrl = "LUMOAUTH_URL";
    public const string EnvOrgId = "LUMOAUTH_ORG_ID";
    public const string EnvApiKey = "LUMOAUTH_API_KEY";
    public const string EnvCustomDomain = "LUMOAUTH_CUSTOM_DOMAIN";
    public const string EnvClientId = LumoAuthEnvironment.ClientId;
    public const string EnvClientSecret = LumoAuthEnvironment.ClientSecret;

    /// <summary>The LumoAuth instance URL (US: https://app.lumoauth.dev, EU: https://eu.app.lumoauth.dev). Defaults to <c>$LUMOAUTH_URL</c>, then <see cref="DefaultBaseUrl"/>.</summary>
    public string? BaseUrl { get; set; }

    /// <summary>The organization slug, required for org-scoped endpoints (ABAC, agents, JIT, approvals, OAuth) unless <see cref="CustomDomain"/> is set. Defaults to <c>$LUMOAUTH_ORG_ID</c>.</summary>
    public string? OrgId { get; set; }

    /// <summary>
    /// The organization's own domain, as a host name (<c>auth.acme.com</c>) or an <c>https://</c>
    /// origin. When it is set, every request goes to that domain, no path carries
    /// <c>/orgs/{orgId}</c>, the OAuth and OpenID Connect issuer is the bare domain, and <see cref="BaseUrl"/> is not used.
    /// <see cref="OrgId"/> is then not required. Defaults to <c>$LUMOAUTH_CUSTOM_DOMAIN</c>.
    /// </summary>
    public string? CustomDomain { get; set; }

    /// <summary>Authenticates with a tenant API key, sent as <c>X-API-Key</c>. The usual choice for backends. Defaults to <c>$LUMOAUTH_API_KEY</c>. An empty value is an error; null means "not set".</summary>
    public string? ApiKey { get; set; }

    /// <summary>Authenticates with a fixed bearer token, for example a user's token inside one request. For tokens that expire, prefer <see cref="TokenProvider"/>. An empty value is an error; null means "not set".</summary>
    public string? AccessToken { get; set; }

    /// <summary>Resolves a bearer token per request. A provider that returns a token wins over the API key; the two are never sent together.</summary>
    public TokenProvider? TokenProvider { get; set; }

    /// <summary>
    /// The client ID of a confidential application of the organization. Defaults to <c>$LUMOAUTH_CLIENT_ID</c>. Three
    /// kinds of call authenticate with it and <see cref="ClientSecret"/>: the Personal Agent Protocol calls
    /// (<c>lumo.Poppy</c>, over HTTP Basic; the application's allowed scopes must include <c>poppy:verify</c>), the
    /// transaction token request and the identity assertion calls of <c>lumo.Auth</c>. No other call uses it.
    /// </summary>
    public string? ClientId { get; set; }

    /// <summary>The client secret that belongs to <see cref="ClientId"/>. Defaults to <c>$LUMOAUTH_CLIENT_SECRET</c>.</summary>
    public string? ClientSecret { get; set; }

    /// <summary>The per-request timeout. Default: 30 seconds.</summary>
    public TimeSpan? Timeout { get; set; }

    /// <summary>Bring your own <see cref="System.Net.Http.HttpClient"/> for proxies, custom TLS, resilience handlers or instrumentation. The SDK never disposes it.</summary>
    public HttpClient? HttpClient { get; set; }

    /// <summary>Trust any TLS certificate. Local development against a self-signed instance only. Ignored when <see cref="HttpClient"/> is set.</summary>
    public bool SkipCertValidation { get; set; }

    /// <summary>Headers added to every request, such as a tenant or trace header.</summary>
    public Dictionary<string, string> DefaultHeaders { get; set; } = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Replaces the default <c>lumoauth-dotnet/&lt;version&gt;</c> user agent.</summary>
    public string? UserAgent { get; set; }

    /// <summary>
    /// Your source of the W3C <c>traceparent</c> header. The SDK calls it for each request and sends a valid answer;
    /// null or an invalid answer means the SDK continues <see cref="System.Diagnostics.Activity.Current"/> or starts a
    /// trace. Not needed in an application that uses <c>Activity</c> or OpenTelemetry. See <see cref="TraceContext"/>.
    /// </summary>
    public Func<string?>? TraceparentProvider { get; set; }

    /// <summary>
    /// Allows building without a credential, for callers that only use unauthenticated endpoints
    /// (discovery, token grants, <c>UserInfoAsync(token)</c>). Calls that need a credential then fail
    /// at the server, not at construction.
    /// </summary>
    public bool CredentialOptional { get; set; }

    /// <summary>
    /// A DPoP proof signer (RFC 9449), for example <c>DpopProofSigner.Generate()</c>. With it, the bearer token of
    /// <see cref="AccessToken"/> or <see cref="TokenProvider"/> is treated as DPoP-bound: it travels as
    /// <c>Authorization: DPoP &lt;token&gt;</c> with a proof, and the token-endpoint calls of <c>lumo.Auth</c> (code exchange,
    /// refresh, client credentials, token exchange, device and CIBA polling, PAR) carry a proof, so the tokens they return
    /// are bound to the key. A <c>use_dpop_nonce</c> answer is retried once with the server's nonce. Not bound from configuration.
    /// </summary>
    public Jose.IDpopProofProvider? Dpop { get; set; }

    /// <summary>The <c>token_type</c> of the current bearer token, for <see cref="Dpop"/> (null: DPoP-bound). Set by <see cref="LumoAgent"/>.</summary>
    internal Func<string?>? BearerTokenType { get; set; }

    /// <summary>
    /// The key of an API-key agent (<c>agk_…</c>). Set by <see cref="LumoAgent"/>. The transport sends it as
    /// <c>Authorization: Bearer</c> to LumoAuth's own origin and gives it to no caller.
    /// </summary>
    internal string? AgentApiKey { get; set; }

    /// <summary>The options name the only credential, or none: no API key is read from the environment.</summary>
    internal bool IgnoreEnvironmentApiKey { get; set; }

    /// <summary>A copy of these options; the client keeps one so later edits to the original do not leak in.</summary>
    public LumoAuthOptions Clone()
    {
        return new LumoAuthOptions
        {
            BaseUrl = BaseUrl,
            OrgId = OrgId,
            CustomDomain = CustomDomain,
            ApiKey = ApiKey,
            AccessToken = AccessToken,
            TokenProvider = TokenProvider,
            ClientId = ClientId,
            ClientSecret = ClientSecret,
            Timeout = Timeout,
            HttpClient = HttpClient,
            SkipCertValidation = SkipCertValidation,
            DefaultHeaders = new Dictionary<string, string>(DefaultHeaders, StringComparer.OrdinalIgnoreCase),
            UserAgent = UserAgent,
            TraceparentProvider = TraceparentProvider,
            CredentialOptional = CredentialOptional,
            Dpop = Dpop,
            BearerTokenType = BearerTokenType,
            AgentApiKey = AgentApiKey,
            IgnoreEnvironmentApiKey = IgnoreEnvironmentApiKey,
        };
    }

    /// <summary>The first non-blank value, or null.</summary>
    internal static string? FirstNonBlank(params string?[] values)
    {
        foreach (var value in values)
        {
            if (!string.IsNullOrWhiteSpace(value))
            {
                return value;
            }
        }
        return null;
    }

    /// <summary>An environment value by its standard name; a name of an earlier release is read when the standard name is unset or empty.</summary>
    internal static string? Env(string name) => LumoAuthEnvironment.Get(name);

    /// <summary>The options with environment fallbacks applied, as a transport config.</summary>
    internal Internal.HttpTransport.Config ToTransportConfig()
    {
        // A credential that is given and empty is an error. A fallback to the environment would send another identity.
        var apiKey = Internal.SafeValues.ConfiguredCredential(ApiKey, nameof(ApiKey));
        var accessToken = Internal.SafeValues.ConfiguredCredential(AccessToken, nameof(AccessToken));
        var provider = TokenProvider ?? (accessToken is null ? null : TokenProviders.Fixed(accessToken));
        return new Internal.HttpTransport.Config(
            FirstNonBlank(BaseUrl, Env(EnvBaseUrl), DefaultBaseUrl),
            FirstNonBlank(OrgId, Env(EnvOrgId)),
            apiKey ?? (IgnoreEnvironmentApiKey ? null : Env(EnvApiKey)),
            provider,
            Timeout,
            HttpClient,
            SkipCertValidation,
            DefaultHeaders,
            UserAgent)
        {
            CustomDomain = FirstNonBlank(CustomDomain, Env(EnvCustomDomain)),
            Dpop = Dpop,
            BearerTokenType = BearerTokenType,
            TraceparentProvider = TraceparentProvider,
            AgentApiKey = AgentApiKey,
        };
    }
}

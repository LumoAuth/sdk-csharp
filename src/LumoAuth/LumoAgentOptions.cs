namespace LumoAuth;

/// <summary>
/// Settings for a <see cref="LumoAgent"/>. Every unset member falls back to an environment
/// variable (<c>AGENT_CLIENT_ID</c>, <c>AGENT_CLIENT_SECRET</c>, <c>LUMOAUTH_URL</c>,
/// <c>LUMOAUTH_ORG_ID</c>, <c>LUMOAUTH_CUSTOM_DOMAIN</c>). The plain members bind from the <c>LumoAuth:Agent</c> configuration
/// section in ASP.NET Core.
/// </summary>
public sealed class LumoAgentOptions
{
    public const string EnvClientId = "AGENT_CLIENT_ID";
    public const string EnvClientSecret = "AGENT_CLIENT_SECRET";

    /// <summary>The LumoAuth instance. Defaults to <c>$LUMOAUTH_URL</c>, then the cloud instance.</summary>
    public string? BaseUrl { get; set; }

    /// <summary>The organization slug. Defaults to <c>$LUMOAUTH_ORG_ID</c>. Not required with <see cref="CustomDomain"/>.</summary>
    public string? OrgId { get; set; }

    /// <summary>
    /// The organization's own domain (<c>auth.acme.com</c>). When it is set, every request goes to
    /// that domain without <c>/orgs/{orgId}</c> in the path, and <see cref="BaseUrl"/> is not used.
    /// Defaults to <c>$LUMOAUTH_CUSTOM_DOMAIN</c>.
    /// </summary>
    public string? CustomDomain { get; set; }

    /// <summary>The agent's OAuth client ID. Defaults to <c>$AGENT_CLIENT_ID</c>.</summary>
    public string? ClientId { get; set; }

    /// <summary>The agent's OAuth client secret. Defaults to <c>$AGENT_CLIENT_SECRET</c>.</summary>
    public string? ClientSecret { get; set; }

    /// <summary>Scopes requested at authentication. Leave empty to receive the agent's registered defaults.</summary>
    public List<string> Scopes { get; set; } = new();

    /// <summary>The OAuth callback for the delegation consent flow.</summary>
    public string? RedirectUri { get; set; }

    /// <summary>The per-request timeout. Default: 30 seconds.</summary>
    public TimeSpan? Timeout { get; set; }

    /// <summary>Bring your own <see cref="System.Net.Http.HttpClient"/>.</summary>
    public HttpClient? HttpClient { get; set; }

    /// <summary>Local development only.</summary>
    public bool SkipCertValidation { get; set; }

    public string? UserAgent { get; set; }
}

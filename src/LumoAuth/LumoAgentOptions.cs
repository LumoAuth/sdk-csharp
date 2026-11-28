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
    public const string EnvPrivateKey = "AGENT_PRIVATE_KEY";
    public const string EnvKeyId = "AGENT_KEY_ID";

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

    /// <summary>The agent's OAuth client secret. Defaults to <c>$AGENT_CLIENT_SECRET</c> (not read when the agent has a private key).</summary>
    public string? ClientSecret { get; set; }

    /// <summary>
    /// For an agent registered with the <b>Private key JWT</b> identity type: the PEM private key (PKCS#8, SEC 1 or
    /// PKCS#1; EC, Ed25519 or RSA). The agent then signs a client assertion (RFC 7523) for every token request and has no
    /// secret. Defaults to <c>$AGENT_PRIVATE_KEY</c>. <see cref="ClientAssertionSigner"/> wins over it.
    /// </summary>
    public string? PrivateKey { get; set; }

    /// <summary>The <c>kid</c> of the registered public key, for <see cref="PrivateKey"/>. Defaults to <c>$AGENT_KEY_ID</c>.</summary>
    public string? KeyId { get; set; }

    /// <summary>The signer of the agent's client assertions, instead of <see cref="PrivateKey"/> (for a key from a store or an HSM-backed <c>ECDsa</c>).</summary>
    public Jose.ClientAssertionSigner? ClientAssertionSigner { get; set; }

    /// <summary>The audience of the client assertions. Default: the organization's issuer identifier.</summary>
    public string? Issuer { get; set; }

    /// <summary>
    /// A DPoP proof signer (RFC 9449), for example <c>DpopProofSigner.Generate()</c>. The agent's token, its MCP tokens and
    /// every request are then bound to the key; needed for MCP servers registered with "Require DPoP".
    /// </summary>
    public Jose.IDpopProofProvider? Dpop { get; set; }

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

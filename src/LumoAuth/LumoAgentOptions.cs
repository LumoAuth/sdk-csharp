namespace LumoAuth;

/// <summary>
/// Settings for a <see cref="LumoAgent"/>. Every unset member falls back to an environment
/// variable (<c>LUMOAUTH_AGENT_CLIENT_ID</c>, <c>LUMOAUTH_AGENT_CLIENT_SECRET</c>, <c>LUMOAUTH_URL</c>,
/// <c>LUMOAUTH_ORG_ID</c>, <c>LUMOAUTH_CUSTOM_DOMAIN</c>). An agent with no secret, no private key and no API key loads
/// the enrollment that <c>LumoAgent.EnrollAsync</c> stored on this machine. The plain members bind from the
/// <c>LumoAuth:Agent</c> configuration section in ASP.NET Core.
/// </summary>
public sealed class LumoAgentOptions
{
    public const string EnvClientId = LumoAuthEnvironment.AgentClientId;
    public const string EnvClientSecret = LumoAuthEnvironment.AgentClientSecret;
    public const string EnvPrivateKey = LumoAuthEnvironment.AgentPrivateKey;
    public const string EnvKeyId = LumoAuthEnvironment.AgentKeyId;
    /// <summary>Your source of the W3C <c>traceparent</c> header, asked for each request. See <see cref="LumoAuthOptions.TraceparentProvider"/>.</summary>
    public Func<string?>? TraceparentProvider { get; set; }

    /// <summary>
    /// Switches usage tracking on or off: <c>LumoAgent.TrackUsage</c> then adds up the token counts of your model calls
    /// and reports the total with later calls. Defaults to <c>$LUMOAUTH_REPORT_USAGE</c> (on for <c>1</c> or
    /// <c>true</c>), then off. Off means that the SDK reports nothing about model usage by itself.
    /// </summary>
    public bool? ReportUsage { get; set; }

    public const string EnvReportUsage = LumoAuthEnvironment.ReportUsage;
    public const string EnvApiKey = LumoAuthEnvironment.AgentApiKey;
    public const string EnvProfile = LumoAuthEnvironment.AgentProfile;
    public const string EnvHome = LumoAuthEnvironment.Home;

    /// <summary>
    /// The key of an agent of the API key identity type (<c>agk_…</c>). The key is the credential: the agent sends it
    /// as a bearer credential and requests no token. Do not combine it with <see cref="ClientSecret"/> or
    /// <see cref="PrivateKey"/>. Defaults to <c>$LUMOAUTH_AGENT_API_KEY</c>.
    /// </summary>
    public string? ApiKey { get; set; }

    /// <summary>
    /// The name of the stored enrollment that the agent loads when it has no other credential. Defaults to
    /// <c>$LUMOAUTH_AGENT_PROFILE</c>, then <c>default</c>.
    /// </summary>
    public string? Profile { get; set; }

    /// <summary>The directory of LumoAuth's files on this machine. Defaults to <c>$LUMOAUTH_HOME</c>, then <c>.lumoauth</c> in the user's home directory.</summary>
    public string? Home { get; set; }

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

    /// <summary>The agent's OAuth client ID. Defaults to <c>$LUMOAUTH_AGENT_CLIENT_ID</c>.</summary>
    public string? ClientId { get; set; }

    /// <summary>The agent's OAuth client secret. Defaults to <c>$LUMOAUTH_AGENT_CLIENT_SECRET</c> (not read when the agent has a private key).</summary>
    public string? ClientSecret { get; set; }

    /// <summary>
    /// For an agent registered with the <b>Private key JWT</b> identity type: the PEM private key (PKCS#8, SEC 1 or
    /// PKCS#1; EC, Ed25519 or RSA). The agent then signs a client assertion (RFC 7523) for every token request and has no
    /// secret. Defaults to <c>$LUMOAUTH_AGENT_PRIVATE_KEY</c>. <see cref="ClientAssertionSigner"/> wins over it.
    /// </summary>
    public string? PrivateKey { get; set; }

    /// <summary>The <c>kid</c> of the registered public key, for <see cref="PrivateKey"/>. Defaults to <c>$LUMOAUTH_AGENT_KEY_ID</c>.</summary>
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

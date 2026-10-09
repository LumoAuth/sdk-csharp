namespace LumoAuth.AAuth;

/// <summary>
/// Settings for an <see cref="AAuthClient"/>. <see cref="BaseUrl"/> and <see cref="OrgId"/> fall
/// back to <c>LUMOAUTH_URL</c> and <c>LUMOAUTH_ORG_ID</c>. The plain members bind from the
/// <c>LumoAuth:AAuth</c> configuration section in ASP.NET Core.
/// </summary>
public sealed class AAuthClientOptions
{
    /// <summary>The HTTPS URL uniquely identifying the agent, e.g. <c>https://my-agent.example.com</c>. Required.</summary>
    public string? AgentIdentifier { get; set; }

    /// <summary>The agent's Ed25519 (PKCS#8) or RSA private key, PEM. Required unless <see cref="PrivateKey"/> is given.</summary>
    public string? PrivateKeyPem { get; set; }

    /// <summary>An already-loaded private key (from a keystore or HSM-backed provider).</summary>
    public AAuthPrivateKey? PrivateKey { get; set; }

    /// <summary>The LumoAuth instance. Defaults to <c>$LUMOAUTH_URL</c>, then the cloud instance.</summary>
    public string? BaseUrl { get; set; }

    /// <summary>The organization slug. Defaults to <c>$LUMOAUTH_ORG_ID</c>.</summary>
    public string? OrgId { get; set; }

    /// <summary>Identifies the key in the JWKS registered with LumoAuth. Defaults to <see cref="AAuthKeys.DefaultKid"/>.</summary>
    public string? Kid { get; set; }

    public TimeSpan? Timeout { get; set; }

    public HttpClient? HttpClient { get; set; }

    /// <summary>Local development only.</summary>
    public bool SkipCertValidation { get; set; }
}

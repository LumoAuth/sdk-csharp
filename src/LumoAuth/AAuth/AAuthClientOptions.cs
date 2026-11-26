namespace LumoAuth.AAuth;

/// <summary>
/// Settings for an <see cref="AAuthClient"/>. <see cref="BaseUrl"/>, <see cref="OrgId"/> and
/// <see cref="CustomDomain"/> fall back to <c>LUMOAUTH_URL</c>, <c>LUMOAUTH_ORG_ID</c> and
/// <c>LUMOAUTH_CUSTOM_DOMAIN</c>. The plain members bind from the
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

    /// <summary>The organization slug. Defaults to <c>$LUMOAUTH_ORG_ID</c>. Not required with <see cref="CustomDomain"/>.</summary>
    public string? OrgId { get; set; }

    /// <summary>
    /// The organization's own domain (<c>auth.acme.com</c>). When it is set, every request goes to
    /// that domain without <c>/orgs/{orgId}</c> in the path, the signed URLs name that domain, and
    /// <see cref="BaseUrl"/> is not used. Defaults to <c>$LUMOAUTH_CUSTOM_DOMAIN</c>.
    /// </summary>
    public string? CustomDomain { get; set; }

    /// <summary>
    /// The AAuth issuer: the <c>iss</c> of AAuth tokens and the audience that the agent addresses,
    /// for example <c>https://app.lumoauth.dev/orgs/acme-corp/api/v1</c>. Leave it unset in most
    /// cases. Without a custom domain the client builds it from <see cref="BaseUrl"/> and
    /// <see cref="OrgId"/>. With a custom domain the client reads it from the issuer metadata
    /// document of the domain (<c>GetIssuerAsync</c>); set it here to skip that request. The AAuth
    /// issuer keeps the platform form on a custom domain. It is never the bare domain.
    /// </summary>
    public string? Issuer { get; set; }

    /// <summary>Identifies the key in the JWKS registered with LumoAuth. Defaults to <see cref="AAuthKeys.DefaultKid"/>.</summary>
    public string? Kid { get; set; }

    public TimeSpan? Timeout { get; set; }

    public HttpClient? HttpClient { get; set; }

    /// <summary>Local development only.</summary>
    public bool SkipCertValidation { get; set; }
}

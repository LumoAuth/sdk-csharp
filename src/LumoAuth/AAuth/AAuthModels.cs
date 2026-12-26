using System.Text.Json.Serialization;

namespace LumoAuth.AAuth;

/// <summary>
/// A successful response from the agent token endpoint. When the server requires user consent
/// instead, <see cref="AuthorizationRequired"/> is true and the token members are null.
/// </summary>
public sealed record AAuthTokenResponse
{
    /// <summary>The flow: auth, code, exchange, or refresh.</summary>
    public string? RequestType { get; init; }

    /// <summary>The <c>auth+jwt</c> to present to the resource.</summary>
    public string? AuthToken { get; init; }

    /// <summary>The token's lifetime in seconds.</summary>
    public int ExpiresIn { get; init; }

    /// <summary>Normally "auth+jwt".</summary>
    public string? TokenType { get; init; }

    /// <summary>Present when the grant includes one.</summary>
    public string? RefreshToken { get; init; }

    /// <summary>A human must consent first.</summary>
    public bool AuthorizationRequired { get; init; }

    /// <summary>Identifies the pending request (600s TTL).</summary>
    public string? RequestToken { get; init; }

    /// <summary>The consent page to redirect the user to.</summary>
    public string? AuthorizationUri { get; init; }

    internal static AAuthTokenResponse Consent(string? requestToken, string? authorizationUri, int expiresIn)
        => new() { AuthorizationRequired = true, RequestToken = requestToken, AuthorizationUri = authorizationUri, ExpiresIn = expiresIn };

    private bool PrintMembers(System.Text.StringBuilder builder)
    {
        builder.Append("RequestType = ").Append(RequestType).Append(", AuthToken = ").Append(Models.ModelHelpers.Presence(AuthToken))
            .Append(", ExpiresIn = ").Append(ExpiresIn).Append(", TokenType = ").Append(TokenType)
            .Append(", RefreshToken = ").Append(Models.ModelHelpers.Presence(RefreshToken))
            .Append(", AuthorizationRequired = ").Append(AuthorizationRequired)
            .Append(", RequestToken = ").Append(Models.ModelHelpers.Presence(RequestToken))
            // The query of this address holds the request token.
            .Append(", AuthorizationUri = ").Append(AuthorizationUri?.Split('?', '#')[0]);
        return true;
    }
}

/// <summary>An AAuth authorization server's discovery document.</summary>
public sealed record AAuthIssuerMetadata
{
    [JsonPropertyName("issuer")] public string? Issuer { get; init; }
    [JsonPropertyName("aauth_version")] public string? AAuthVersion { get; init; }
    [JsonPropertyName("jwks_uri")] public string? JwksUri { get; init; }
    [JsonPropertyName("agent_token_endpoint")] public string? AgentTokenEndpoint { get; init; }
    [JsonPropertyName("agent_auth_endpoint")] public string? AgentAuthEndpoint { get; init; }
    [JsonPropertyName("agent_signing_algs_supported")] public IReadOnlyList<string> AgentSigningAlgsSupported { get; init; } = Array.Empty<string>();
    [JsonPropertyName("token_signing_algs_supported")] public IReadOnlyList<string> TokenSigningAlgsSupported { get; init; } = Array.Empty<string>();
    [JsonPropertyName("request_types_supported")] public IReadOnlyList<string> RequestTypesSupported { get; init; } = Array.Empty<string>();
    [JsonPropertyName("scopes_supported")] public IReadOnlyList<string> ScopesSupported { get; init; } = Array.Empty<string>();
}

/// <summary>A registered agent's discovery document.</summary>
public sealed record AAuthAgentMetadata
{
    [JsonPropertyName("agent")] public string? Agent { get; init; }
    [JsonPropertyName("jwks_uri")] public string? JwksUri { get; init; }
    [JsonPropertyName("redirect_uris")] public IReadOnlyList<string> RedirectUris { get; init; } = Array.Empty<string>();
    [JsonPropertyName("name")] public string? Name { get; init; }
}

/// <summary>A protected resource server's AAuth discovery document.</summary>
public sealed record AAuthResourceMetadata
{
    [JsonPropertyName("resource")] public string? Resource { get; init; }
    [JsonPropertyName("jwks_uri")] public string? JwksUri { get; init; }
    [JsonPropertyName("resource_token_endpoint")] public string? ResourceTokenEndpoint { get; init; }
    [JsonPropertyName("supported_scopes")] public IReadOnlyList<string> SupportedScopes { get; init; } = Array.Empty<string>();
}

/// <summary>
/// A framework-neutral view of a request a resource server received, for proof-of-possession
/// verification. Header names are matched case-insensitively.
/// </summary>
public sealed class IncomingRequest
{
    /// <param name="method">the HTTP method</param>
    /// <param name="uri">the request URI (the authority is read from it, or from the Host header)</param>
    /// <param name="headers">the request headers (single values)</param>
    /// <param name="body">the exact body bytes received; null or empty for none</param>
    public IncomingRequest(string method, Uri uri, IEnumerable<KeyValuePair<string, string>>? headers, byte[]? body)
    {
        Method = method ?? throw new ArgumentNullException(nameof(method));
        Uri = uri ?? throw new ArgumentNullException(nameof(uri));
        var normalised = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (headers is not null)
        {
            foreach (var (name, value) in headers)
            {
                normalised[name] = value;
            }
        }
        Headers = normalised;
        Body = body;
    }

    public string Method { get; }

    public Uri Uri { get; }

    public IReadOnlyDictionary<string, string> Headers { get; }

    public byte[]? Body { get; }

    public string? Header(string name) => Headers.TryGetValue(name, out var value) ? value : null;

    /// <summary>The authority the AAuth profile signs: the Host header when present, else the URI's host and port.</summary>
    public string Authority()
    {
        var host = Header("Host");
        if (string.IsNullOrWhiteSpace(host))
        {
            host = Uri.Host + (Uri.IsDefaultPort ? "" : ":" + Uri.Port);
        }
        return host.ToLowerInvariant();
    }
}

/// <summary>Options for <see cref="AAuthVerifier.VerifyAuthTokenAsync"/>.</summary>
/// <param name="Issuer">the trusted issuer URL, e.g. <c>https://app.lumoauth.dev/orgs/acme-corp/api/v1</c>. Required.</param>
/// <param name="Resource">your resource identifier; it must equal the token's audience. Required.</param>
public sealed record VerifyOptions(string Issuer, string Resource)
{
    /// <summary>The issuer's keys, supplied directly to skip the fetch (use a <see cref="JwksCache"/> on a hot path).</summary>
    public Jwks? Jwks { get; init; }

    /// <summary>Fetches the JWKS; defaults to a 30s-timeout client.</summary>
    public HttpClient? HttpClient { get; init; }

    /// <summary>Tolerance on the expiry check; default zero, like the server.</summary>
    public TimeSpan ClockSkew { get; init; }

    /// <summary>The cache that gave <see cref="Jwks"/>: the verifier asks it for a key that these do not have.</summary>
    internal JwksCache? Cache { get; init; }
}

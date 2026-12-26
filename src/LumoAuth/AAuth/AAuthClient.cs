using System.Text.Json;
using LumoAuth.Errors;
using LumoAuth.Internal;

namespace LumoAuth.AAuth;

/// <summary>
/// Speaks the AAuth (Agent Auth) protocol, which extends OAuth 2.1 with cryptographic agent
/// identity, proof-of-possession tokens, and RFC 9421 HTTP message signing.
/// <code>
/// var client = new AAuthClient(new AAuthClientOptions
/// {
///     AgentIdentifier = "https://my-agent.example.com",
///     PrivateKeyPem = aauthPrivateKeyPem,   // from your secret store
///     OrgId = "acme-corp",
/// });
///
/// var result = await client.RequestAuthTokenAsync(resourceToken, "read write", agentToken);
/// if (result.AuthorizationRequired)
/// {
///     // Redirect the user to result.AuthorizationUri, then ExchangeCodeAsync.
/// }
/// </code>
/// For OAuth client-credentials agents (no signing key) use <see cref="LumoAgent"/>.
/// </summary>
public sealed class AAuthClient : IDisposable
{
    public const string TokenTypeAuth = "auth_token";
    public const string TokenTypeRefresh = "refresh_token";

    private readonly AAuthPrivateKey _privateKey;
    private readonly HttpTransport _http;
    private readonly string? _orgId;
    private readonly string? _configuredIssuer;
    private volatile string? _discoveredIssuer;

    public AAuthClient(AAuthClientOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (string.IsNullOrWhiteSpace(options.AgentIdentifier))
        {
            throw new LumoAuthConfigException("AgentIdentifier is required");
        }
        if (options.PrivateKey is null && string.IsNullOrWhiteSpace(options.PrivateKeyPem))
        {
            throw new LumoAuthConfigException("PrivateKeyPem is required");
        }
        AgentIdentifier = options.AgentIdentifier;
        _privateKey = options.PrivateKey ?? AAuthPrivateKey.FromPem(options.PrivateKeyPem!);
        Kid = string.IsNullOrWhiteSpace(options.Kid) ? AAuthKeys.DefaultKid : options.Kid;
        var baseUrl = LumoAuthOptions.FirstNonBlank(options.BaseUrl, LumoAuthOptions.Env(LumoAuthOptions.EnvBaseUrl), LumoAuthOptions.DefaultBaseUrl);
        _orgId = LumoAuthOptions.FirstNonBlank(options.OrgId, LumoAuthOptions.Env(LumoAuthOptions.EnvOrgId));
        _http = new HttpTransport(new HttpTransport.Config(baseUrl, _orgId, null, null, options.Timeout, options.HttpClient, options.SkipCertValidation, null, null)
        {
            CustomDomain = LumoAuthOptions.FirstNonBlank(options.CustomDomain, LumoAuthOptions.Env(LumoAuthOptions.EnvCustomDomain)),
        });
        _configuredIssuer = LumoAuthOptions.FirstNonBlank(options.Issuer)?.Trim();
    }

    public string AgentIdentifier { get; }

    public string Kid { get; }

    public string BaseUrl => _http.BaseUrl;

    public string? OrgId => _orgId;

    /// <summary>The organization's custom domain as <c>https://host[:port]</c>, or null when none is set.</summary>
    public string? CustomDomain => _http.CustomDomain;

    /// <summary>
    /// The organization's AAuth issuer URL: <c>{baseUrl}/orgs/{orgId}/api/v1</c>, the <c>iss</c> of
    /// issued tokens and the audience that the agent addresses.
    /// <para>The AAuth issuer keeps this platform form on a custom domain: it is never the bare
    /// domain. A client with a custom domain therefore knows it only from
    /// <see cref="AAuthClientOptions.Issuer"/> or after <see cref="GetIssuerAsync"/> has read it.
    /// Prefer <see cref="GetIssuerAsync"/>, which works in every configuration.</para>
    /// </summary>
    /// <exception cref="LumoAuthConfigException">
    /// no org ID is configured on the platform host, or the client has a custom domain and the
    /// issuer was neither configured nor read yet
    /// </exception>
    public string Issuer
    {
        get
        {
            if (_configuredIssuer is not null)
            {
                return _configuredIssuer;
            }
            if (_http.CustomDomain is null)
            {
                return _http.Issuer;
            }
            return _discoveredIssuer ?? throw new LumoAuthConfigException(
                "on a custom domain the AAuth issuer comes from the issuer metadata document: call GetIssuerAsync(), or set Issuer in the options");
        }
    }

    /// <summary>
    /// The organization's AAuth issuer, in every configuration. It is the configured
    /// <see cref="AAuthClientOptions.Issuer"/> when there is one, and
    /// <c>{baseUrl}/orgs/{orgId}/api/v1</c> without a custom domain. With a custom domain the client
    /// reads the <c>issuer</c> member of the issuer metadata document from the domain, once, and
    /// keeps it. It never derives the AAuth issuer from the custom domain or from a default base URL.
    /// </summary>
    /// <exception cref="LumoAuthValidationException">the issuer metadata document names no issuer</exception>
    public async ValueTask<string> GetIssuerAsync(CancellationToken cancellationToken = default)
    {
        if (_configuredIssuer is not null || _http.CustomDomain is null)
        {
            return Issuer;
        }
        return _discoveredIssuer ??= await AAuthVerifier.DiscoverIssuerAsync(_http, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>The agent's public key as a JWK, tagged with its kid and use "sig".</summary>
    public Jwk PublicJwk => _privateKey.PublicKey.ToJwk() with { Use = "sig", Kid = Kid };

    /// <summary>The RFC 7638 thumbprint of the agent's public key: the <c>jkt</c> that binds tokens to this key.</summary>
    public string PublicJwkThumbprint => PublicJwk.Thumbprint();

    /// <summary>Builds RFC 9421 signature headers with this agent's key.</summary>
    public Dictionary<string, string> SignRequest(string method, string targetUrl, SignOptions? options = null)
        => AAuthSigner.SignRequest(_privateKey, method, targetUrl, options);

    // ── Token flows ───────────────────────────────────────────────────

    /// <summary>
    /// Asks for an auth token (AAuth Flow 2, direct authorization). When the server requires user
    /// consent it returns a response with <see cref="AAuthTokenResponse.AuthorizationRequired"/> set:
    /// redirect the user to its authorization URI, then call <see cref="ExchangeCodeAsync"/>.
    /// </summary>
    /// <param name="resourceToken">the <c>resource+jwt</c> obtained from the target resource. Required.</param>
    /// <param name="scope">space-separated and informational; scopes bind through the resource token.</param>
    /// <param name="agentToken">the <c>agent+jwt</c> presented in Agent-Auth. Required.</param>
    /// <param name="redirectUri">where consent should return the user, for flows that need one.</param>
    public async Task<AAuthTokenResponse> RequestAuthTokenAsync(string resourceToken, string? scope, string agentToken, string? redirectUri = null, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(resourceToken))
        {
            throw new LumoAuthValidationException("resourceToken is required");
        }
        RequireAgentToken(agentToken);
        var body = new Dictionary<string, object?>(StringComparer.Ordinal)
        {
            ["request_type"] = "auth",
            ["resource_token"] = resourceToken,
        };
        if (!string.IsNullOrWhiteSpace(scope))
        {
            body["scope"] = scope;
        }
        if (!string.IsNullOrWhiteSpace(redirectUri))
        {
            body["redirect_uri"] = redirectUri;
        }
        JsonElement? raw;
        try
        {
            raw = await TokenRequestAsync(body, agentToken, cancellationToken).ConfigureAwait(false);
        }
        catch (LumoAuthApiException e)
        {
            // A 401 carrying a consent URL is not a failure: it is the server asking for the user's approval.
            var consent = ConsentFromError(e);
            if (consent is not null)
            {
                return consent;
            }
            throw;
        }
        if (Json.GetString(raw, "auth_token") is null)
        {
            var requestToken = Json.GetString(raw, "request_token");
            var uri = LumoAuthOptions.FirstNonBlank(Json.GetString(raw, "authorization_uri"), Json.GetString(raw, "auth_url"));
            if (requestToken is not null || uri is not null)
            {
                return AAuthTokenResponse.Consent(requestToken, uri, Json.GetInt(raw, "expires_in"));
            }
        }
        return MapToken(raw);
    }

    /// <summary>The user-consent URL for a pending request token. Prefer the URI returned by <see cref="RequestAuthTokenAsync"/> when present.</summary>
    public string ConsentUrl(string requestToken)
        => RouteUrl(Routes.AAuthAgentAuth) + "?request_token=" + Uri.EscapeDataString(requestToken);

    /// <summary>
    /// Trades an authorization code for tokens after user consent (request_type=code).
    /// <paramref name="redirectUri"/> must be the exact URI the code was delivered to; the server
    /// redeems codes atomically and rejects a mismatch.
    /// </summary>
    public async Task<AAuthTokenResponse> ExchangeCodeAsync(string code, string redirectUri, string agentToken, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(code))
        {
            throw new LumoAuthValidationException("an authorization code is required");
        }
        if (string.IsNullOrWhiteSpace(redirectUri))
        {
            throw new LumoAuthValidationException("a redirect URI is required and must match the one the code was delivered to");
        }
        RequireAgentToken(agentToken);
        var body = new Dictionary<string, object?>(StringComparer.Ordinal)
        {
            ["request_type"] = "code",
            ["code"] = code,
            ["redirect_uri"] = redirectUri,
        };
        return MapToken(await TokenRequestAsync(body, agentToken, cancellationToken).ConfigureAwait(false));
    }

    /// <summary>
    /// A multi-hop exchange (request_type=exchange): trades an upstream auth token plus a
    /// downstream resource token for a new auth token carrying an <c>act</c> actor chain. The agent
    /// must be permitted to exchange tokens.
    /// </summary>
    public async Task<AAuthTokenResponse> ExchangeTokenAsync(string authToken, string resourceToken, string agentToken, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(authToken) || string.IsNullOrWhiteSpace(resourceToken))
        {
            throw new LumoAuthValidationException("both an auth token and a resource token are required");
        }
        RequireAgentToken(agentToken);
        var body = new Dictionary<string, object?>(StringComparer.Ordinal)
        {
            ["request_type"] = "exchange",
            ["auth_token"] = authToken,
            ["resource_token"] = resourceToken,
        };
        return MapToken(await TokenRequestAsync(body, agentToken, cancellationToken).ConfigureAwait(false));
    }

    /// <summary>
    /// Renews an auth token (request_type=refresh). Refresh tokens are not rotated, so the same one
    /// stays valid for the grant's lifetime.
    /// </summary>
    /// <param name="refreshToken">the token from a prior response. Required.</param>
    /// <param name="resourceToken">a FRESH resource token for the target resource; the server requires one on every refresh. Required.</param>
    /// <param name="scope">optionally narrows the refreshed token; must be a subset of the original grant.</param>
    /// <param name="agentToken">the <c>agent+jwt</c> presented in Agent-Auth. Required.</param>
    public async Task<AAuthTokenResponse> RefreshAsync(string refreshToken, string resourceToken, string? scope, string agentToken, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(refreshToken))
        {
            throw new LumoAuthValidationException("refreshToken is required");
        }
        if (string.IsNullOrWhiteSpace(resourceToken))
        {
            throw new LumoAuthValidationException("resourceToken is required - the server needs a fresh resource token on every refresh");
        }
        RequireAgentToken(agentToken);
        var body = new Dictionary<string, object?>(StringComparer.Ordinal)
        {
            ["request_type"] = "refresh",
            ["refresh_token"] = refreshToken,
            ["resource_token"] = resourceToken,
        };
        if (!string.IsNullOrWhiteSpace(scope))
        {
            body["scope"] = scope;
        }
        return MapToken(await TokenRequestAsync(body, agentToken, cancellationToken).ConfigureAwait(false));
    }

    /// <summary>
    /// Invalidates an auth token (by its <c>jti</c>) or a refresh token (by value). It succeeds
    /// whether or not the token existed.
    /// </summary>
    /// <param name="tokenType"><see cref="TokenTypeAuth"/> (the default) or <see cref="TokenTypeRefresh"/></param>
    public async Task RevokeAsync(string token, string? tokenType, string agentToken, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(token))
        {
            throw new LumoAuthValidationException("a token is required");
        }
        RequireAgentToken(agentToken);
        var body = new Dictionary<string, object?>(StringComparer.Ordinal)
        {
            ["token"] = token,
            ["token_type"] = string.IsNullOrWhiteSpace(tokenType) ? TokenTypeAuth : tokenType,
        };
        await SignedPostAsync(RouteUrl(Routes.AAuthTokenRevoke), body, agentToken, cancellationToken).ConfigureAwait(false);
    }

    // ── Signed requests to protected resources ────────────────────────

    /// <summary>
    /// Makes a signed, authenticated request to a protected resource. The request carries the auth
    /// token as a Bearer credential AND an RFC 9421 signature proving possession of the key bound in
    /// the token's <c>cnf.jwk</c>; the signature covers the authorization component, so the resource
    /// server verifies both together. The caller disposes the response.
    /// </summary>
    public Task<HttpResponseMessage> SignedRequestAsync(string method, string targetUrl, string authToken, object? body = null, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(authToken))
        {
            throw new LumoAuthValidationException("an auth token is required");
        }
        var payload = body is null ? null : Json.Encode(body);
        var authorization = "Bearer " + authToken;
        var headers = SignRequest(method, targetUrl, new SignOptions { Body = payload, Authorization = authorization });
        headers["Authorization"] = authorization;
        // Raw, not JSON: the Content-Digest covers these exact bytes.
        return _http.SendRawAsync(method, targetUrl, ApiRequest.Empty().WithRaw(payload).Headers(headers).NoAuth().ForOtherServers(), cancellationToken);
    }

    // ── Discovery ─────────────────────────────────────────────────────

    /// <summary>The organization's AAuth issuer metadata.</summary>
    public async Task<AAuthIssuerMetadata> DiscoverIssuerAsync(CancellationToken cancellationToken = default)
    {
        return await _http.CallAsync<AAuthIssuerMetadata>(Routes.AAuthIssuerMetadata, null, ApiRequest.Empty().NoAuth().ForDocument(), cancellationToken).ConfigureAwait(false)
               ?? throw new LumoAuthValidationException("the issuer metadata endpoint returned no body");
    }

    /// <summary>Metadata for the organization's active agents (the endpoint returns one object or an array).</summary>
    public async Task<IReadOnlyList<AAuthAgentMetadata>> DiscoverAgentsAsync(CancellationToken cancellationToken = default)
    {
        var node = await _http.CallElementAsync(Routes.AAuthAgentMetadata, null, ApiRequest.Empty().NoAuth().ForDocument(), cancellationToken).ConfigureAwait(false);
        return OneOrMany<AAuthAgentMetadata>(node, "aauth.agentMetadata");
    }

    /// <summary>A resource server's AAuth metadata from <c>{resourceUrl}/.well-known/aauth-resource</c>.</summary>
    public async Task<IReadOnlyList<AAuthResourceMetadata>> DiscoverResourceAsync(string resourceUrl, CancellationToken cancellationToken = default)
    {
        var target = resourceUrl.TrimEnd('/') + "/.well-known/aauth-resource";
        var node = await _http.SendElementAsync("GET", target, ApiRequest.Empty().NoAuth().ForDocument().ForOtherServers(), cancellationToken).ConfigureAwait(false);
        return OneOrMany<AAuthResourceMetadata>(node, target);
    }

    /// <summary>The organization's AAuth signing keys: the keys that verify issued auth tokens.</summary>
    public async Task<Jwks> JwksAsync(CancellationToken cancellationToken = default)
    {
        return await _http.CallAsync<Jwks>(Routes.AAuthJwks, null, ApiRequest.Empty().NoAuth().ForDocument(), cancellationToken).ConfigureAwait(false)
               ?? new Jwks();
    }

    // ── Internal ──────────────────────────────────────────────────────

    private static void RequireAgentToken(string? agentToken)
    {
        if (string.IsNullOrWhiteSpace(agentToken))
        {
            throw new LumoAuthValidationException(
                "an agent token is required - the /agent/token endpoint authenticates the agent through the Agent-Auth header, not the request body");
        }
    }

    private string RouteUrl(string routeName)
    {
        if (_orgId is null && _http.CustomDomain is null)
        {
            throw new LumoAuthConfigException("an org ID is required for AAuth operations - set OrgId or LUMOAUTH_ORG_ID");
        }
        return _http.BaseUrl + _http.Resolve(routeName).Path;
    }

    private Task<JsonElement?> TokenRequestAsync(Dictionary<string, object?> body, string agentToken, CancellationToken cancellationToken)
        => SignedPostAsync(RouteUrl(Routes.AAuthAgentToken), body, agentToken, cancellationToken);

    /// <summary>Signs a JSON body per the AAuth profile and posts it; the signature covers the exact bytes sent.</summary>
    private Task<JsonElement?> SignedPostAsync(string target, Dictionary<string, object?> body, string agentToken, CancellationToken cancellationToken)
    {
        var payload = Json.Encode(body);
        var headers = SignRequest("POST", target, new SignOptions { Body = payload, AgentToken = agentToken });
        return _http.SendElementAsync("POST", target, ApiRequest.Empty().WithRaw(payload).Headers(headers).NoAuth().ForOtherServers(), cancellationToken);
    }

    private static AAuthTokenResponse MapToken(JsonElement? raw)
    {
        var authToken = Json.GetString(raw, "auth_token") ?? throw new LumoAuthValidationException("the token response carried no auth_token");
        return new AAuthTokenResponse
        {
            RequestType = Json.GetString(raw, "request_type") ?? "auth",
            AuthToken = authToken,
            ExpiresIn = Json.GetInt(raw, "expires_in"),
            TokenType = Json.GetString(raw, "token_type") ?? "auth+jwt",
            RefreshToken = Json.GetString(raw, "refresh_token"),
        };
    }

    /// <summary>Recognises the 401 the server returns when a human must approve the request.</summary>
    private static AAuthTokenResponse? ConsentFromError(LumoAuthApiException e)
    {
        if (e.StatusCode != 401)
        {
            return null;
        }
        var uri = e.BodyField("authorization_uri") ?? e.BodyField("auth_url");
        var requestToken = e.BodyField("request_token");
        if (uri is null && requestToken is null)
        {
            return null;
        }
        return AAuthTokenResponse.Consent(requestToken, uri, Json.GetInt(e.Body, "expires_in"));
    }

    private static IReadOnlyList<T> OneOrMany<T>(JsonElement? node, string context) where T : class
    {
        if (node is null || node.Value.ValueKind == JsonValueKind.Null)
        {
            return Array.Empty<T>();
        }
        if (node.Value.ValueKind == JsonValueKind.Array)
        {
            return Json.ToList(node).Select(item => Json.Convert<T>(item, context)!).ToArray();
        }
        return new[] { Json.Convert<T>(node, context)! };
    }

    public void Dispose()
    {
        _privateKey.Dispose();
        if (_http.OwnsHttpClient)
        {
            _http.HttpClient.Dispose();
        }
    }
}

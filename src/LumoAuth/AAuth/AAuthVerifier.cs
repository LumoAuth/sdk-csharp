using System.Text;
using System.Text.Json;
using LumoAuth.Errors;
using LumoAuth.Internal;

namespace LumoAuth.AAuth;

/// <summary>
/// Auth-token verification for resource servers.
/// <para><see cref="VerifyAuthTokenAsync"/> checks an <c>auth+jwt</c> against the issuing
/// organization's JWKS plus <c>typ</c>, <c>iss</c>, <c>aud</c> and <c>exp</c>: the same checks the
/// LumoAuth server performs, revocation excepted. Then enforce proof-of-possession over the incoming
/// request with <see cref="AAuthClaims.VerifyProofOfPossession(IncomingRequest)"/>:</para>
/// <code>
/// var claims = await AAuthVerifier.VerifyAuthTokenAsync(bearer, new VerifyOptions(issuer, "https://api.example.com"));
/// claims.VerifyProofOfPossession(new IncomingRequest(method, uri, headers, body));
/// </code>
/// HMAC and "none" algorithms are always rejected, and the algorithm must match the key type
/// published in the JWKS.
/// </summary>
public static class AAuthVerifier
{
    public static async Task<AAuthClaims> VerifyAuthTokenAsync(string token, VerifyOptions options, CancellationToken cancellationToken = default)
    {
        if (options is null || string.IsNullOrWhiteSpace(options.Issuer))
        {
            throw new LumoAuthConfigException("issuer is required to verify an auth token");
        }
        if (string.IsNullOrWhiteSpace(options.Resource))
        {
            throw new LumoAuthConfigException("resource is required to verify an auth token");
        }
        var parts = token?.Split('.') ?? Array.Empty<string>();
        if (parts.Length != 3)
        {
            throw new LumoAuthValidationException("invalid JWT: expected three dot-separated segments");
        }

        var header = DecodeSegment(parts[0]);
        if (Json.GetString(header, "typ") != "auth+jwt")
        {
            throw new LumoAuthValidationException($"unexpected token type \"{Json.GetString(header, "typ")}\": expected auth+jwt");
        }
        var alg = Json.GetString(header, "alg");
        var kid = Json.GetString(header, "kid");
        if (alg is null || kid is null)
        {
            throw new LumoAuthValidationException("the JOSE header is missing alg or kid");
        }

        var claims = DecodeSegment(parts[1]);
        // Check the issuer before fetching anything from it.
        if (Json.GetString(claims, "iss") != options.Issuer)
        {
            throw new LumoAuthValidationException($"untrusted issuer \"{Json.GetString(claims, "iss")}\"");
        }

        var jwks = options.Jwks ?? await FetchIssuerJwksAsync(options.Issuer, options.HttpClient, cancellationToken).ConfigureAwait(false);
        var jwk = jwks.Find(kid)
                  ?? (options.Cache is { } cache ? await cache.FindAsync(kid, cancellationToken).ConfigureAwait(false) : null)
                  ?? throw new LumoAuthValidationException($"no key with kid \"{kid}\" in the issuer JWKS");
        if (!AAuthPublicKey.AlgMatchesKeyType(alg, jwk.Kty))
        {
            throw new LumoAuthValidationException($"algorithm {alg} is incompatible with key type {jwk.Kty}");
        }
        if (!string.IsNullOrEmpty(jwk.Alg) && jwk.Alg != alg)
        {
            throw new LumoAuthValidationException($"algorithm {alg} does not match the key's declared alg {jwk.Alg}");
        }

        byte[] signature;
        try
        {
            signature = Base64Url.Decode(parts[2]);
        }
        catch (FormatException e)
        {
            throw new LumoAuthValidationException($"could not decode the JWT signature: {e.Message}", e);
        }
        var signingInput = Encoding.ASCII.GetBytes(parts[0] + "." + parts[1]);
        using (var key = jwk.ToPublicKey())
        {
            if (!key.VerifyJws(alg, signingInput, signature))
            {
                throw new LumoAuthValidationException("signature verification failed");
            }
        }

        // Temporal and audience checks come after the signature, as on the server: never trust
        // claim values from an unverified token.
        var exp = LongClaim(claims, "exp");
        if (exp == 0)
        {
            throw new LumoAuthValidationException("the token has no exp claim");
        }
        if ((DateTimeOffset.UtcNow - options.ClockSkew).ToUnixTimeSeconds() > exp)
        {
            throw new LumoAuthValidationException("the auth token has expired");
        }
        var audience = Audience(Json.GetProperty(claims, "aud"));
        if (audience != options.Resource)
        {
            throw new LumoAuthValidationException($"invalid audience \"{audience}\": this resource is \"{options.Resource}\"");
        }
        var confirmation = ConfirmationKey(Json.GetProperty(claims, "cnf"))
                           ?? throw new LumoAuthValidationException("the token has no cnf.jwk claim, so it cannot be bound to a key");

        var act = Json.GetProperty(claims, "act");
        return new AAuthClaims
        {
            Issuer = Json.GetString(claims, "iss"),
            Audience = audience,
            Expires = exp,
            IssuedAt = LongClaim(claims, "iat"),
            Jti = Json.GetString(claims, "jti"),
            Subject = Json.GetString(claims, "sub"),
            Agent = Json.GetString(claims, "agent"),
            AgentDelegate = Json.GetString(claims, "agent_delegate"),
            Scope = Json.GetString(claims, "scope"),
            Confirmation = confirmation,
            Act = act is { ValueKind: JsonValueKind.Object } ? act : null,
            Raw = claims,
        };
    }

    /// <summary>
    /// Reads the AAuth issuer of an organization that has a custom domain. The AAuth issuer keeps
    /// the platform form on every host (<c>https://app.lumoauth.dev/orgs/acme-corp/api/v1</c>), so
    /// it is never derived from the domain: this call reads the <c>issuer</c> member of the issuer
    /// metadata document at <c>{customDomain}/api/v1/.well-known/aauth-issuer</c>. Read it once and
    /// keep it, for example in a <see cref="JwksCache"/>:
    /// <code>
    /// var keys = new JwksCache(await AAuthVerifier.DiscoverIssuerAsync("auth.acme.com"));
    /// </code>
    /// </summary>
    /// <exception cref="LumoAuthConfigException">the custom domain is empty or malformed</exception>
    /// <exception cref="LumoAuthValidationException">the document names no issuer</exception>
    public static async Task<string> DiscoverIssuerAsync(string customDomain, HttpClient? httpClient = null, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(customDomain))
        {
            throw new LumoAuthConfigException("a custom domain is required to read the AAuth issuer from it");
        }
        var transport = new HttpTransport(new HttpTransport.Config(null, null, null, null, null, httpClient, false, null, null) { CustomDomain = customDomain });
        try
        {
            return await DiscoverIssuerAsync(transport, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            if (transport.OwnsHttpClient)
            {
                transport.HttpClient.Dispose();
            }
        }
    }

    /// <summary>The <c>issuer</c> member of the AAuth issuer metadata document that the transport's organization serves.</summary>
    internal static async Task<string> DiscoverIssuerAsync(HttpTransport transport, CancellationToken cancellationToken)
    {
        var metadata = await transport.CallAsync<AAuthIssuerMetadata>(Routes.AAuthIssuerMetadata, null, ApiRequest.Empty().NoAuth().ForDocument(), cancellationToken).ConfigureAwait(false);
        var issuer = metadata?.Issuer?.Trim();
        if (string.IsNullOrEmpty(issuer)
            || !Uri.TryCreate(issuer, UriKind.Absolute, out var uri)
            || (uri.Scheme != Uri.UriSchemeHttps && uri.Scheme != Uri.UriSchemeHttp))
        {
            throw new LumoAuthValidationException("the AAuth issuer metadata names no issuer");
        }
        return issuer;
    }

    /// <summary>Retrieves an AAuth issuer's signing keys from <c>{issuer}/aauth/jwks.json</c>.</summary>
    public static async Task<Jwks> FetchIssuerJwksAsync(string issuer, HttpClient? httpClient = null, CancellationToken cancellationToken = default)
    {
        var transport = new HttpTransport(new HttpTransport.Config(issuer, null, null, null, null, httpClient, false, null, null));
        try
        {
            var jwks = await transport.SendAsync<Jwks>("GET", "/aauth/jwks.json", ApiRequest.Empty().NoAuth().ForDocument(), cancellationToken).ConfigureAwait(false);
            if (jwks is null || jwks.Keys.Count == 0)
            {
                throw new LumoAuthValidationException("the issuer JWKS contains no keys");
            }
            return jwks;
        }
        finally
        {
            if (transport.OwnsHttpClient)
            {
                transport.HttpClient.Dispose();
            }
        }
    }

    // ── Internal ──────────────────────────────────────────────────────

    internal static JsonElement DecodeSegment(string segment)
    {
        byte[] decoded;
        try
        {
            decoded = Base64Url.Decode(segment);
        }
        catch (FormatException e)
        {
            throw new LumoAuthValidationException($"could not base64url-decode the JWT segment: {e.Message}", e);
        }
        var parsed = Json.Parse(decoded, "JWT segment");
        if (parsed.ValueKind != JsonValueKind.Object || !parsed.EnumerateObject().Any())
        {
            throw new LumoAuthValidationException("could not decode the JWT segment as a JSON object");
        }
        return parsed;
    }

    private static string Audience(JsonElement? aud)
    {
        if (aud is { ValueKind: JsonValueKind.String } s)
        {
            return s.GetString() ?? "";
        }
        if (aud is { ValueKind: JsonValueKind.Array } list && list.GetArrayLength() == 1 && list[0].ValueKind == JsonValueKind.String)
        {
            return list[0].GetString() ?? "";
        }
        return aud is null || aud.Value.ValueKind == JsonValueKind.Null ? "" : aud.Value.ToString();
    }

    private static Jwk? ConfirmationKey(JsonElement? cnf)
    {
        var jwk = Json.GetProperty(cnf, "jwk");
        if (jwk is not { ValueKind: JsonValueKind.Object })
        {
            return null;
        }
        var key = Json.Convert<Jwk>(jwk, "cnf.jwk");
        return string.IsNullOrEmpty(key?.Kty) ? null : key;
    }

    private static long LongClaim(JsonElement claims, string name)
    {
        return claims.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.Number && value.TryGetInt64(out var number) ? number : 0;
    }
}

/// <summary>
/// Caches an issuer's JWKS for a TTL, so a busy resource server verifies tokens without fetching
/// keys on every request. Thread-safe.
/// </summary>
public sealed class JwksCache
{
    private readonly string _issuer;
    private readonly HttpClient? _httpClient;
    private readonly Tokens.KeyCache _cache;

    /// <summary>A cache for one issuer. The TTL is ten minutes when it is null, not positive or longer than that.</summary>
    public JwksCache(string issuer, TimeSpan? ttl = null, HttpClient? httpClient = null)
        : this(issuer, ttl, httpClient, null)
    {
    }

    /// <param name="timeProvider">The clock. Null means the system clock.</param>
    public JwksCache(string issuer, TimeSpan? ttl, HttpClient? httpClient, TimeProvider? timeProvider)
    {
        _issuer = issuer ?? throw new ArgumentNullException(nameof(issuer));
        _httpClient = httpClient;
        _cache = new Tokens.KeyCache(() => AAuthVerifier.FetchIssuerJwksAsync(_issuer, _httpClient), ttl, timeProvider);
    }

    public string Issuer => _issuer;

    /// <summary>
    /// The cached key set, fetched when absent or stale. When a new fetch fails, the old keys stay in use until one hour
    /// after the last fetch that succeeded. After that the exception of the fetch is thrown.
    /// </summary>
    public Task<Jwks> GetAsync(CancellationToken cancellationToken = default) => _cache.GetAsync(cancellationToken);

    /// <summary>The key with this <c>kid</c>. An unknown one causes one new fetch, at most every 30 seconds.</summary>
    internal Task<Jwk?> FindAsync(string kid, CancellationToken cancellationToken) => _cache.FindAsync(kid, cancellationToken);

    /// <summary>
    /// Drops the cached keys, forcing the next <see cref="GetAsync"/> to refetch. An unknown <c>kid</c> needs no call:
    /// with the options of <see cref="VerifyOptionsAsync"/> the verifier fetches the keys again by itself.
    /// </summary>
    public void Invalidate() => _cache.Invalidate();

    /// <summary>Verify options for this issuer that use the cached keys.</summary>
    public async Task<VerifyOptions> VerifyOptionsAsync(string resource, CancellationToken cancellationToken = default)
    {
        return new VerifyOptions(_issuer, resource) { Jwks = await GetAsync(cancellationToken).ConfigureAwait(false), HttpClient = _httpClient, Cache = this };
    }
}

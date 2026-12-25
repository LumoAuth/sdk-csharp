using LumoAuth.AAuth;
using LumoAuth.Errors;
using LumoAuth.Internal;

namespace LumoAuth.Tokens;

/// <summary>
/// The signing keys of an organization's OAuth and OpenID Connect issuer, read from its discovery document
/// (<c>{issuer}/.well-known/openid-configuration</c>, on a custom domain <c>{domain}/api/v1/.well-known/openid-configuration</c>)
/// and its <c>jwks_uri</c>, and cached. A <c>kid</c> that the cache does not know causes one new fetch, at most every
/// 30 seconds, so a rotated key is found without a restart. Thread-safe; share one per issuer.
/// <code>
/// var keys = IssuerKeySet.For(lumo);                        // the issuer of a configured client
/// var keys = new IssuerKeySet("https://app.lumoauth.dev/orgs/acme-corp/api/v1");
/// </code>
/// These are not the AAuth keys: <see cref="JwksCache"/> holds those.
/// </summary>
public sealed class IssuerKeySet
{
    /// <summary>The shortest time between two fetches for an unknown <c>kid</c>.</summary>
    public static readonly TimeSpan MinRefetchInterval = TimeSpan.FromSeconds(30);

    private readonly HttpTransport? _transport;
    private readonly HttpClient? _httpClient;
    private readonly string _metadataBase;
    private readonly TimeSpan _ttl;
    private readonly TimeProvider _time;
    private readonly bool _pinned;
    private readonly SemaphoreSlim _lock = new(1, 1);
    private Jwks? _keys;
    private string? _jwksUri;
    private DateTimeOffset _fetchedAt = DateTimeOffset.MinValue;

    /// <summary>
    /// A key set for an issuer. On a custom domain pass the bare domain as <paramref name="issuer"/> and set
    /// <paramref name="customDomain"/>; the documents are then read below <c>{domain}/api/v1</c>.
    /// <paramref name="keys"/> pins the keys (no fetch at all).
    /// </summary>
    /// <exception cref="LumoAuthConfigException">the issuer is not an http(s) URL, or the two values disagree</exception>
    public IssuerKeySet(string? issuer, string? customDomain = null, HttpClient? httpClient = null, TimeSpan? ttl = null, Jwks? keys = null, TimeProvider? timeProvider = null)
    {
        (Issuer, _metadataBase) = Resolve(issuer, customDomain);
        _httpClient = httpClient;
        _ttl = ttl is { } t && t > TimeSpan.Zero ? t : TimeSpan.FromHours(1);
        _time = timeProvider ?? TimeProvider.System;
        if (keys is not null)
        {
            _keys = keys;
            _pinned = true;
        }
    }

    private IssuerKeySet(HttpTransport transport, TimeProvider? timeProvider)
    {
        _transport = transport;
        Issuer = transport.Issuer;
        _metadataBase = transport.CustomDomain is { } domain ? domain + "/api/v1" : Issuer;
        _ttl = TimeSpan.FromHours(1);
        _time = timeProvider ?? TimeProvider.System;
    }

    /// <summary>The key set of the organization that <paramref name="lumo"/> is configured for (custom domain aware), fetched with its HTTP client.</summary>
    public static IssuerKeySet For(LumoAuthClient lumo, TimeProvider? timeProvider = null)
    {
        ArgumentNullException.ThrowIfNull(lumo);
        return new IssuerKeySet(lumo.Transport, timeProvider);
    }

    internal static IssuerKeySet For(HttpTransport transport) => new(transport, null);

    /// <summary>The issuer identifier: the <c>iss</c> of the organization's tokens.</summary>
    public string Issuer { get; }

    /// <summary>The cached keys, fetched when absent or older than the TTL (one hour by default).</summary>
    public async Task<Jwks> GetAsync(CancellationToken cancellationToken = default)
    {
        if (_keys is { } cached && (_pinned || _time.GetUtcNow() - _fetchedAt < _ttl))
        {
            return cached;
        }
        await _lock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (_keys is { } again && (_pinned || _time.GetUtcNow() - _fetchedAt < _ttl))
            {
                return again;
            }
            return await RefreshAsync(cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            _lock.Release();
        }
    }

    /// <summary>
    /// The key with <paramref name="kid"/>; without a <c>kid</c>, the only key of the set. An unknown <c>kid</c> fetches the
    /// set again (throttled). Null when no key fits.
    /// </summary>
    /// <exception cref="LumoAuthTokenException">the keys cannot be fetched (<c>TOKEN_KEYS_UNAVAILABLE</c>)</exception>
    public async Task<Jwk?> FindAsync(string? kid, CancellationToken cancellationToken = default)
    {
        var keys = await GetAsync(cancellationToken).ConfigureAwait(false);
        var key = Lookup(keys, kid);
        if (key is not null || _pinned || _time.GetUtcNow() - _fetchedAt < MinRefetchInterval)
        {
            return key;
        }
        await _lock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (_time.GetUtcNow() - _fetchedAt < MinRefetchInterval)
            {
                return Lookup(_keys ?? keys, kid);
            }
            return Lookup(await RefreshAsync(cancellationToken).ConfigureAwait(false), kid);
        }
        finally
        {
            _lock.Release();
        }
    }

    /// <summary>Drops the cached keys, so the next call fetches them.</summary>
    public void Invalidate()
    {
        if (!_pinned)
        {
            _keys = null;
            _fetchedAt = DateTimeOffset.MinValue;
        }
    }

    private static Jwk? Lookup(Jwks keys, string? kid)
    {
        if (kid is not null)
        {
            return keys.Find(kid);
        }
        return keys.Keys.Count == 1 ? keys.Keys[0] : null;
    }

    private async Task<Jwks> RefreshAsync(CancellationToken cancellationToken)
    {
        _fetchedAt = _time.GetUtcNow();
        try
        {
            _jwksUri ??= await DiscoverAsync(cancellationToken).ConfigureAwait(false);
            var keys = await GetJsonAsync<Jwks>(_jwksUri, cancellationToken).ConfigureAwait(false);
            if (keys is null || keys.Keys.Count == 0)
            {
                throw new LumoAuthTokenException("the issuer's key set has no keys", LumoAuthTokenException.Reasons.KeysUnavailable);
            }
            _keys = keys;
            return keys;
        }
        catch (Exception e) when (e is LumoAuthApiException or LumoAuthNetworkException or LumoAuthValidationException and not LumoAuthTokenException)
        {
            throw new LumoAuthTokenException($"cannot read the issuer's signing keys: {e.Message}", LumoAuthTokenException.Reasons.KeysUnavailable, innerException: e);
        }
    }

    private async Task<string> DiscoverAsync(CancellationToken cancellationToken)
    {
        var document = await GetJsonAsync<System.Text.Json.JsonElement?>(_metadataBase + "/.well-known/openid-configuration", cancellationToken).ConfigureAwait(false);
        var issuer = Json.GetString(document, "issuer");
        if (issuer is not null && issuer.TrimEnd('/') != Issuer.TrimEnd('/'))
        {
            throw new LumoAuthConfigException($"the discovery document names the issuer {issuer}, not {Issuer}");
        }
        return Json.GetString(document, "jwks_uri") ?? _metadataBase + "/.well-known/jwks.json";
    }

    private async Task<T?> GetJsonAsync<T>(string url, CancellationToken cancellationToken)
    {
        var transport = _transport ?? new HttpTransport(new HttpTransport.Config(_metadataBase, null, null, null, null, _httpClient, false, null, null));
        try
        {
            var element = await transport.SendElementAsync("GET", url, ApiRequest.Empty().NoAuth().ForOtherServers(), cancellationToken).ConfigureAwait(false);
            if (typeof(T) == typeof(System.Text.Json.JsonElement?))
            {
                return (T?)(object?)element;
            }
            return element is { } e ? System.Text.Json.JsonSerializer.Deserialize<T>(e, Json.Options) : default;
        }
        finally
        {
            if (_transport is null && transport.OwnsHttpClient)
            {
                transport.HttpClient.Dispose();
            }
        }
    }

    /// <summary>The issuer to trust and the base address of its documents.</summary>
    internal static (string Issuer, string MetadataBase) Resolve(string? issuer, string? customDomain)
    {
        var domain = CustomDomain.Normalize(customDomain);
        if (domain is not null)
        {
            if (!string.IsNullOrWhiteSpace(issuer) && issuer.TrimEnd('/') != domain)
            {
                throw new LumoAuthConfigException($"issuer and custom domain disagree: on a custom domain the issuer is the domain itself ({domain}); pass the custom domain alone");
            }
            return (domain, domain + "/api/v1");
        }
        if (string.IsNullOrWhiteSpace(issuer) || !Uri.TryCreate(issuer, UriKind.Absolute, out var uri) || (uri.Scheme != Uri.UriSchemeHttps && uri.Scheme != Uri.UriSchemeHttp))
        {
            throw new LumoAuthConfigException("issuer must be the organization's issuer URL, for example https://app.lumoauth.dev/orgs/acme-corp/api/v1");
        }
        var trimmed = issuer.TrimEnd('/');
        return (trimmed, trimmed);
    }
}

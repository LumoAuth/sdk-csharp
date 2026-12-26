using System.Text.Json;
using LumoAuth.AAuth;
using LumoAuth.Errors;
using LumoAuth.Internal;
using LumoAuth.Jose;

namespace LumoAuth.Tokens;

/// <summary>What an <see cref="AccessTokenVerifier"/> trusts and requires.</summary>
public sealed record AccessTokenVerifierOptions
{
    /// <summary>The organization's issuer, for example <c>https://app.lumoauth.dev/orgs/acme-corp/api/v1</c>. Leave it out with <see cref="CustomDomain"/>.</summary>
    public string? Issuer { get; init; }

    /// <summary>The organization's custom domain (<c>auth.acme.com</c>). The issuer is then the bare domain, and only that one.</summary>
    public string? CustomDomain { get; init; }

    /// <summary>This API's resource URI. The token's <c>aud</c> must contain it. Required.</summary>
    public required string Resource { get; init; }

    /// <summary>The issuer's keys, when you pin them. Default: read from discovery and cached (see <see cref="IssuerKeySet"/>).</summary>
    public Jwks? Jwks { get; init; }

    /// <summary>A key set to share between verifiers of one issuer.</summary>
    public IssuerKeySet? Keys { get; init; }

    /// <summary>The HTTP client for discovery and the key set.</summary>
    public HttpClient? HttpClient { get; init; }

    /// <summary>Leeway for <c>exp</c>, <c>nbf</c> and a proof's <c>iat</c> in the future. Default: 60 seconds.</summary>
    public TimeSpan ClockSkew { get; init; } = TimeSpan.FromSeconds(60);

    /// <summary>Refuse tokens that are not DPoP-bound (no <c>cnf.jkt</c>).</summary>
    public bool RequireDpop { get; init; }

    /// <summary>
    /// How old a DPoP proof may be. Default: 60 seconds. You may raise it up to 300 seconds, LumoAuth's own value. The
    /// verifier refuses a higher value when it is created. A proof may be at most 60 seconds ahead of this clock,
    /// whatever <see cref="ClockSkew"/> is.
    /// </summary>
    public TimeSpan ProofMaxAge { get; init; } = TimeSpan.FromSeconds(AccessTokenVerifier.ProofMaxAgeDefaultSeconds);

    /// <summary>Where proof <c>jti</c> values are remembered. Default: in memory, per verifier. Use a shared one behind a load balancer.</summary>
    public IDpopReplayCache? ReplayCache { get; init; }

    /// <summary>The clock. Default: the system clock.</summary>
    public TimeProvider? TimeProvider { get; init; }
}

/// <summary>The DPoP side of an incoming request, for the binding check of a DPoP-bound token.</summary>
/// <param name="Method">the request method</param>
/// <param name="Url">the full public URL of the request (behind a proxy, the address the client used)</param>
/// <param name="Proof">the <c>DPoP</c> header, or null</param>
/// <param name="Scheme">the scheme of the <c>Authorization</c> header: <c>DPoP</c> or <c>Bearer</c></param>
public sealed record DpopRequest(string Method, string Url, string? Proof, string Scheme)
{
    /// <summary>The nonce that this API expects in the proof, when it hands out nonces.</summary>
    public string? Nonce { get; init; }

    /// <summary>The DPoP side of a request from its method, URL, <c>Authorization</c> and <c>DPoP</c> headers.</summary>
    public static DpopRequest FromHeaders(string method, string url, string? authorization, string? dpopHeader)
    {
        var scheme = AccessTokenVerifier.ParseAuthorization(authorization)?.Scheme ?? "Bearer";
        return new DpopRequest(method, url, string.IsNullOrWhiteSpace(dpopHeader) ? null : dpopHeader, scheme);
    }

    private bool PrintMembers(System.Text.StringBuilder builder)
    {
        builder.Append("Method = ").Append(Method).Append(", Url = ").Append(Url).Append(", Proof = ").Append(Models.ModelHelpers.Presence(Proof)).Append(", Scheme = ").Append(Scheme);
        return true;
    }
}

/// <summary>Remembers DPoP proof <c>jti</c> values for the replay check.</summary>
public interface IDpopReplayCache
{
    /// <summary>Records <paramref name="key"/> for <paramref name="ttl"/>. True when it was new, false when it was seen before (a replay).</summary>
    bool TryAdd(string key, TimeSpan ttl);
}

/// <summary>
/// An in-process <see cref="IDpopReplayCache"/> with a size bound. Thread-safe: of two calls with one key at the same
/// time, one gets true. A cache that is full of keys that have not expired answers false for a new one, so the proof is
/// refused. It never forgets a key early to make room, because a proof with a forgotten key could be used again.
/// </summary>
public sealed class InMemoryDpopReplayCache : IDpopReplayCache
{
    private readonly object _gate = new();
    private readonly HashSet<string> _seen = new(StringComparer.Ordinal);
    private readonly PriorityQueue<string, DateTimeOffset> _expiry = new();
    private readonly int _maxEntries;
    private readonly TimeProvider _time;

    public InMemoryDpopReplayCache(int maxEntries = 100_000, TimeProvider? timeProvider = null)
    {
        _maxEntries = maxEntries > 0 ? maxEntries : 100_000;
        _time = timeProvider ?? TimeProvider.System;
    }

    public bool TryAdd(string key, TimeSpan ttl)
    {
        ArgumentNullException.ThrowIfNull(key);
        lock (_gate)
        {
            var now = _time.GetUtcNow();
            while (_expiry.TryPeek(out var oldest, out var until) && until <= now)
            {
                _expiry.Dequeue();
                _seen.Remove(oldest);
            }
            if (_seen.Count >= _maxEntries || !_seen.Add(key))
            {
                return false;
            }
            _expiry.Enqueue(key, now + ttl);
            return true;
        }
    }
}

/// <summary>The checked claims of a LumoAuth access token.</summary>
public sealed record AccessTokenClaims
{
    /// <summary><c>agent_agt_…</c> for an agent, the user ID for a user or a delegated token.</summary>
    public string Subject { get; init; } = "";
    public string Issuer { get; init; } = "";
    public IReadOnlyList<string> Audiences { get; init; } = Array.Empty<string>();
    public DateTimeOffset ExpiresAt { get; init; }
    public DateTimeOffset? IssuedAt { get; init; }
    public DateTimeOffset? NotBefore { get; init; }
    public string? Jti { get; init; }
    public string? ClientId { get; init; }

    /// <summary>The granted scope values.</summary>
    public IReadOnlyList<string> Scopes { get; init; } = Array.Empty<string>();

    /// <summary>True for an agent's token (<c>is_agent</c>).</summary>
    public bool IsAgent { get; init; }

    /// <summary>The agent's capabilities, when the token carries them.</summary>
    public IReadOnlyList<string> Capabilities { get; init; } = Array.Empty<string>();

    /// <summary>The RFC 8693 actor of a delegated token, with earlier actors nested under <c>act</c>.</summary>
    public JsonElement? Act { get; init; }

    /// <summary>The confirmation claim (<c>cnf</c>), for a key-bound token.</summary>
    public JsonElement? Cnf { get; init; }

    /// <summary><c>token_use</c>, when set.</summary>
    public string? TokenUse { get; init; }

    /// <summary>Every claim.</summary>
    public JsonElement Claims { get; init; }

    /// <summary>The JOSE header.</summary>
    public JsonElement Header { get; init; }

    /// <summary>True when the token acts for someone (it has an <c>act</c> claim).</summary>
    public bool IsDelegated => Act is { ValueKind: JsonValueKind.Object };

    /// <summary>The acting party of a delegated token (<c>act.sub</c>), or null.</summary>
    public string? Actor => Json.GetString(Act, "sub");

    /// <summary>The agent that made the call: <c>act.sub</c> of a delegated token, else <see cref="Subject"/>.</summary>
    public string CallerAgent => Actor ?? Subject;

    /// <summary>The agent ID (<c>agt_…</c>) when an agent made the call, else null.</summary>
    public string? AgentId
    {
        get
        {
            var caller = CallerAgent;
            return caller.StartsWith("agent_", StringComparison.Ordinal) ? caller["agent_".Length..] : IsAgent ? caller : null;
        }
    }

    /// <summary>The <c>cnf.jkt</c> thumbprint of a DPoP-bound token, or null.</summary>
    public string? DpopThumbprint => Json.GetString(Cnf, "jkt");

    /// <summary>Whether the token is bound to a DPoP key.</summary>
    public bool IsDpopBound => DpopThumbprint is not null;

    /// <summary>Whether the token grants <paramref name="scope"/> (exact match, as OAuth compares scopes).</summary>
    public bool HasScope(string scope) => Scopes.Contains(scope, StringComparer.Ordinal);

    /// <summary>The scopes of <paramref name="required"/> that the token lacks.</summary>
    public IReadOnlyList<string> MissingScopes(IEnumerable<string> required) => required.Where(s => !HasScope(s)).ToArray();

    /// <summary>Whether the agent's capabilities cover <paramref name="capability"/>, as the server matches them.</summary>
    public bool HasCapability(string capability) => AgentCapability.AnyCovers(Capabilities, capability);

    /// <summary>The RFC 9396 <c>authorization_details</c> of the token, when it carries them.</summary>
    public IReadOnlyList<JsonElement> AuthorizationDetails => Json.ToList(Json.GetProperty(Claims, "authorization_details"));

    private bool PrintMembers(System.Text.StringBuilder builder) => Models.ModelHelpers.PrintWithoutJson(this, builder);
}

/// <summary>
/// Verifies LumoAuth access tokens (<c>at+jwt</c>, RFC 9068) locally, for an MCP server or any API that receives them,
/// instead of asking UserInfo. One verifier per API; it is thread-safe and caches the issuer's keys.
/// <code>
/// var verifier = new AccessTokenVerifier(new AccessTokenVerifierOptions
/// {
///     Issuer = "https://app.lumoauth.dev/orgs/acme-corp/api/v1",
///     Resource = "https://mcp.example.com/mcp",
/// });
/// AccessTokenClaims claims = await verifier.VerifyAsync(token, DpopRequest.FromHeaders(method, url, authorization, dpopHeader));
/// if (!claims.HasScope("invoices:read")) { /* 403 insufficient_scope */ }
/// </code>
/// Checks, in order: compact JWS; <c>typ</c> is <c>at+jwt</c> (or <c>application/at+jwt</c>); <c>alg</c> is RS*, PS* or
/// ES* (never <c>none</c> or HMAC); the <c>kid</c> is in the issuer's key set and fits the algorithm; the signature;
/// <c>iss</c>; <c>aud</c> contains the resource; <c>exp</c> and <c>nbf</c> with the clock skew; a <c>sub</c>; a test token
/// (<c>token_use=test</c>) is refused; and for a DPoP-bound token (<c>cnf.jkt</c>) the proof of the request: the DPoP
/// scheme, <c>typ</c>, signature, the key's thumbprint, <c>htm</c>, <c>htu</c>, <c>iat</c>, <c>ath</c>, the nonce when one is
/// expected, and a <c>jti</c> seen only once. A <c>cnf</c> without a <c>jkt</c> is refused, because the verifier cannot
/// check that binding. Every refusal is a <see cref="LumoAuthTokenException"/>; revocation before
/// <c>exp</c> is not checked (use introspection for that).
/// </summary>
public sealed class AccessTokenVerifier
{
    private static readonly string[] TokenAlgorithms = { "RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512" };

    private readonly AccessTokenVerifierOptions _options;
    private readonly IssuerKeySet _keys;
    private readonly IDpopReplayCache _replay;
    private readonly TimeProvider _time;

    /// <exception cref="LumoAuthConfigException">no resource, or no (or a malformed) issuer</exception>
    public AccessTokenVerifier(AccessTokenVerifierOptions options)
    {
        _options = options ?? throw new ArgumentNullException(nameof(options));
        if (string.IsNullOrWhiteSpace(options.Resource))
        {
            throw new LumoAuthConfigException("the resource (this API's URI, the token's aud) is required");
        }
        _time = options.TimeProvider ?? TimeProvider.System;
        _keys = options.Keys ?? new IssuerKeySet(options.Issuer, options.CustomDomain, options.HttpClient, keys: options.Jwks, timeProvider: _time);
        Issuer = _keys.Issuer;
        _replay = options.ReplayCache ?? new InMemoryDpopReplayCache(timeProvider: _time);
        var maxAge = (long)Math.Ceiling(options.ProofMaxAge.TotalSeconds);
        if (maxAge > ProofMaxAgeLimitSeconds)
        {
            // Refused, not cut: a wrong value must not leave a wider window than the one that the developer expects to see fail.
            throw new LumoAuthConfigException(
                $"ProofMaxAge is at most {ProofMaxAgeLimitSeconds} seconds, the value that LumoAuth itself uses. The default is {ProofMaxAgeDefaultSeconds} seconds");
        }
        _proofMaxAge = maxAge <= 0 ? ProofMaxAgeDefaultSeconds : maxAge;
        _proofFutureSkew = Math.Clamp((long)options.ClockSkew.TotalSeconds, 0, ProofFutureSkewSeconds);
    }

    /// <summary>The default age of a DPoP proof, in seconds.</summary>
    public const int ProofMaxAgeDefaultSeconds = 60;

    /// <summary>The highest age of a DPoP proof that an option can set, in seconds: LumoAuth's own value.</summary>
    public const int ProofMaxAgeLimitSeconds = 300;

    /// <summary>How far ahead of this clock the <c>iat</c> of a DPoP proof may be at most, in seconds.</summary>
    public const int ProofFutureSkewSeconds = 60;

    /// <summary>The shortest and the longest <c>jti</c> of a DPoP proof, in characters.</summary>
    internal const int JtiMinCharacters = 16, JtiMaxCharacters = 512;

    private readonly long _proofMaxAge;
    private readonly long _proofFutureSkew;

    /// <summary>The issuer that tokens must name.</summary>
    public string Issuer { get; }

    /// <summary>The resource that tokens must be for.</summary>
    public string Resource => _options.Resource;

    /// <summary>Splits an <c>Authorization</c> header into its scheme and token; null for anything other than <c>Bearer</c> or <c>DPoP</c>.</summary>
    public static (string Scheme, string Token)? ParseAuthorization(string? authorization)
    {
        if (string.IsNullOrWhiteSpace(authorization))
        {
            return null;
        }
        var space = authorization.IndexOf(' ', StringComparison.Ordinal);
        if (space <= 0)
        {
            return null;
        }
        var scheme = authorization[..space];
        var token = authorization[(space + 1)..].Trim();
        return token.Length > 0 && (scheme.Equals("Bearer", StringComparison.OrdinalIgnoreCase) || scheme.Equals(DpopProofSigner.Scheme, StringComparison.OrdinalIgnoreCase))
            ? (scheme, token)
            : null;
    }

    /// <summary>
    /// True for <c>at+jwt</c>, the form that LumoAuth writes, and for <c>application/at+jwt</c>, the long name of the
    /// same type in RFC 9068. No other value is an access token: another spelling in capitals is refused too.
    /// </summary>
    internal static bool IsAccessTokenType(string? typ) => typ is "at+jwt" or "application/at+jwt";

    /// <summary>Verifies <paramref name="token"/>; <paramref name="dpop"/> is required for a DPoP-bound token.</summary>
    /// <exception cref="LumoAuthTokenException">the token (or its proof) is refused; <see cref="LumoAuthTokenException.Reason"/> says why</exception>
    public async Task<AccessTokenClaims> VerifyAsync(string token, DpopRequest? dpop = null, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(token))
        {
            throw new LumoAuthTokenException("no access token", LumoAuthTokenException.Reasons.Missing);
        }
        var now = _time.GetUtcNow().ToUnixTimeSeconds();
        var skew = (long)_options.ClockSkew.TotalSeconds;
        Jws.Parts parts;
        try
        {
            parts = Jws.Decode(token);
        }
        catch (LumoAuthValidationException e)
        {
            throw new LumoAuthTokenException("malformed access token: " + e.Message, LumoAuthTokenException.Reasons.Malformed, innerException: e);
        }
        var typ = parts.Type;
        if (!IsAccessTokenType(typ))
        {
            throw new LumoAuthTokenException($"the token's typ must be at+jwt, not {typ ?? "(none)"}", LumoAuthTokenException.Reasons.WrongType);
        }
        var alg = parts.Algorithm;
        if (alg is null || !TokenAlgorithms.Contains(alg))
        {
            throw new LumoAuthTokenException($"the token's alg {alg ?? "(none)"} is not allowed (RS*, PS* or ES*)", LumoAuthTokenException.Reasons.BadAlgorithm);
        }
        var key = await _keys.FindAsync(parts.KeyId, cancellationToken).ConfigureAwait(false)
                  ?? throw new LumoAuthTokenException($"no signing key with kid \"{parts.KeyId}\" in the issuer's keys", LumoAuthTokenException.Reasons.UnknownKey);
        if (!Jws.KeyFits(key, alg))
        {
            throw new LumoAuthTokenException($"the signing key does not fit alg {alg}", LumoAuthTokenException.Reasons.BadAlgorithm);
        }
        if (!Jws.Verify(parts, key, TokenAlgorithms))
        {
            throw new LumoAuthTokenException("the token's signature is invalid", LumoAuthTokenException.Reasons.BadSignature);
        }

        var claims = parts.Payload;
        var iss = Json.GetString(claims, "iss");
        if (iss is null || iss.TrimEnd('/') != Issuer.TrimEnd('/'))
        {
            throw new LumoAuthTokenException($"the token's issuer {iss ?? "(none)"} is not {Issuer}", LumoAuthTokenException.Reasons.WrongIssuer);
        }
        var audiences = Jws.Audiences(claims);
        if (!audiences.Contains(_options.Resource, StringComparer.Ordinal))
        {
            throw new LumoAuthTokenException($"the token is not for {_options.Resource}", LumoAuthTokenException.Reasons.WrongAudience);
        }
        if (Jws.NumberClaim(claims, "exp") is not { } exp)
        {
            throw new LumoAuthTokenException("the token has no exp claim", LumoAuthTokenException.Reasons.MissingClaim);
        }
        if (now - skew >= exp)
        {
            throw new LumoAuthTokenException("the token has expired", LumoAuthTokenException.Reasons.Expired);
        }
        var nbf = Jws.NumberClaim(claims, "nbf");
        if (claims.TryGetProperty("nbf", out var rawNbf) && nbf is null && rawNbf.ValueKind != JsonValueKind.Null)
        {
            throw new LumoAuthTokenException("the token's nbf is not a number", LumoAuthTokenException.Reasons.MissingClaim);
        }
        if (nbf is { } notBefore && notBefore > now + skew)
        {
            throw new LumoAuthTokenException("the token is not valid yet (nbf)", LumoAuthTokenException.Reasons.NotYetValid);
        }
        var sub = Json.GetString(claims, "sub") ?? throw new LumoAuthTokenException("the token has no sub claim", LumoAuthTokenException.Reasons.MissingClaim);
        var tokenUse = Json.GetString(claims, "token_use");
        if (tokenUse == "test")
        {
            throw new LumoAuthTokenException("test tokens (token_use=test) are not accepted by an API", LumoAuthTokenException.Reasons.TestToken);
        }

        var scopeClaim = Json.GetProperty(claims, "scope");
        IReadOnlyList<string> scopes = scopeClaim switch
        {
            { ValueKind: JsonValueKind.String } s => Models.ModelHelpers.SplitScopes(s.GetString()),
            { ValueKind: JsonValueKind.Array } a => a.EnumerateArray().Where(v => v.ValueKind == JsonValueKind.String).Select(v => v.GetString()!).ToArray(),
            _ => Array.Empty<string>(),
        };
        var act = Json.GetProperty(claims, "act");
        var cnf = Json.GetProperty(claims, "cnf");
        var result = new AccessTokenClaims
        {
            Subject = sub,
            Issuer = iss,
            Audiences = audiences,
            ExpiresAt = DateTimeOffset.FromUnixTimeSeconds(exp),
            IssuedAt = Jws.NumberClaim(claims, "iat") is { } iat ? DateTimeOffset.FromUnixTimeSeconds(iat) : null,
            NotBefore = nbf is { } n ? DateTimeOffset.FromUnixTimeSeconds(n) : null,
            Jti = Json.GetString(claims, "jti"),
            ClientId = Json.GetString(claims, "client_id"),
            Scopes = scopes,
            IsAgent = claims.TryGetProperty("is_agent", out var isAgent) && isAgent.ValueKind == JsonValueKind.True,
            Capabilities = Json.ToList(Json.GetProperty(claims, "capabilities")).Where(c => c.ValueKind == JsonValueKind.String).Select(c => c.GetString()!).ToArray(),
            Act = act is { ValueKind: JsonValueKind.Object } ? act : null,
            Cnf = cnf is { ValueKind: JsonValueKind.Object } ? cnf : null,
            TokenUse = tokenUse,
            Claims = claims,
            Header = parts.Header,
        };

        if (cnf is { ValueKind: not JsonValueKind.Null } && string.IsNullOrWhiteSpace(result.DpopThumbprint))
        {
            // Bound to a key in a way that this verifier cannot check, such as a client certificate. Accepting it as a
            // plain bearer token would drop the binding.
            throw Dpop("the token is bound to a key that this API cannot check (cnf without a jkt)", LumoAuthTokenException.Reasons.DpopNotBound, "invalid_token");
        }
        if (dpop is not null && dpop.Scheme.Equals(DpopProofSigner.Scheme, StringComparison.OrdinalIgnoreCase) && !result.IsDpopBound)
        {
            throw Dpop("the token is not DPoP-bound but came with the DPoP scheme", LumoAuthTokenException.Reasons.DpopNotBound, "invalid_token");
        }
        if (result.IsDpopBound)
        {
            CheckProof(result, token, dpop, now, skew);
        }
        else if (_options.RequireDpop)
        {
            throw Dpop("this API accepts only DPoP-bound tokens (cnf.jkt)", LumoAuthTokenException.Reasons.DpopRequired, "invalid_token");
        }
        return result;
    }

    private void CheckProof(AccessTokenClaims claims, string token, DpopRequest? dpop, long now, long skew)
    {
        if (dpop is not null && !dpop.Scheme.Equals(DpopProofSigner.Scheme, StringComparison.OrdinalIgnoreCase))
        {
            throw Dpop($"a DPoP-bound token must use the DPoP scheme, not {dpop.Scheme}", LumoAuthTokenException.Reasons.DpopWrongScheme, "invalid_token");
        }
        if (dpop is null || string.IsNullOrWhiteSpace(dpop.Proof))
        {
            throw Dpop("the token is DPoP-bound but the request carries no DPoP proof", LumoAuthTokenException.Reasons.DpopRequired, "invalid_token");
        }
        Jws.Parts proof;
        try
        {
            proof = Jws.Decode(dpop.Proof);
        }
        catch (LumoAuthValidationException e)
        {
            throw Dpop("malformed DPoP proof: " + e.Message, LumoAuthTokenException.Reasons.DpopInvalid);
        }
        if (!string.Equals(proof.Type, DpopProofSigner.ProofTyp, StringComparison.OrdinalIgnoreCase))
        {
            throw Dpop("the DPoP proof's typ must be dpop+jwt", LumoAuthTokenException.Reasons.DpopInvalid);
        }
        var alg = proof.Algorithm;
        if (alg is null || !Jws.AsymmetricAlgorithms.Contains(alg))
        {
            throw Dpop($"the DPoP proof's alg {alg ?? "(none)"} is not allowed", LumoAuthTokenException.Reasons.DpopInvalid);
        }
        var jwkElement = Json.GetProperty(proof.Header, "jwk");
        if (jwkElement is not { ValueKind: JsonValueKind.Object })
        {
            throw Dpop("the DPoP proof has no jwk header", LumoAuthTokenException.Reasons.DpopInvalid);
        }
        Jwk jwk;
        string thumbprint;
        try
        {
            jwk = Json.Convert<Jwk>(jwkElement, "DPoP jwk") ?? throw new LumoAuthValidationException("empty jwk");
            // Private members in the header are refused: a proof carries the public key only.
            if (jwkElement.Value.TryGetProperty("d", out _))
            {
                throw new LumoAuthValidationException("the jwk carries a private key");
            }
            thumbprint = jwk.Thumbprint();
        }
        catch (LumoAuthValidationException e)
        {
            throw Dpop("the DPoP proof's key is not usable: " + e.Message, LumoAuthTokenException.Reasons.DpopInvalid);
        }
        if (thumbprint != claims.DpopThumbprint)
        {
            throw Dpop("the DPoP proof's key is not the token's key (cnf.jkt)", LumoAuthTokenException.Reasons.DpopKeyMismatch);
        }
        if (!Jws.Verify(proof, jwk with { Alg = null, Use = null, Kid = null }))
        {
            throw Dpop("the DPoP proof's signature is invalid", LumoAuthTokenException.Reasons.DpopInvalid);
        }
        var p = proof.Payload;
        var jti = Json.GetString(p, "jti") ?? throw Dpop("the DPoP proof has no jti", LumoAuthTokenException.Reasons.DpopInvalid);
        var jtiCharacters = jti.EnumerateRunes().Count();
        if (jtiCharacters is < JtiMinCharacters or > JtiMaxCharacters)
        {
            throw Dpop("the DPoP proof's jti must have 16 to 512 characters", LumoAuthTokenException.Reasons.DpopInvalid);
        }
        if (!string.Equals(Json.GetString(p, "htm"), dpop.Method, StringComparison.OrdinalIgnoreCase))
        {
            throw Dpop("the DPoP proof's htm is not the request method", LumoAuthTokenException.Reasons.DpopInvalid);
        }
        string expectedHtu;
        try
        {
            expectedHtu = DpopProofSigner.Htu(dpop.Url);
        }
        catch (LumoAuthValidationException e)
        {
            throw new LumoAuthConfigException("DpopRequest.Url must be the absolute URL of the request", e);
        }
        var htu = Json.GetString(p, "htu");
        if (htu is null || !Uri.TryCreate(htu, UriKind.Absolute, out var htuUri)
            || !string.Equals(htuUri.GetLeftPart(UriPartial.Path).TrimEnd('/'), expectedHtu.TrimEnd('/'), StringComparison.Ordinal))
        {
            throw Dpop("the DPoP proof's htu is not the request URL", LumoAuthTokenException.Reasons.DpopInvalid);
        }
        if (Jws.NumberClaim(p, "iat") is not { } iat)
        {
            throw Dpop("the DPoP proof has no iat", LumoAuthTokenException.Reasons.DpopInvalid);
        }
        if (iat > now + _proofFutureSkew)
        {
            throw Dpop("the DPoP proof's iat is in the future", LumoAuthTokenException.Reasons.DpopInvalid);
        }
        if (iat < now - _proofMaxAge)
        {
            throw Dpop("the DPoP proof is too old", LumoAuthTokenException.Reasons.DpopInvalid);
        }
        if (Json.GetString(p, "ath") != DpopProofSigner.AccessTokenHash(token))
        {
            throw Dpop("the DPoP proof's ath is not the hash of the token", LumoAuthTokenException.Reasons.DpopInvalid);
        }
        if (dpop.Nonce is { } nonce && Json.GetString(p, "nonce") != nonce)
        {
            throw Dpop("the DPoP proof has no fresh nonce", LumoAuthTokenException.Reasons.DpopUseNonce, DpopProofSigner.UseDpopNonce);
        }
        // The record lives as long as the proof can pass the time check: its greatest age plus the time that its iat
        // may be ahead. A shorter record would leave a time in which an accepted proof passes a second time.
        bool isNew;
        try
        {
            isNew = _replay.TryAdd(thumbprint + ":" + jti, TimeSpan.FromSeconds(_proofMaxAge + _proofFutureSkew));
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            // A proof that cannot be recorded could be sent again, so it is refused.
            throw new LumoAuthTokenException("the DPoP proof could not be recorded for the replay check", LumoAuthTokenException.Reasons.DpopInvalid, "invalid_dpop_proof", e);
        }
        if (!isNew)
        {
            throw Dpop("the DPoP proof was used before", LumoAuthTokenException.Reasons.DpopReplayed);
        }
    }

    private static LumoAuthTokenException Dpop(string message, string reason, string oauthError = "invalid_dpop_proof")
        => new(message, reason, oauthError);
}

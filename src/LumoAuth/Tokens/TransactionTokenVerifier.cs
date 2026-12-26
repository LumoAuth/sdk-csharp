using System.Text.Json;
using LumoAuth.AAuth;
using LumoAuth.Errors;
using LumoAuth.Internal;
using LumoAuth.Jose;
using LumoAuth.Models;
using LumoAuth.Resources;

namespace LumoAuth.Tokens;

/// <summary>What a <see cref="TransactionTokenVerifier"/> trusts.</summary>
public sealed record TransactionTokenVerifierOptions
{
    /// <summary>The organization's issuer, for example <c>https://app.lumoauth.dev/orgs/acme-corp/api/v1</c>. Leave it out with <see cref="CustomDomain"/>.</summary>
    public string? Issuer { get; init; }

    /// <summary>The organization's custom domain. The issuer is then the bare domain.</summary>
    public string? CustomDomain { get; init; }

    /// <summary>The issuer's keys, when you pin them.</summary>
    public Jwks? Jwks { get; init; }

    /// <summary>A key set to share with an <see cref="AccessTokenVerifier"/> of the same issuer.</summary>
    public IssuerKeySet? Keys { get; init; }

    public HttpClient? HttpClient { get; init; }

    /// <summary>Leeway for <c>exp</c>, <c>nbf</c> and <c>iat</c>: 0 to 60 seconds. Default: 60 seconds.</summary>
    public TimeSpan ClockSkew { get; init; } = TimeSpan.FromSeconds(60);

    public TimeProvider? TimeProvider { get; init; }
}

/// <summary>The claims of a verified transaction token.</summary>
public sealed record TransactionTokenClaims
{
    /// <summary><c>txn</c>: the ID of the transaction. It is the same in every service of the call chain.</summary>
    public string Txn { get; init; } = "";

    /// <summary><c>sub</c>: the user (or the workload) that the transaction is for.</summary>
    public string Subject { get; init; } = "";

    /// <summary><c>purp</c>: what the transaction is for, when the entry service named it.</summary>
    public string? Purpose { get; init; }

    /// <summary><c>azd.scope</c>: the scope of the transaction, as one string.</summary>
    public string? Scope { get; init; }

    /// <summary>The values of <see cref="Scope"/>.</summary>
    public IReadOnlyList<string> Scopes => ModelHelpers.SplitScopes(Scope);

    /// <summary><c>req_ctx.req_wl</c>: the workload that requested the token (the entry service).</summary>
    public string? RequestingWorkload { get; init; }

    /// <summary><c>req_ctx.req_ip</c>: the address of the first request, when LumoAuth recorded it.</summary>
    public string? RequestIp { get; init; }

    public DateTimeOffset? IssuedAt { get; init; }

    public DateTimeOffset ExpiresAt { get; init; }

    /// <summary><c>azd</c>, or null.</summary>
    public JsonElement? AuthorizationDetails { get; init; }

    /// <summary><c>req_ctx</c>, or null.</summary>
    public JsonElement? RequestContext { get; init; }

    /// <summary>Every claim.</summary>
    public JsonElement Claims { get; init; }

    /// <summary>Whether the transaction's scope holds <paramref name="scope"/>.</summary>
    public bool HasScope(string scope) => Scopes.Contains(scope, StringComparer.Ordinal);

    private bool PrintMembers(System.Text.StringBuilder builder) => Models.ModelHelpers.PrintWithoutJson(this, builder);
}

/// <summary>
/// Verifies a transaction token (draft-ietf-oauth-transaction-tokens) in an internal service of a call chain. The
/// entry service gets the token with <c>lumo.Auth.RequestTransactionTokenAsync</c> and sends it in a header of its
/// own, such as <c>Txn-Token</c>.
/// <code>
/// var verifier = new TransactionTokenVerifier(new TransactionTokenVerifierOptions { Issuer = "https://app.lumoauth.dev/orgs/acme-corp/api/v1" });
/// TransactionTokenClaims txn = await verifier.VerifyAsync(Request.Headers["Txn-Token"].ToString());
/// </code>
/// The checks, in this order, and none can be switched off:
/// <list type="number">
/// <item>The token is a compact JWS with three parts.</item>
/// <item>Header <c>typ</c> is exactly <c>txn_token+jwt</c>. An access token (<c>at+jwt</c>) is refused.</item>
/// <item>Header <c>alg</c> is RS256/384/512, PS256/384/512 or ES256/384/512.</item>
/// <item>The signature verifies with the organization's key of the header's <c>kid</c>.</item>
/// <item><c>iss</c> is the configured issuer.</item>
/// <item><c>aud</c> is exactly the string issuer + <c>/txn</c>. A list is refused.</item>
/// <item><c>exp</c> is in the future, and <c>iat</c> and <c>nbf</c> are not, each with the leeway.</item>
/// <item><c>txn</c> and <c>sub</c> are non-empty strings.</item>
/// </list>
/// </summary>
public sealed class TransactionTokenVerifier
{
    /// <summary>The audience of a transaction token is the organization's issuer followed by this suffix.</summary>
    public const string AudienceSuffix = "/txn";

    private static readonly string[] Algorithms = { "RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512" };

    private readonly IssuerKeySet _keys;
    private readonly TimeSpan _skew;
    private readonly TimeProvider _time;

    /// <exception cref="LumoAuthConfigException">The issuer is missing or malformed, or the leeway is not 0 to 60 seconds.</exception>
    public TransactionTokenVerifier(TransactionTokenVerifierOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (options.ClockSkew < TimeSpan.Zero || options.ClockSkew > TimeSpan.FromSeconds(60))
        {
            throw new LumoAuthConfigException("ClockSkew of a transaction token verifier is 0 to 60 seconds");
        }
        _time = options.TimeProvider ?? TimeProvider.System;
        _keys = options.Keys ?? new IssuerKeySet(options.Issuer, options.CustomDomain, options.HttpClient, keys: options.Jwks, timeProvider: _time);
        _skew = options.ClockSkew;
    }

    /// <summary>A verifier for the organization of a configured client.</summary>
    public static TransactionTokenVerifier For(LumoAuthClient lumo)
    {
        ArgumentNullException.ThrowIfNull(lumo);
        return new TransactionTokenVerifier(new TransactionTokenVerifierOptions { Keys = IssuerKeySet.For(lumo) });
    }

    /// <summary>The issuer that transaction tokens must name.</summary>
    public string Issuer => _keys.Issuer;

    /// <summary>The audience that transaction tokens must have: the issuer followed by <c>/txn</c>.</summary>
    public string Audience => _keys.Issuer + AudienceSuffix;

    /// <summary>Verifies a transaction token and returns its claims. A failure never returns partial claims.</summary>
    /// <exception cref="LumoAuthTokenException">The token is refused. <see cref="LumoAuthException.Code"/> names the reason.</exception>
    public async Task<TransactionTokenClaims> VerifyAsync(string token, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(token))
        {
            throw Refused("no transaction token", LumoAuthTokenException.Reasons.Missing);
        }
        Jws.Parts parts;
        try
        {
            parts = Jws.Decode(token);
        }
        catch (LumoAuthValidationException e)
        {
            throw Refused("the transaction token is not a JWT", LumoAuthTokenException.Reasons.Malformed, e);
        }
        if (!string.Equals(parts.Type, AuthResource.TransactionTokenTyp, StringComparison.Ordinal))
        {
            throw Refused($"the token's typ must be exactly {AuthResource.TransactionTokenTyp}: this is not a transaction token", LumoAuthTokenException.Reasons.WrongType);
        }
        var alg = parts.Algorithm;
        if (alg is null || !Algorithms.Contains(alg, StringComparer.Ordinal))
        {
            throw Refused("the transaction token's alg is not allowed (RS*, PS* and ES* only)", LumoAuthTokenException.Reasons.BadAlgorithm);
        }
        var kid = parts.KeyId ?? throw Refused("the transaction token has no kid", LumoAuthTokenException.Reasons.BadAlgorithm);
        var key = await _keys.FindAsync(kid, cancellationToken).ConfigureAwait(false)
                  ?? throw Refused("no signing key with the token's kid in the organization's keys", LumoAuthTokenException.Reasons.UnknownKey);
        if (!Jws.KeyFits(key, alg))
        {
            throw Refused($"the signing key does not fit alg {alg}", LumoAuthTokenException.Reasons.BadAlgorithm);
        }
        if (!Jws.Verify(parts, key, Algorithms))
        {
            throw Refused("the transaction token's signature is invalid", LumoAuthTokenException.Reasons.BadSignature);
        }
        var claims = parts.Payload;
        if (Json.GetString(claims, "iss") != Issuer)
        {
            throw Refused("the transaction token comes from another issuer", LumoAuthTokenException.Reasons.WrongIssuer);
        }
        // LumoAuth signs the audience as one string: a list is refused.
        if (!claims.TryGetProperty("aud", out var aud) || aud.ValueKind != JsonValueKind.String || aud.GetString() != Audience)
        {
            throw Refused($"the transaction token's audience is not {Audience}", LumoAuthTokenException.Reasons.WrongAudience);
        }
        var now = _time.GetUtcNow().ToUnixTimeSeconds();
        var skew = (long)_skew.TotalSeconds;
        if (!claims.TryGetProperty("exp", out var expClaim) || expClaim.ValueKind != JsonValueKind.Number || Jws.NumberClaim(claims, "exp") is not { } exp)
        {
            throw Refused("the transaction token has no valid exp", LumoAuthTokenException.Reasons.MissingClaim);
        }
        if (now - skew >= exp)
        {
            throw Refused("the transaction token has expired", LumoAuthTokenException.Reasons.Expired);
        }
        long? iat = null;
        foreach (var name in new[] { "iat", "nbf" })
        {
            if (!claims.TryGetProperty(name, out var value) || value.ValueKind == JsonValueKind.Null)
            {
                continue;
            }
            if (value.ValueKind != JsonValueKind.Number || Jws.NumberClaim(claims, name) is not { } time)
            {
                throw Refused($"the transaction token has no valid {name}", LumoAuthTokenException.Reasons.MissingClaim);
            }
            if (time > now + skew)
            {
                throw Refused($"the transaction token is not valid yet ({name})", LumoAuthTokenException.Reasons.NotYetValid);
            }
            if (name == "iat")
            {
                iat = time;
            }
        }
        var txn = Json.GetString(claims, "txn");
        var sub = Json.GetString(claims, "sub");
        if (string.IsNullOrEmpty(txn) || string.IsNullOrEmpty(sub))
        {
            throw Refused("the transaction token has no txn or no sub", LumoAuthTokenException.Reasons.MissingClaim);
        }
        var azd = Json.GetProperty(claims, "azd") is { ValueKind: JsonValueKind.Object } details ? details : (JsonElement?)null;
        var context = Json.GetProperty(claims, "req_ctx") is { ValueKind: JsonValueKind.Object } ctx ? ctx : (JsonElement?)null;
        return new TransactionTokenClaims
        {
            Txn = txn,
            Subject = sub,
            Purpose = Json.GetString(claims, "purp"),
            Scope = azd is { } a ? Json.GetString(a, "scope") : null,
            RequestingWorkload = context is { } c ? Json.GetString(c, "req_wl") : null,
            RequestIp = context is { } c2 ? Json.GetString(c2, "req_ip") : null,
            IssuedAt = iat is { } issued ? DateTimeOffset.FromUnixTimeSeconds(issued) : null,
            ExpiresAt = DateTimeOffset.FromUnixTimeSeconds(exp),
            AuthorizationDetails = azd,
            RequestContext = context,
            Claims = claims,
        };
    }

    private static LumoAuthTokenException Refused(string message, string reason, Exception? inner = null) => new(message, reason, "invalid_token", inner);
}

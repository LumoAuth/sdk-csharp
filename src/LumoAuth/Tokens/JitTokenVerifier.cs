using System.Text.Json;
using System.Text.RegularExpressions;
using LumoAuth.AAuth;
using LumoAuth.Errors;
using LumoAuth.Internal;
using LumoAuth.Jose;

namespace LumoAuth.Tokens;

/// <summary>What a <see cref="JitTokenVerifier"/> trusts.</summary>
public sealed record JitTokenVerifierOptions
{
    /// <summary>The organization's issuer, for example <c>https://app.lumoauth.dev/orgs/acme-corp/api/v1</c>. Leave it out with <see cref="CustomDomain"/>.</summary>
    public string? Issuer { get; init; }

    /// <summary>The organization's custom domain; the issuer is then the bare domain.</summary>
    public string? CustomDomain { get; init; }

    /// <summary>The organization slug: the JIT token's <c>aud</c>. Default: read from an issuer of the form <c>…/orgs/{slug}/api/v1</c>.</summary>
    public string? OrgId { get; init; }

    /// <summary>The issuer's keys, when you pin them.</summary>
    public Jwks? Jwks { get; init; }

    /// <summary>A key set to share with an <see cref="AccessTokenVerifier"/> of the same issuer.</summary>
    public IssuerKeySet? Keys { get; init; }

    public HttpClient? HttpClient { get; init; }

    /// <summary>Leeway for <c>exp</c>, <c>nbf</c> and <c>iat</c>. Default: 60 seconds.</summary>
    public TimeSpan ClockSkew { get; init; } = TimeSpan.FromSeconds(60);

    public TimeProvider? TimeProvider { get; init; }
}

/// <summary>Whom a JIT token must belong to, and what it must approve.</summary>
public sealed record JitTokenCheck
{
    /// <summary>
    /// The verified access token of the same request. The JIT token's <c>sub</c> must be its <c>sub</c>, and the agent of
    /// the approval must be the caller's agent: <c>act.sub</c> of a delegated token, else its <c>sub</c>.
    /// </summary>
    public AccessTokenClaims? Caller { get; init; }

    /// <summary>Without <see cref="Caller"/>: the <c>sub</c> that the JIT token must have (the user, or <c>agent_agt_…</c> for an agent on its own).</summary>
    public string? ExpectedSubject { get; init; }

    /// <summary>Without <see cref="Caller"/>: the agent that the approval must be for (<c>agt_…</c> or <c>agent_agt_…</c>).</summary>
    public string? ExpectedAgent { get; init; }

    /// <summary>RFC 9396 entries that the approval must cover (any JSON-serializable objects with <c>type</c>, <c>actions</c>, <c>locations</c>, <c>identifier</c>).</summary>
    public IReadOnlyList<object> RequiredDetails { get; init; } = Array.Empty<object>();
}

/// <summary>A verified JIT token: the approval that a person gave.</summary>
public sealed record JitTokenClaims
{
    /// <summary>The approved RFC 9396 entries (<c>permissions.authorization_details</c>).</summary>
    public IReadOnlyList<JsonElement> AuthorizationDetails { get; init; } = Array.Empty<JsonElement>();

    /// <summary><c>sub</c>: the user, or <c>agent_agt_…</c> for an agent on its own.</summary>
    public string Subject { get; init; } = "";

    /// <summary>The agent the approval was issued to (<c>agt_…</c>).</summary>
    public string AgentId { get; init; } = "";

    /// <summary>The task of the approval (<c>task_…</c>), when there is one.</summary>
    public string? TaskId { get; init; }

    /// <summary>The approved request (<c>jit_…</c>), when the token names it.</summary>
    public string? RequestId { get; init; }

    public DateTimeOffset ExpiresAt { get; init; }

    /// <summary>Every claim.</summary>
    public JsonElement Claims { get; init; }

    /// <summary>Whether the approval covers every entry of <paramref name="required"/> (see <see cref="JitTokenVerifier.Covers"/>).</summary>
    public bool Covers(IEnumerable<object> required) => JitTokenVerifier.Covers(AuthorizationDetails, required);

    private bool PrintMembers(System.Text.StringBuilder builder) => Models.ModelHelpers.PrintWithoutJson(this, builder);
}

/// <summary>
/// Verifies the JIT token that LumoAuth issues for an approved just-in-time request
/// (<c>POST /jit/request/{id}/token</c>); a client sends it next to its access token, in the
/// <c>X-LumoAuth-Jit-Token</c> header. The rules are those of the other LumoAuth SDKs:
/// <list type="number">
/// <item>A compact JWS whose header and payload are JSON objects.</item>
/// <item>Header <c>typ</c> is <c>JWT</c> (any case); <c>at+jwt</c>, another value or none is refused.</item>
/// <item>Header <c>alg</c> is RS256/384/512, PS256/384/512 or ES256/384/512, and <c>kid</c> is set.</item>
/// <item>The key with that <c>kid</c> is in the organization's keys (one fetch again for an unknown <c>kid</c>); its <c>use</c>
/// is <c>sig</c> or absent, its <c>kty</c> fits the <c>alg</c>, its <c>alg</c> (when set) is the header's; the signature verifies.</item>
/// <item><c>iss</c> is the organization's issuer (a trailing <c>/</c> ignored).</item>
/// <item><c>aud</c> is the organization slug, or a list that contains it.</item>
/// <item><c>jit</c> is the JSON boolean <c>true</c>.</item>
/// <item><c>exp</c> is a number and <c>now - skew &lt; exp</c>; <c>nbf</c> and <c>iat</c>, when present, are numbers not later than <c>now + skew</c>.</item>
/// <item><c>sub</c> is a non-empty string; <c>permissions</c> is an object with a non-empty <c>agent_id</c> and at least one
/// object with a string <c>type</c> in <c>authorization_details</c>; those objects are the approval.</item>
/// <item>With a caller: the token's <c>sub</c> is the caller's <c>sub</c>, <c>agent_</c> + <c>permissions.agent_id</c> is the
/// caller's agent (<c>act.sub</c> of a delegated access token, else its <c>sub</c>), and <c>permissions.act.sub</c>, when present,
/// is that agent too.</item>
/// <item>Required entries: an approved entry covers one when its <c>type</c> is the same or <c>*</c>; when the required entry has
/// <c>actions</c> (or <c>locations</c>), the approved entry's list contains <c>*</c> or every one of them; when it has an
/// <c>identifier</c>, the approved one is the same or <c>*</c>.</item>
/// </list>
/// Not checked: revocation before <c>exp</c> (introspect for that) and <c>jti</c> replay (a JIT token is reusable until it expires).
/// </summary>
public sealed class JitTokenVerifier
{
    private static readonly string[] Algorithms = { "RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512" };
    private static readonly Regex OrgFromIssuer = new("/orgs/([^/]+)/api/v1/?$", RegexOptions.CultureInvariant);

    private readonly IssuerKeySet _keys;
    private readonly string _orgId;
    private readonly TimeSpan _skew;
    private readonly TimeProvider _time;

    /// <exception cref="LumoAuthConfigException">the issuer is missing or malformed, or the organization slug is unknown</exception>
    public JitTokenVerifier(JitTokenVerifierOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        _time = options.TimeProvider ?? TimeProvider.System;
        _keys = options.Keys ?? new IssuerKeySet(options.Issuer, options.CustomDomain, options.HttpClient, keys: options.Jwks, timeProvider: _time);
        Issuer = _keys.Issuer;
        _orgId = !string.IsNullOrWhiteSpace(options.OrgId) ? options.OrgId
            : OrgIdFromIssuer(Issuer) ?? throw new LumoAuthConfigException("the organization slug is unknown: set OrgId (or LUMOAUTH_ORG_ID)");
        _skew = options.ClockSkew;
    }

    /// <summary>A verifier for the organization of a configured client (its issuer and org ID).</summary>
    public static JitTokenVerifier For(LumoAuthClient lumo)
    {
        ArgumentNullException.ThrowIfNull(lumo);
        return new JitTokenVerifier(new JitTokenVerifierOptions { Keys = IssuerKeySet.For(lumo), OrgId = lumo.OrgId });
    }

    /// <summary>The issuer that JIT tokens must name.</summary>
    public string Issuer { get; }

    /// <summary>The organization slug of an issuer of the form <c>…/orgs/{slug}/api/v1</c>, or null.</summary>
    public static string? OrgIdFromIssuer(string issuer)
    {
        var match = OrgFromIssuer.Match(issuer ?? "");
        return match.Success ? Uri.UnescapeDataString(match.Groups[1].Value) : null;
    }

    /// <summary>Verifies a JIT token by the rules above.</summary>
    /// <exception cref="LumoAuthTokenException">
    /// the token is refused: <see cref="LumoAuthTokenException.Reasons.NotForCaller"/> when it belongs to another caller,
    /// <see cref="LumoAuthTokenException.Reasons.NotCovered"/> when it does not approve the required entries
    /// </exception>
    public async Task<JitTokenClaims> VerifyAsync(string token, JitTokenCheck? check = null, CancellationToken cancellationToken = default)
    {
        Jws.Parts parts;
        try
        {
            parts = Jws.Decode(token);
        }
        catch (LumoAuthValidationException e)
        {
            throw Refused("the JIT token is not a JWT", LumoAuthTokenException.Reasons.Malformed, e);
        }
        // 2. typ
        if (!string.Equals(parts.Type, "JWT", StringComparison.OrdinalIgnoreCase))
        {
            throw Refused($"the JIT token's typ must be JWT, not {parts.Type ?? "(none)"}", LumoAuthTokenException.Reasons.WrongType);
        }
        // 3. alg and kid
        var alg = parts.Algorithm;
        if (alg is null || !Algorithms.Contains(alg))
        {
            throw Refused($"the JIT token's alg {alg ?? "(none)"} is not allowed", LumoAuthTokenException.Reasons.BadAlgorithm);
        }
        var kid = parts.KeyId ?? throw Refused("the JIT token has no kid", LumoAuthTokenException.Reasons.BadAlgorithm);
        var claims = parts.Payload;
        // 5. issuer, before anything is fetched from it
        var iss = Json.GetString(claims, "iss");
        if (iss is null || iss.TrimEnd('/') != Issuer.TrimEnd('/'))
        {
            throw Refused("the JIT token comes from another issuer", LumoAuthTokenException.Reasons.WrongIssuer);
        }
        // 4. key and signature
        var key = await _keys.FindAsync(kid, cancellationToken).ConfigureAwait(false)
                  ?? throw Refused($"no signing key with kid \"{kid}\" in the organization's keys", LumoAuthTokenException.Reasons.UnknownKey);
        if (!Jws.KeyFits(key, alg))
        {
            throw Refused($"the signing key does not fit alg {alg}", LumoAuthTokenException.Reasons.BadAlgorithm);
        }
        if (!Jws.Verify(parts, key, Algorithms))
        {
            throw Refused("the JIT token's signature is invalid", LumoAuthTokenException.Reasons.BadSignature);
        }
        // 6. audience
        if (!Jws.Audiences(claims).Contains(_orgId, StringComparer.Ordinal))
        {
            throw Refused("the JIT token is for another organization", LumoAuthTokenException.Reasons.WrongAudience);
        }
        // 7. jit
        if (!claims.TryGetProperty("jit", out var jit) || jit.ValueKind != JsonValueKind.True)
        {
            throw Refused("the token is not a JIT token (jit is not true)", LumoAuthTokenException.Reasons.NotJit);
        }
        // 8. times
        var now = _time.GetUtcNow().ToUnixTimeSeconds();
        var skew = (long)_skew.TotalSeconds;
        if (Jws.NumberClaim(claims, "exp") is not { } exp || now - skew >= exp)
        {
            throw Refused("the JIT token has expired", LumoAuthTokenException.Reasons.Expired);
        }
        foreach (var name in new[] { "nbf", "iat" })
        {
            if (claims.TryGetProperty(name, out var value) && (value.ValueKind != JsonValueKind.Number || Jws.NumberClaim(claims, name) > now + skew))
            {
                throw Refused($"the JIT token is not valid yet ({name})", LumoAuthTokenException.Reasons.NotYetValid);
            }
        }
        // 9. subject, agent, approval
        var sub = Json.GetString(claims, "sub") ?? throw Refused("the JIT token has no sub", LumoAuthTokenException.Reasons.MissingClaim);
        if (Json.GetProperty(claims, "permissions") is not { ValueKind: JsonValueKind.Object } permissions)
        {
            throw Refused("the JIT token has no permissions", LumoAuthTokenException.Reasons.MissingClaim);
        }
        var agentId = Json.GetString(permissions, "agent_id") ?? throw Refused("the JIT token names no agent", LumoAuthTokenException.Reasons.MissingClaim);
        var details = Json.ToList(Json.GetProperty(permissions, "authorization_details"))
            .Where(d => d.ValueKind == JsonValueKind.Object && d.TryGetProperty("type", out var type) && type.ValueKind == JsonValueKind.String)
            .ToArray();
        if (details.Length == 0)
        {
            throw Refused("the JIT token approves nothing (no authorization_details)", LumoAuthTokenException.Reasons.MissingClaim);
        }
        // 10. binding to the caller
        if (check is not null)
        {
            string? subject = check.Caller?.Subject ?? check.ExpectedSubject;
            string? agent = check.Caller?.CallerAgent ?? NormalizeAgent(check.ExpectedAgent);
            var delegatedAgent = Json.GetProperty(permissions, "act") is { ValueKind: JsonValueKind.Object } act && act.TryGetProperty("sub", out var actSub) ? actSub : (JsonElement?)null;
            var mismatch = (subject is not null && sub != subject)
                           || (agent is not null && "agent_" + agentId != agent)
                           || (agent is not null && delegatedAgent is { } d && (d.ValueKind != JsonValueKind.String || d.GetString() != agent));
            if (mismatch)
            {
                throw Refused("the JIT token was issued to another caller", LumoAuthTokenException.Reasons.NotForCaller);
            }
            // 11. coverage
            if (check.RequiredDetails.Count > 0 && !Covers(details, check.RequiredDetails))
            {
                throw Refused("the JIT token does not approve what this call needs", LumoAuthTokenException.Reasons.NotCovered);
            }
        }
        return new JitTokenClaims
        {
            AuthorizationDetails = details,
            Subject = sub,
            AgentId = agentId,
            TaskId = Json.GetString(permissions, "task_id"),
            RequestId = Json.GetString(permissions, "jit_request_id"),
            ExpiresAt = DateTimeOffset.FromUnixTimeSeconds(exp),
            Claims = claims,
        };
    }

    /// <summary>
    /// Rule 11: every required entry is covered by at least one approved entry. An entry that is malformed covers nothing
    /// and is covered by nothing: no string <c>type</c>, <c>actions</c> or <c>locations</c> that is not a list of
    /// strings, or an <c>identifier</c> that is not a string.
    /// </summary>
    public static bool Covers(IEnumerable<JsonElement> approved, IEnumerable<object> required)
    {
        var granted = approved.ToArray();
        foreach (var item in required)
        {
            var needed = item is JsonElement element ? element : Json.ToElement(item);
            if (!granted.Any(g => EntryCovers(needed, g)))
            {
                return false;
            }
        }
        return true;
    }

    private static bool EntryCovers(JsonElement required, JsonElement granted)
    {
        if (!IsWellFormed(required) || !IsWellFormed(granted))
        {
            return false;
        }
        var type = Json.GetString(granted, "type");
        if (type != "*" && type != Json.GetString(required, "type"))
        {
            return false;
        }
        foreach (var list in new[] { "actions", "locations" })
        {
            var needed = Strings(Json.GetProperty(required, list));
            if (needed.Count == 0)
            {
                continue;
            }
            if (Json.GetProperty(granted, list) is not { ValueKind: JsonValueKind.Array })
            {
                return false;
            }
            var have = Strings(Json.GetProperty(granted, list));
            if (!have.Contains("*") && !needed.All(have.Contains))
            {
                return false;
            }
        }
        var identifier = Json.GetString(required, "identifier");
        if (!string.IsNullOrEmpty(identifier))
        {
            var grantedIdentifier = Json.GetString(granted, "identifier");
            if (grantedIdentifier != "*" && grantedIdentifier != identifier)
            {
                return false;
            }
        }
        return true;
    }

    /// <summary>Whether the members that the rule reads have the types that it reads them as. An absent or null member is not given.</summary>
    private static bool IsWellFormed(JsonElement entry)
    {
        if (entry.ValueKind != JsonValueKind.Object || string.IsNullOrEmpty(Json.GetString(entry, "type")))
        {
            return false;
        }
        foreach (var list in new[] { "actions", "locations" })
        {
            if (Json.GetProperty(entry, list) is { ValueKind: not JsonValueKind.Null } value
                && (value.ValueKind != JsonValueKind.Array || value.EnumerateArray().Any(v => v.ValueKind != JsonValueKind.String)))
            {
                return false;
            }
        }
        return Json.GetProperty(entry, "identifier") is not { ValueKind: not (JsonValueKind.Null or JsonValueKind.String) };
    }

    private static List<string> Strings(JsonElement? list)
        => Json.ToList(list).Where(v => v.ValueKind == JsonValueKind.String).Select(v => v.GetString()!).ToList();

    private static string? NormalizeAgent(string? agent)
        => string.IsNullOrWhiteSpace(agent) ? null : agent.StartsWith("agent_", StringComparison.Ordinal) ? agent : "agent_" + agent;

    private static LumoAuthTokenException Refused(string message, string reason, Exception? inner = null) => new(message, reason, "invalid_token", inner);
}

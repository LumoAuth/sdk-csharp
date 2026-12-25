using System.Collections.Concurrent;
using System.Security.Claims;
using System.Text.Encodings.Web;
using System.Text.Json;
using LumoAuth.Errors;
using LumoAuth.Models;
using LumoAuth.Tokens;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace LumoAuth.AspNetCore.Authentication;

/// <summary>Settings for the <see cref="LumoAuthDefaults.BearerScheme"/> authentication scheme.</summary>
public sealed class LumoAuthBearerOptions : AuthenticationSchemeOptions
{
    /// <summary>The environment variable that sets <see cref="Audience"/> when the option and the configuration leave it out.</summary>
    public const string EnvAudience = "LUMOAUTH_AUDIENCE";

    /// <summary>
    /// The resource identifier of this API. Required. It is the value that a client sends as <c>resource</c> when it asks
    /// LumoAuth for a token, and that the token carries in <c>aud</c>. For a registered MCP server it is the server's
    /// Resource URI. A token whose <c>aud</c> does not contain this value is refused, whoever signed it.
    /// <para>Set it here, with the configuration key <c>LumoAuth:Audience</c>, or with the environment variable
    /// <c>LUMOAUTH_AUDIENCE</c>. The option has priority over the configuration, and the configuration over the
    /// environment variable. There is no default, and the check cannot be switched off: an application that adds the
    /// bearer scheme without an audience does not start.</para>
    /// </summary>
    public string? Audience { get; set; }

    /// <summary>
    /// Scopes that every request of this scheme must carry, compared exactly. A verified token that lacks one of them
    /// gets 403 with <c>error="insufficient_scope"</c>. Default: none.
    /// </summary>
    public IList<string> RequiredScopes { get; set; } = new List<string>();

    /// <summary>Refuse every token that is not DPoP-bound (a token without <c>cnf.jkt</c>). Default: false.</summary>
    public bool RequireDpop { get; set; }

    /// <summary>
    /// The public origin of this API, such as <c>https://api.acme.com</c>, for the <c>htu</c> check of a DPoP proof.
    /// Set it when the application sits behind a proxy that changes the scheme or the host. Default: the scheme and
    /// the host of the request (after <c>UseForwardedHeaders</c>, when the application uses it).
    /// </summary>
    public string? PublicOrigin { get; set; }

    /// <summary>
    /// Where the <c>jti</c> values of DPoP proofs are remembered for the replay check. Default: a bounded cache in the
    /// memory of this process. Set a shared one when several instances serve the API.
    /// </summary>
    public IDpopReplayCache? DpopReplayCache { get; set; }

    /// <summary>
    /// How old a DPoP proof may be. Default: 60 seconds. You may raise it up to 300 seconds, LumoAuth's own value. A
    /// higher value stops the application at start-up. A proof may be at most 60 seconds ahead of the clock of this API.
    /// </summary>
    public TimeSpan DpopProofMaxAge { get; set; } = TimeSpan.FromSeconds(AccessTokenVerifier.ProofMaxAgeDefaultSeconds);

    /// <summary>
    /// The address of this API's protected resource metadata (RFC 9728), such as
    /// <c>https://api.acme.com/.well-known/oauth-protected-resource</c>. When it is set, every 401 challenge carries
    /// <c>resource_metadata="…"</c>, so that a client can find the authorization server of the API. Default: none.
    /// </summary>
    public string? ResourceMetadataUrl { get; set; }

    /// <summary>
    /// Also ask LumoAuth's UserInfo endpoint about a token that passed the local verification, and add its claims
    /// (email, name, roles) to the principal. Default: false. UserInfo never decides whether a token is valid for this
    /// API: the request is made only after the local verification passed. LumoAuth answers UserInfo only for a token
    /// that its own API accepts, so this option does nothing for a token whose audience is a URL outside LumoAuth,
    /// and for a DPoP-bound token.
    /// </summary>
    public bool UserInfoClaims { get; set; }

    /// <summary>The claim type the principal's name comes from. Default: <c>sub</c>.</summary>
    public string NameClaimType { get; set; } = LumoAuthDefaults.NameClaimType;

    /// <summary>The claim type roles are issued under. Default: <c>roles</c>.</summary>
    public string RoleClaimType { get; set; } = LumoAuthDefaults.RoleClaimType;

    /// <summary>The claim type agent capabilities are issued under. Default: <c>capability</c>.</summary>
    public string CapabilityClaimType { get; set; } = LumoAuthDefaults.CapabilityClaimType;

    /// <summary>The claim type scopes are issued under, one claim for each scope value. Default: <c>scope</c>.</summary>
    public string ScopeClaimType { get; set; } = LumoAuthDefaults.ScopeClaimType;

    /// <summary>
    /// Also list the principal's permissions and issue each as a <see cref="PermissionClaimType"/> claim (one extra
    /// request per token). Default: false. The list is asked with the caller's token after the local verification
    /// passed, so it works only for a token that LumoAuth's own API accepts (see <see cref="UserInfoClaims"/>).
    /// </summary>
    public bool PermissionsAsClaims { get; set; }

    /// <summary>The claim type permissions are issued under when <see cref="PermissionsAsClaims"/> is on. Default: <c>permission</c>.</summary>
    public string PermissionClaimType { get; set; } = LumoAuthDefaults.PermissionClaimType;

    /// <summary>Keep the verified token in the authentication properties (<c>HttpContext.GetTokenAsync("access_token")</c>), for calls that the API makes as the caller. Default: true.</summary>
    public bool SaveToken { get; set; } = true;

    /// <summary>The realm reported in the <c>WWW-Authenticate</c> challenge.</summary>
    public string Realm { get; set; } = "LumoAuth";

    /// <summary>The metadata address in the form of the challenge: an absolute http(s) URL without a quote, or null.</summary>
    internal static string? MetadataUrl(string? value)
        => !string.IsNullOrWhiteSpace(value) && Uri.TryCreate(value.Trim(), UriKind.Absolute, out var uri)
           && (uri.Scheme == Uri.UriSchemeHttps || uri.Scheme == Uri.UriSchemeHttp)
            ? uri.AbsoluteUri.Replace("\"", "%22", StringComparison.Ordinal).Replace("\\", "%5C", StringComparison.Ordinal)
            : null;

    /// <summary>The message of the start-up failure for a missing audience.</summary>
    internal const string MissingAudienceMessage =
        "LumoAuth bearer authentication needs an audience, and none is set. Set the audience to the Resource URI of this API: "
        + "AddLumoAuthBearer(o => o.Audience = \"https://api.example.com\"), the configuration key LumoAuth:Audience, "
        + "or the environment variable LUMOAUTH_AUDIENCE. A token for another audience is refused.";
}

/// <summary>
/// Verifies a LumoAuth access token locally and turns it into a <see cref="ClaimsPrincipal"/>. The handler checks the
/// token with <see cref="AccessTokenVerifier"/>: the signature against the organization's keys, the issuer, the
/// audience of <see cref="LumoAuthBearerOptions.Audience"/>, the times, the type <c>at+jwt</c>, and the DPoP proof of a
/// bound token. It never asks LumoAuth whether a token is valid.
/// <para>The principal comes from the verified claims: <c>sub</c> (the name), one <c>scope</c> claim for each scope,
/// <c>client_id</c>, <c>agent_id</c> for an agent, roles and capabilities when the token carries them (each role as
/// LumoAuth names it and as its slug, see <see cref="LumoAuthRoles"/>), and <c>act</c> and
/// <c>authorization_details</c> as JSON claims.</para>
/// <para>A refused token gets 401 with <c>WWW-Authenticate: Bearer error="invalid_token"</c> (<c>DPoP</c> for a bound
/// token). A token that lacks a required scope gets 403 with <c>error="insufficient_scope"</c>. When the organization's
/// keys cannot be read, the answer is 503 and no token is accepted. The answer never says which check failed, and the
/// cause is in the log without the token.</para>
/// </summary>
public sealed class LumoAuthBearerHandler : AuthenticationHandler<LumoAuthBearerOptions>
{
    /// <summary>
    /// The verified token with <see cref="LumoAuthBearerOptions.SaveToken"/> off, for the ABAC checks of this request.
    /// It is a parameter, which is never stored, and not one of the saved tokens.
    /// </summary>
    internal const string UnsavedTokenParameter = "LumoAuth.AccessToken";

    /// <summary>
    /// True on a ticket of this handler whose token LumoAuth's own API does not accept: its audience is this API alone,
    /// or it is DPoP-bound. Checks at LumoAuth for such a principal run with the application's API key.
    /// </summary>
    internal const string ResourceOnlyParameter = "LumoAuth.TokenForThisApiOnly";

    /// <summary>The verified claims of the token, for code that needs more than the principal carries.</summary>
    internal const string ClaimsParameter = "LumoAuth.AccessTokenClaims";

    private enum Refusal
    {
        None,
        InvalidToken,
        InsufficientScope,
        Unavailable,
    }

    private readonly LumoAuthClient _lumo;
    private readonly LumoAuthBearerVerifiers _verifiers;
    private Refusal _refusal;
    private bool _dpopChallenge;

    public LumoAuthBearerHandler(IOptionsMonitor<LumoAuthBearerOptions> options, ILoggerFactory logger, UrlEncoder encoder, LumoAuthClient lumo, LumoAuthBearerVerifiers verifiers)
        : base(options, logger, encoder)
    {
        _lumo = lumo;
        _verifiers = verifiers;
    }

    protected override async Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        string authorization = Request.Headers.Authorization.ToString();
        if (AccessTokenVerifier.ParseAuthorization(authorization) is not { } credential)
        {
            // No Authorization header, or a scheme that is not ours: this scheme has nothing to say.
            return AuthenticateResult.NoResult();
        }
        var (scheme, token) = credential;
        _dpopChallenge = Options.RequireDpop || scheme.Equals(Jose.DpopProofSigner.Scheme, StringComparison.OrdinalIgnoreCase);

        AccessTokenClaims claims;
        try
        {
            var verifier = _verifiers.For(Scheme.Name, Options, _lumo, TimeProvider);
            string? proof = Request.Headers["DPoP"].ToString();
            var dpop = new DpopRequest(Request.Method, RequestUrl(), string.IsNullOrWhiteSpace(proof) ? null : proof, scheme);
            claims = await verifier.VerifyAsync(token, dpop, Context.RequestAborted).ConfigureAwait(false);
        }
        catch (LumoAuthTokenException e) when (e.Reason == LumoAuthTokenException.Reasons.KeysUnavailable)
        {
            return Unavailable(e);
        }
        catch (LumoAuthTokenException e)
        {
            _dpopChallenge |= e.Reason.StartsWith("DPOP_", StringComparison.Ordinal);
            return Refused(e.Reason);
        }
        catch (LumoAuthException e)
        {
            // Not a verdict about the token: the configuration or LumoAuth's discovery document is wrong.
            return Unavailable(e);
        }
        // at+jwt, or its long name application/at+jwt (RFC 9068), and no other value. The verifier checked it already.
        if (!(claims.Header.ValueKind == JsonValueKind.Object && claims.Header.TryGetProperty("typ", out var typ)
              && typ.ValueKind == JsonValueKind.String && AccessTokenVerifier.IsAccessTokenType(typ.GetString())))
        {
            return Refused(LumoAuthTokenException.Reasons.WrongType);
        }
        _dpopChallenge |= claims.IsDpopBound;

        var missing = claims.MissingScopes(Options.RequiredScopes.Where(s => !string.IsNullOrWhiteSpace(s)));
        if (missing.Count > 0)
        {
            _refusal = Refusal.InsufficientScope;
            Logger.LogInformation("LumoAuth access token refused: a required scope is missing");
            return AuthenticateResult.Fail("the access token lacks a required scope");
        }

        var identity = new ClaimsIdentity(Scheme.Name, Options.NameClaimType, Options.RoleClaimType);
        AddClaims(identity, claims, Options);

        // Whether LumoAuth's own API takes this token too. It does not for a token whose audience is this API alone.
        var acceptedByLumoAuth = !claims.IsDpopBound && OrgApiAccepts(claims.Audiences, _lumo.Issuer, _lumo.OrgId);
        if (acceptedByLumoAuth && (Options.UserInfoClaims || Options.PermissionsAsClaims))
        {
            if (await EnrichAsync(identity, claims, token).ConfigureAwait(false) is { } failed)
            {
                return failed;
            }
        }
        else if (Options.UserInfoClaims || Options.PermissionsAsClaims)
        {
            Logger.LogDebug("LumoAuth UserInfo and permission claims are skipped: LumoAuth's own API does not accept a token for this API alone");
        }

        var properties = new AuthenticationProperties();
        if (Options.SaveToken)
        {
            properties.StoreTokens(new[] { new AuthenticationToken { Name = "access_token", Value = token } });
        }
        else
        {
            properties.SetParameter(UnsavedTokenParameter, token);
        }
        properties.SetParameter(ResourceOnlyParameter, !acceptedByLumoAuth);
        properties.SetParameter(ClaimsParameter, claims);
        return AuthenticateResult.Success(new AuthenticationTicket(new ClaimsPrincipal(identity), properties, Scheme.Name));
    }

    /// <summary>
    /// The opt-in claims from LumoAuth, asked with the caller's token. It runs only after the local verification passed
    /// and can only add claims or refuse the request: it never makes a refused token valid.
    /// </summary>
    private async Task<AuthenticateResult?> EnrichAsync(ClaimsIdentity identity, AccessTokenClaims claims, string token)
    {
        using var asCaller = _lumo.WithAccessToken(token, null);
        try
        {
            if (Options.UserInfoClaims)
            {
                var info = await asCaller.Auth.UserInfoAsync(token, Context.RequestAborted).ConfigureAwait(false);
                if (!string.Equals(info.Sub, claims.Subject, StringComparison.Ordinal))
                {
                    Logger.LogWarning("LumoAuth access token refused: UserInfo names another subject");
                    return Refused("USERINFO_SUBJECT_MISMATCH");
                }
                AddUserInfoClaims(identity, info, Options);
            }
            if (Options.PermissionsAsClaims)
            {
                foreach (var slug in await asCaller.Permissions.ListSlugsAsync(Context.RequestAborted).ConfigureAwait(false))
                {
                    identity.AddClaim(new Claim(Options.PermissionClaimType, slug));
                }
            }
            return null;
        }
        catch (LumoAuthApiException e) when (e.StatusCode is 401 or 403)
        {
            // LumoAuth no longer accepts the token (revoked, or a missing scope for the list): the stricter answer wins.
            return Refused("LUMOAUTH_REFUSED_" + e.StatusCode);
        }
        catch (LumoAuthException e)
        {
            return Unavailable(e);
        }
    }

    private AuthenticateResult Refused(string reason)
    {
        _refusal = Refusal.InvalidToken;
        // The reason is a code of the SDK. It never holds the token or a claim of it.
        Logger.LogInformation("LumoAuth access token refused: {Reason}", reason);
        return AuthenticateResult.Fail("the access token was refused (" + reason + ")");
    }

    /// <summary>Not a verdict about the token: the challenge answers 503, and the cause stays in the log.</summary>
    private AuthenticateResult Unavailable(LumoAuthException cause)
    {
        Logger.LogWarning(cause, "LumoAuth access tokens cannot be verified now");
        _refusal = Refusal.Unavailable;
        return AuthenticateResult.Fail("access tokens cannot be verified now");
    }

    protected override async Task HandleChallengeAsync(AuthenticationProperties properties)
    {
        // The result of this request decides the answer. A route can challenge without an earlier authentication.
        await HandleAuthenticateOnceSafeAsync().ConfigureAwait(false);
        var scheme = _dpopChallenge || Options.RequireDpop ? Jose.DpopProofSigner.Scheme : "Bearer";
        var realm = Options.Realm.Replace("\\", "", StringComparison.Ordinal).Replace("\"", "", StringComparison.Ordinal);
        var refusal = _refusal;
        if (refusal == Refusal.None && Authorization.LumoAuthCheckFailure.Get(Context) is { StatusCode: StatusCodes.Status401Unauthorized })
        {
            // The token passed the local checks, and LumoAuth refused it in a check that ran with it (revoked, for example).
            refusal = Refusal.InvalidToken;
        }
        switch (refusal)
        {
            case Refusal.Unavailable:
                // No token is accepted while it cannot be checked, but a 401 would tell the client to drop a good one.
                Response.StatusCode = StatusCodes.Status503ServiceUnavailable;
                Response.Headers.CacheControl = "no-store";
                Response.ContentType = "application/json";
                await Response.WriteAsync("{\"error\":\"temporarily_unavailable\"}", Context.RequestAborted).ConfigureAwait(false);
                return;
            case Refusal.InsufficientScope:
                Response.StatusCode = StatusCodes.Status403Forbidden;
                Response.Headers.WWWAuthenticate = $"{scheme} realm=\"{realm}\", error=\"insufficient_scope\", scope=\"{ScopeList()}\"";
                return;
            case Refusal.InvalidToken:
                Response.StatusCode = StatusCodes.Status401Unauthorized;
                Response.Headers.WWWAuthenticate = $"{scheme} realm=\"{realm}\", error=\"invalid_token\"{ResourceMetadata()}";
                return;
            default:
                // No credential was sent: RFC 6750 section 3.1 asks for a challenge without an error code.
                Response.StatusCode = StatusCodes.Status401Unauthorized;
                Response.Headers.WWWAuthenticate = $"{scheme} realm=\"{realm}\"{ResourceMetadata()}";
                return;
        }
    }

    /// <summary>
    /// The <c>resource_metadata</c> parameter of a 401 challenge (RFC 9728), or nothing when the option is not set. The
    /// start-up check accepted only an absolute http(s) URL, and <see cref="Uri.AbsoluteUri"/> holds no quote and no backslash.
    /// </summary>
    private string ResourceMetadata()
        => LumoAuthBearerOptions.MetadataUrl(Options.ResourceMetadataUrl) is { } url ? $", resource_metadata=\"{url}\"" : "";

    protected override Task HandleForbiddenAsync(AuthenticationProperties properties)
    {
        // A LumoAuth check gave no decision. This path serves code that forbids without the authorization middleware,
        // such as an MVC authorization filter: the answer is 503, 502 or the challenge, and not the 403 of a denial.
        if (Authorization.LumoAuthCheckFailure.Get(Context) is { } failure)
        {
            return failure.StatusCode == StatusCodes.Status401Unauthorized ? HandleChallengeAsync(properties) : failure.WriteAsync(Context);
        }
        // An authorization policy refused a verified principal. The answer names no scope, because the policy is not ours.
        Response.StatusCode = StatusCodes.Status403Forbidden;
        return Task.CompletedTask;
    }

    /// <summary>The required scopes for the header: scope tokens only, so nothing can break out of the quoted string.</summary>
    private string ScopeList()
        => string.Join(' ', Options.RequiredScopes.Where(s => !string.IsNullOrWhiteSpace(s) && s.All(c => c is > ' ' and <= '~' and not '"' and not '\\')));

    /// <summary>
    /// The address that the client used, for the <c>htu</c> of a DPoP proof: the public origin and the path, without the
    /// query. The verifier drops the query and the fragment itself.
    /// </summary>
    private string RequestUrl()
    {
        var origin = string.IsNullOrWhiteSpace(Options.PublicOrigin)
            ? Request.Scheme + "://" + Request.Host.ToUriComponent()
            : Options.PublicOrigin.Trim().TrimEnd('/');
        return origin + Request.PathBase.ToUriComponent() + Request.Path.ToUriComponent();
    }

    /// <summary>
    /// Whether LumoAuth's own API accepts a token with these audiences, by the rule of the server: no audience, the
    /// organization's slug, a value that is not a URL (the client ID), or a URL that is the organization's issuer or
    /// lies beneath it. Every other URL names another resource server, such as this API.
    /// </summary>
    internal static bool OrgApiAccepts(IReadOnlyList<string> audiences, string issuer, string? orgId)
    {
        if (audiences.Count == 0)
        {
            return true;
        }
        var own = issuer.TrimEnd('/');
        foreach (var audience in audiences)
        {
            if (orgId is not null && audience == orgId)
            {
                return true;
            }
            if (!audience.StartsWith("http://", StringComparison.OrdinalIgnoreCase) && !audience.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
            var candidate = audience.TrimEnd('/');
            if (candidate.Equals(own, StringComparison.OrdinalIgnoreCase) || candidate.StartsWith(own + "/", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }
        return false;
    }

    private static readonly HashSet<string> TypedClaims = new(StringComparer.Ordinal)
    {
        "sub", "scope", "roles", "capabilities", "client_id", "is_agent", "agent_id", "act", "authorization_details",
    };

    /// <summary>
    /// Turns the verified claims of a token into .NET claims: the typed ones under the configured types, every other
    /// claim of the token under its own name.
    /// </summary>
    internal static void AddClaims(ClaimsIdentity identity, AccessTokenClaims token, LumoAuthBearerOptions options)
    {
        identity.AddClaim(new Claim(options.NameClaimType, token.Subject));
        identity.AddClaim(new Claim(ClaimTypes.NameIdentifier, token.Subject));
        foreach (var scope in token.Scopes.Distinct(StringComparer.Ordinal))
        {
            identity.AddClaim(new Claim(options.ScopeClaimType, scope));
        }
        if (!string.IsNullOrEmpty(token.ClientId))
        {
            identity.AddClaim(new Claim("client_id", token.ClientId));
        }
        if (token.IsAgent)
        {
            identity.AddClaim(new Claim("is_agent", "true", ClaimValueTypes.Boolean));
        }
        if (token.AgentId is { Length: > 0 } agentId)
        {
            identity.AddClaim(new Claim(LumoAuthDefaults.AgentIdClaimType, agentId));
        }
        var roles = Internal.Json.ToList(Internal.Json.GetProperty(token.Claims, "roles"))
            .Where(r => r.ValueKind == JsonValueKind.String).Select(r => r.GetString());
        foreach (var role in roles.SelectMany(LumoAuthRoles.ClaimValues).Distinct(StringComparer.Ordinal))
        {
            identity.AddClaim(new Claim(options.RoleClaimType, role));
        }
        foreach (var capability in token.Capabilities.Distinct(StringComparer.Ordinal))
        {
            identity.AddClaim(new Claim(options.CapabilityClaimType, capability));
        }
        if (token.Act is { } act)
        {
            identity.AddClaim(new Claim("act", act.GetRawText(), "JSON"));
        }
        if (token.AuthorizationDetails.Count > 0)
        {
            identity.AddClaim(new Claim("authorization_details", Internal.Json.GetProperty(token.Claims, "authorization_details")!.Value.GetRawText(), "JSON"));
        }
        if (token.Claims.ValueKind != JsonValueKind.Object)
        {
            return;
        }
        foreach (var property in token.Claims.EnumerateObject())
        {
            if (TypedClaims.Contains(property.Name) || property.Name == options.NameClaimType)
            {
                continue;
            }
            AddRawClaim(identity, property);
            if (property.Name == "email" && property.Value.ValueKind == JsonValueKind.String && property.Value.GetString() is { Length: > 0 } email)
            {
                identity.AddClaim(new Claim(ClaimTypes.Email, email));
            }
        }
    }

    /// <summary>Adds what UserInfo knows and the token did not carry. A claim that the token already gave is kept as the token gave it.</summary>
    internal static void AddUserInfoClaims(ClaimsIdentity identity, UserInfo info, LumoAuthBearerOptions options)
    {
        if (!string.IsNullOrEmpty(info.Email) && !identity.HasClaim(c => c.Type == ClaimTypes.Email))
        {
            identity.AddClaim(new Claim(ClaimTypes.Email, info.Email));
        }
        foreach (var role in info.Roles.SelectMany(LumoAuthRoles.ClaimValues).Distinct(StringComparer.Ordinal))
        {
            if (!identity.HasClaim(options.RoleClaimType, role))
            {
                identity.AddClaim(new Claim(options.RoleClaimType, role));
            }
        }
        foreach (var capability in info.Capabilities)
        {
            if (!identity.HasClaim(options.CapabilityClaimType, capability))
            {
                identity.AddClaim(new Claim(options.CapabilityClaimType, capability));
            }
        }
        if (info.Raw.ValueKind != JsonValueKind.Object)
        {
            return;
        }
        foreach (var property in info.Raw.EnumerateObject())
        {
            if (TypedClaims.Contains(property.Name) || property.Name == options.NameClaimType || identity.HasClaim(c => c.Type == property.Name))
            {
                continue;
            }
            AddRawClaim(identity, property);
        }
    }

    private static void AddRawClaim(ClaimsIdentity identity, JsonProperty property)
    {
        switch (property.Value.ValueKind)
        {
            case JsonValueKind.String:
                identity.AddClaim(new Claim(property.Name, property.Value.GetString() ?? ""));
                break;
            case JsonValueKind.Number:
            case JsonValueKind.True:
            case JsonValueKind.False:
                identity.AddClaim(new Claim(property.Name, property.Value.GetRawText()));
                break;
            case JsonValueKind.Object:
            case JsonValueKind.Array:
                identity.AddClaim(new Claim(property.Name, property.Value.GetRawText(), "JSON"));
                break;
        }
    }
}

/// <summary>
/// The access token verifiers of the bearer schemes of this application, one for each scheme. A verifier keeps the
/// organization's keys and the replay cache of DPoP proofs, so it must live longer than a request. Registered as a
/// singleton by <c>AddLumoAuthBearer</c>.
/// </summary>
public sealed class LumoAuthBearerVerifiers
{
    private sealed record Entry(string Audience, bool RequireDpop, IDpopReplayCache? Cache, TimeSpan ProofMaxAge, AccessTokenVerifier Verifier);

    private readonly ConcurrentDictionary<string, Entry> _byScheme = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, IDpopReplayCache> _replay = new(StringComparer.Ordinal);
    private IssuerKeySet? _keys;
    private readonly object _lock = new();

    /// <summary>How old a DPoP proof may be at this API, and the leeway for the times of a token.</summary>
    internal static readonly TimeSpan Window = TimeSpan.FromSeconds(60);

    internal AccessTokenVerifier For(string scheme, LumoAuthBearerOptions options, LumoAuthClient lumo, TimeProvider time)
    {
        var audience = options.Audience?.Trim();
        if (string.IsNullOrEmpty(audience))
        {
            throw new LumoAuthConfigException(LumoAuthBearerOptions.MissingAudienceMessage);
        }
        if (_byScheme.TryGetValue(scheme, out var entry) && entry.Audience == audience && entry.RequireDpop == options.RequireDpop
            && ReferenceEquals(entry.Cache, options.DpopReplayCache) && entry.ProofMaxAge == options.DpopProofMaxAge)
        {
            return entry.Verifier;
        }
        lock (_lock)
        {
            // One key set for every scheme: an unknown kid then causes at most one fetch in 30 seconds for the application.
            _keys ??= IssuerKeySet.For(lumo, time);
            var cache = options.DpopReplayCache ?? _replay.GetOrAdd(scheme, _ => new InMemoryDpopReplayCache(timeProvider: time));
            var verifier = new AccessTokenVerifier(new AccessTokenVerifierOptions
            {
                Resource = audience,
                Keys = _keys,
                RequireDpop = options.RequireDpop,
                ClockSkew = Window,
                // The start-up check refused a value above 300 seconds, and the verifier refuses it too.
                ProofMaxAge = options.DpopProofMaxAge,
                ReplayCache = cache,
                TimeProvider = time,
            });
            _byScheme[scheme] = new Entry(audience, options.RequireDpop, options.DpopReplayCache, options.DpopProofMaxAge, verifier);
            return verifier;
        }
    }
}

/// <summary>
/// Fills <see cref="LumoAuthBearerOptions.Audience"/> from the configuration and the environment when the code left it
/// out, and refuses a bearer scheme without an audience.
/// </summary>
internal sealed class LumoAuthBearerOptionsSetup : IPostConfigureOptions<LumoAuthBearerOptions>, IValidateOptions<LumoAuthBearerOptions>
{
    private readonly IServiceProvider _services;
    private readonly HashSet<string> _schemes;

    public LumoAuthBearerOptionsSetup(IServiceProvider services, LumoAuthBearerSchemes schemes)
    {
        _services = services;
        _schemes = schemes.Names;
    }

    public void PostConfigure(string? name, LumoAuthBearerOptions options)
    {
        if (name is null || !_schemes.Contains(name) || !string.IsNullOrWhiteSpace(options.Audience))
        {
            return;
        }
        // 1. The LumoAuth section that AddLumoAuth was given. 2. The same key of the application's configuration.
        // 3. The standard name, in the application's configuration and then in the environment, also when the
        // application has no configuration at all.
        var section = _services.GetService<LumoAuthConfigurationSection>()?.Section;
        var root = _services.GetService<IConfiguration>();
        options.Audience = FirstNonBlank(
            section?["Audience"],
            root?[LumoAuthDefaults.ConfigurationSection + ":Audience"],
            LumoAuthFlatConfiguration.From(_services).Get(LumoAuthBearerOptions.EnvAudience));
    }

    public ValidateOptionsResult Validate(string? name, LumoAuthBearerOptions options)
    {
        if (name is null || !_schemes.Contains(name))
        {
            return ValidateOptionsResult.Skip;
        }
        if (string.IsNullOrWhiteSpace(options.Audience))
        {
            // A LumoAuth error class, so the start-up failure reads the same in every LumoAuth SDK.
            throw new LumoAuthConfigException(LumoAuthBearerOptions.MissingAudienceMessage);
        }
        if (!string.IsNullOrWhiteSpace(options.PublicOrigin)
            && !(Uri.TryCreate(options.PublicOrigin.Trim(), UriKind.Absolute, out var origin)
                 && (origin.Scheme == Uri.UriSchemeHttps || origin.Scheme == Uri.UriSchemeHttp)
                 && origin.AbsolutePath == "/" && origin.Query.Length == 0 && origin.Fragment.Length == 0))
        {
            throw new LumoAuthConfigException("LumoAuthBearerOptions.PublicOrigin must be an origin such as https://api.example.com, without a path");
        }
        if (options.DpopProofMaxAge.TotalSeconds > AccessTokenVerifier.ProofMaxAgeLimitSeconds)
        {
            throw new LumoAuthConfigException(
                $"LumoAuthBearerOptions.DpopProofMaxAge is at most {AccessTokenVerifier.ProofMaxAgeLimitSeconds} seconds, the value that LumoAuth itself uses. "
                + $"The default is {AccessTokenVerifier.ProofMaxAgeDefaultSeconds} seconds");
        }
        if (!string.IsNullOrWhiteSpace(options.ResourceMetadataUrl) && LumoAuthBearerOptions.MetadataUrl(options.ResourceMetadataUrl) is null)
        {
            throw new LumoAuthConfigException(
                "LumoAuthBearerOptions.ResourceMetadataUrl must be an absolute http(s) URL such as https://api.example.com/.well-known/oauth-protected-resource");
        }
        return ValidateOptionsResult.Success;
    }

    private static string? FirstNonBlank(params string?[] values) => values.FirstOrDefault(v => !string.IsNullOrWhiteSpace(v))?.Trim();
}

/// <summary>The names of the bearer schemes that <c>AddLumoAuthBearer</c> added.</summary>
internal sealed class LumoAuthBearerSchemes
{
    public HashSet<string> Names { get; } = new(StringComparer.Ordinal);
}

/// <summary>The configuration section that <c>AddLumoAuth(IConfiguration)</c> read, for settings of the integration that are not client options.</summary>
internal sealed class LumoAuthConfigurationSection
{
    public LumoAuthConfigurationSection(IConfiguration section, IConfiguration? given = null)
    {
        Section = section;
        Given = given ?? section;
    }

    public IConfiguration Section { get; }

    /// <summary>The configuration as the application passed it: the root, where the standard <c>LUMOAUTH_…</c> names are keys.</summary>
    public IConfiguration Given { get; }
}

/// <summary>Adds the LumoAuth authentication schemes to an <see cref="AuthenticationBuilder"/>.</summary>
public static class LumoAuthAuthenticationBuilderExtensions
{
    /// <summary>
    /// Authenticates requests that carry a LumoAuth access token (<c>Authorization: Bearer</c>, or <c>DPoP</c> for a
    /// bound token) under the <see cref="LumoAuthDefaults.BearerScheme"/> scheme. Users and agents are handled alike.
    /// The token is verified locally, and its audience must be this API:
    /// <code>
    /// builder.Services.AddAuthentication(LumoAuthDefaults.BearerScheme)
    ///     .AddLumoAuthBearer(o => o.Audience = "https://api.example.com");
    /// </code>
    /// The audience is required: set it in code, with <c>LumoAuth:Audience</c> or with <c>LUMOAUTH_AUDIENCE</c>. An
    /// application that adds this scheme without an audience fails when it starts, with a
    /// <see cref="LumoAuthConfigException"/> that says what to set.
    /// </summary>
    public static AuthenticationBuilder AddLumoAuthBearer(this AuthenticationBuilder builder, Action<LumoAuthBearerOptions>? configure = null)
        => AddLumoAuthBearer(builder, LumoAuthDefaults.BearerScheme, configure);

    /// <summary><see cref="AddLumoAuthBearer(AuthenticationBuilder, Action{LumoAuthBearerOptions}?)"/> under a scheme name of your own.</summary>
    public static AuthenticationBuilder AddLumoAuthBearer(this AuthenticationBuilder builder, string scheme, Action<LumoAuthBearerOptions>? configure = null)
    {
        ArgumentNullException.ThrowIfNull(builder);
        ArgumentException.ThrowIfNullOrEmpty(scheme);
        var schemes = builder.Services.FirstOrDefault(d => d.ServiceType == typeof(LumoAuthBearerSchemes))?.ImplementationInstance as LumoAuthBearerSchemes;
        if (schemes is null)
        {
            schemes = new LumoAuthBearerSchemes();
            builder.Services.AddSingleton(schemes);
        }
        schemes.Names.Add(scheme);
        builder.Services.TryAddSingleton<LumoAuthBearerVerifiers>();
        builder.Services.TryAddSingleton<LumoAuthBearerOptionsSetup>();
        builder.Services.TryAddEnumerable(ServiceDescriptor.Singleton<IPostConfigureOptions<LumoAuthBearerOptions>, LumoAuthBearerOptionsSetup>(sp => sp.GetRequiredService<LumoAuthBearerOptionsSetup>()));
        builder.Services.TryAddEnumerable(ServiceDescriptor.Singleton<IValidateOptions<LumoAuthBearerOptions>, LumoAuthBearerOptionsSetup>(sp => sp.GetRequiredService<LumoAuthBearerOptionsSetup>()));
        // The audience is checked when the application starts, not at the first request.
        builder.Services.AddOptions<LumoAuthBearerOptions>(scheme).ValidateOnStart();
        return builder.AddScheme<LumoAuthBearerOptions, LumoAuthBearerHandler>(scheme, "LumoAuth bearer token", configure);
    }
}

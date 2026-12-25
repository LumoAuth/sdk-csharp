using LumoAuth.Models;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace LumoAuth.AspNetCore.Authorization;

/// <summary>
/// The current principal, the client to check with, and the options that scope the check to them.
/// <para><see cref="UserAccessToken"/> is the signed-in user's own access token, when the request has
/// one: the token of the authentication scheme that signed this request in. A token that no scheme verified is
/// never used, also not one in the <c>Authorization</c> header. ABAC checks need it, because the ABAC routes
/// refuse API keys. It is null when the scheme has no token.</para>
/// </summary>
public sealed record LumoAuthPrincipal(string Name, LumoAuthClient Client, CheckOptions Options, string? UserAccessToken = null)
{
    /// <summary>
    /// A client that acts as the signed-in user, for the ABAC routes; null when the request has no
    /// user access token. It never falls back to the API key.
    /// </summary>
    public LumoAuthClient? UserClient(LumoAuthClient root)
    {
        if (string.IsNullOrEmpty(UserAccessToken))
        {
            return null;
        }
        return ReferenceEquals(Client, root) ? root.WithAccessToken(UserAccessToken) : Client;
    }

    /// <summary>
    /// True when the request came with a bearer token whose audience is this API alone (or that is DPoP-bound).
    /// LumoAuth's own API does not accept such a token, so <see cref="UserAccessToken"/> is null: permission and
    /// relationship checks run with the application's API key, and ABAC checks are denied.
    /// </summary>
    public bool TokenIsForThisApiOnly { get; init; }

    /// <summary>The user's access token shows as present or absent.</summary>
    private bool PrintMembers(System.Text.StringBuilder builder)
    {
        builder.Append("Name = ").Append(Name).Append(", Options = ").Append(Options)
            .Append(", UserAccessToken = ").Append(ModelHelpers.Presence(UserAccessToken));
        return true;
    }
}

/// <summary>
/// Authorization checks for the current request's principal, as a scoped service you inject into
/// controllers, minimal API handlers, Razor pages or Blazor components:
/// <code>
/// app.MapDelete("/documents/{id}", async (string id, ILumoAuthorization authz) =>
///     await authz.IsOwnerAsync($"document:{id}") ? Results.NoContent() : Results.Forbid());
/// </code>
/// When the principal signed in with a LumoAuth token (the bearer scheme, or OpenID Connect with
/// saved tokens), checks run under that token, so they need no API key. Otherwise permission and
/// relation checks run with the application's API key on behalf of the principal's name (the
/// <c>sub</c>). The API key then needs the <c>authz:check</c> scope. ABAC checks always need the user's own token
/// (see <see cref="AbacAsync"/>).
/// <para>The methods throw when LumoAuth gives no decision (an outage, a refused credential). They never answer yes
/// for an error. The <c>Require*</c> attributes and endpoint methods answer 503 or 502 for the same failure.</para>
/// </summary>
public interface ILumoAuthorization
{
    /// <summary>Whether the current principal holds a permission.</summary>
    Task<bool> CanAsync(string permission, CancellationToken cancellationToken = default);

    /// <summary>Whether the current principal holds every permission.</summary>
    Task<bool> CanAllAsync(IEnumerable<string> permissions, CancellationToken cancellationToken = default);

    /// <summary>Whether the current principal holds at least one permission.</summary>
    Task<bool> CanAnyAsync(IEnumerable<string> permissions, CancellationToken cancellationToken = default);

    /// <summary>Whether <c>user:&lt;principal&gt;</c> has a relation to an object ("document:123").</summary>
    Task<bool> HasRelationAsync(string @object, string relation, CancellationToken cancellationToken = default);

    Task<bool> IsViewerAsync(string @object, CancellationToken cancellationToken = default);

    Task<bool> IsEditorAsync(string @object, CancellationToken cancellationToken = default);

    Task<bool> IsOwnerAsync(string @object, CancellationToken cancellationToken = default);

    /// <summary>
    /// An ABAC decision for the current principal. The check runs with the user's own access token,
    /// which needs the <c>abac:read</c> scope. Without a user token the call returns false (denied)
    /// and logs a warning; it never sends the API key, because the ABAC routes refuse API keys.
    /// </summary>
    Task<bool> AbacAsync(string resourceType, string action, string? resourceId = null, object? context = null, CancellationToken cancellationToken = default);

    /// <summary>The current authenticated principal, or a <see cref="LumoAuthPrincipalException"/> when there is none.</summary>
    Task<LumoAuthPrincipal> GetPrincipalAsync(CancellationToken cancellationToken = default);
}

/// <summary>No authenticated principal is available for a LumoAuth check (the request is anonymous).</summary>
public sealed class LumoAuthPrincipalException : Errors.LumoAuthException
{
    public LumoAuthPrincipalException(string message) : base(message)
    {
    }
}

/// <summary>The default <see cref="ILumoAuthorization"/>, over <see cref="IHttpContextAccessor"/>.</summary>
public sealed class LumoAuthorization : ILumoAuthorization
{
    private readonly LumoAuthClient _lumo;
    private readonly IHttpContextAccessor _accessor;
    private readonly ILogger _logger;

    public LumoAuthorization(LumoAuthClient lumo, IHttpContextAccessor accessor, ILogger<LumoAuthorization>? logger = null)
    {
        _lumo = lumo;
        _accessor = accessor;
        _logger = (ILogger?)logger ?? NullLogger.Instance;
    }

    public async Task<bool> CanAsync(string permission, CancellationToken cancellationToken = default)
    {
        var p = await GetPrincipalAsync(cancellationToken).ConfigureAwait(false);
        return await p.Client.Permissions.CheckAsync(permission, p.Options, cancellationToken).ConfigureAwait(false);
    }

    public async Task<bool> CanAllAsync(IEnumerable<string> permissions, CancellationToken cancellationToken = default)
    {
        var p = await GetPrincipalAsync(cancellationToken).ConfigureAwait(false);
        return await p.Client.Permissions.CheckAllAsync(permissions, p.Options, cancellationToken).ConfigureAwait(false);
    }

    public async Task<bool> CanAnyAsync(IEnumerable<string> permissions, CancellationToken cancellationToken = default)
    {
        var p = await GetPrincipalAsync(cancellationToken).ConfigureAwait(false);
        return await p.Client.Permissions.CheckAnyAsync(permissions, p.Options, cancellationToken).ConfigureAwait(false);
    }

    public async Task<bool> HasRelationAsync(string @object, string relation, CancellationToken cancellationToken = default)
    {
        var p = await GetPrincipalAsync(cancellationToken).ConfigureAwait(false);
        return await p.Client.Zanzibar.CheckAsync(@object, relation, "user:" + p.Name, cancellationToken).ConfigureAwait(false);
    }

    public Task<bool> IsViewerAsync(string @object, CancellationToken cancellationToken = default) => HasRelationAsync(@object, "viewer", cancellationToken);

    public Task<bool> IsEditorAsync(string @object, CancellationToken cancellationToken = default) => HasRelationAsync(@object, "editor", cancellationToken);

    public Task<bool> IsOwnerAsync(string @object, CancellationToken cancellationToken = default) => HasRelationAsync(@object, "owner", cancellationToken);

    public async Task<bool> AbacAsync(string resourceType, string action, string? resourceId = null, object? context = null, CancellationToken cancellationToken = default)
    {
        var p = await GetPrincipalAsync(cancellationToken).ConfigureAwait(false);
        var client = p.UserClient(_lumo);
        if (client is null)
        {
            _logger.LogWarning(p.TokenIsForThisApiOnly ? ResourceTokenMessage : NoUserTokenMessage, resourceType, action);
            return false;
        }
        return await client.Abac.IsAllowedAsync(new AbacCheck(resourceType, action, resourceId) { Context = context }, cancellationToken).ConfigureAwait(false);
    }

    public async Task<LumoAuthPrincipal> GetPrincipalAsync(CancellationToken cancellationToken = default)
    {
        var context = _accessor.HttpContext ?? throw new LumoAuthPrincipalException("no HTTP request is in progress for the LumoAuth check");
        return await ResolveAsync(context, _lumo).ConfigureAwait(false);
    }

    /// <summary>The warning logged when an ABAC check is denied for want of a user access token.</summary>
    internal const string ResourceTokenMessage =
        "LumoAuth ABAC check {ResourceType}/{Action} denied: the request came with an access token for this API alone. "
        + "LumoAuth's ABAC routes need a token that LumoAuth's own API accepts, and they refuse the organization API key. "
        + "Check a permission or a relationship for this principal, or read the token's scopes.";

    /// <summary>The warning logged when an ABAC check is denied for want of a user access token.</summary>
    internal const string NoUserTokenMessage =
        "LumoAuth ABAC check {ResourceType}/{Action} denied: the request has no user access token. "
        + "ABAC needs the signed-in user's token with the abac:read scope (save tokens on the authentication scheme "
        + "that signs the request in); the organization API key is not accepted.";

    /// <summary>
    /// Resolves the principal of a request: its name, a client that checks under the token of the scheme
    /// that signed it in when there is one (else the API-key client), and the user access token for ABAC.
    /// </summary>
    internal static async Task<LumoAuthPrincipal> ResolveAsync(HttpContext context, LumoAuthClient lumo)
    {
        var user = context.User;
        if (user?.Identity is not { IsAuthenticated: true })
        {
            throw new LumoAuthPrincipalException("no authenticated principal for the LumoAuth check");
        }
        var name = SubjectOf(user) ?? throw new LumoAuthPrincipalException("the authenticated principal has no sub claim");
        var session = context.RequestServices?.GetService(typeof(Authentication.LumoAuthSessionTokens)) as Authentication.LumoAuthSessionTokens;
        string? unsaved = null;
        foreach (var result in await AuthenticatedByAsync(context, name).ConfigureAwait(false))
        {
            // A session's token is renewed when it is about to expire, and has the session's DPoP key.
            if (session is not null && await session.IsSessionSchemeAsync(context, result.Ticket?.AuthenticationScheme).ConfigureAwait(false))
            {
                if (await session.GetAccessTokenAsync(context.RequestAborted).ConfigureAwait(false) is { Length: > 0 } own)
                {
                    return new LumoAuthPrincipal(name, session.Dpop is { } dpop ? lumo.WithAccessToken(own, dpop) : lumo.WithAccessToken(own), CheckOptions.None, own);
                }
            }
            else if (result.Properties?.GetParameter<bool>(Authentication.LumoAuthBearerHandler.ResourceOnlyParameter) == true)
            {
                // A bearer token for this API alone. LumoAuth's own API refuses it, and the API must not replay the
                // caller's token there. The checks run with the application's API key and name the token's subject.
                return new LumoAuthPrincipal(name, lumo, SubjectOptions(name), null) { TokenIsForThisApiOnly = true };
            }
            else if (result.Properties?.GetTokenValue("access_token") is { Length: > 0 } saved)
            {
                return new LumoAuthPrincipal(name, lumo.WithAccessToken(saved), CheckOptions.None, saved);
            }
            unsaved ??= result.Properties?.GetParameter<string>(Authentication.LumoAuthBearerHandler.UnsavedTokenParameter);
        }
        return new LumoAuthPrincipal(name, lumo, SubjectOptions(name), unsaved);
    }

    /// <summary>
    /// The results of the authentication schemes that signed this request in as <paramref name="name"/>. An application
    /// can have several schemes (a cookie for its pages, bearer tokens for its API), and a request can carry the
    /// credentials of more than one: only the token of the scheme that gave the principal may act for it. A token that
    /// no scheme verified, such as a header next to a cookie session, is never used.
    /// </summary>
    private static async Task<IReadOnlyList<AuthenticateResult>> AuthenticatedByAsync(HttpContext context, string name)
    {
        var results = new List<AuthenticateResult>();
        if (context.RequestServices?.GetService(typeof(IAuthenticationSchemeProvider)) is not IAuthenticationSchemeProvider schemes)
        {
            return results;
        }
        // UseAuthentication leaves its result here, and UseAuthorization the one of a policy with its own schemes
        // (joined with ';' and without their tokens, so each scheme is asked again; handlers keep their result).
        var ticketScheme = context.Features.Get<IAuthenticateResultFeature>()?.AuthenticateResult?.Ticket?.AuthenticationScheme;
        var names = new List<string>();
        foreach (var candidate in (ticketScheme ?? "").Split(';', StringSplitOptions.RemoveEmptyEntries))
        {
            if (await schemes.GetSchemeAsync(candidate).ConfigureAwait(false) is not null)
            {
                names.Add(candidate);
            }
        }
        if (names.Count == 0 && (await schemes.GetDefaultAuthenticateSchemeAsync().ConfigureAwait(false))?.Name is { } byDefault)
        {
            names.Add(byDefault); // the application set HttpContext.User itself
        }
        foreach (var scheme in names)
        {
            var result = await context.AuthenticateAsync(scheme).ConfigureAwait(false);
            if (result.Succeeded && string.Equals(SubjectOf(result.Principal), name, StringComparison.Ordinal))
            {
                results.Add(result);
            }
        }
        return results;
    }

    private static string? SubjectOf(System.Security.Claims.ClaimsPrincipal user)
        => user.FindFirst(LumoAuthDefaults.NameClaimType)?.Value
           ?? user.FindFirst(System.Security.Claims.ClaimTypes.NameIdentifier)?.Value
           ?? user.Identity?.Name;

    /// <summary>
    /// Check options for a principal checked under the configured API key. LumoAuth token subjects are
    /// the user's UUID, or <c>agent_&lt;agent id&gt;</c> for agents.
    /// </summary>
    internal static CheckOptions SubjectOptions(string sub)
    {
        const string AgentPrefix = "agent_";
        return sub.StartsWith(AgentPrefix, StringComparison.Ordinal) && sub.Length > AgentPrefix.Length
            ? CheckOptions.ForAgent(sub[AgentPrefix.Length..])
            : CheckOptions.ForUser(sub);
    }
}

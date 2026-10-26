using LumoAuth.Models;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;

namespace LumoAuth.AspNetCore.Authorization;

/// <summary>The current principal, the client to check with, and the options that scope the check to them.</summary>
public sealed record LumoAuthPrincipal(string Name, LumoAuthClient Client, CheckOptions Options);

/// <summary>
/// Authorization checks for the current request's principal, as a scoped service you inject into
/// controllers, minimal API handlers, Razor pages or Blazor components:
/// <code>
/// app.MapDelete("/documents/{id}", async (string id, ILumoAuthorization authz) =>
///     await authz.IsOwnerAsync($"document:{id}") ? Results.NoContent() : Results.Forbid());
/// </code>
/// When the principal signed in with a LumoAuth token (the bearer scheme, or OpenID Connect with
/// saved tokens), checks run under that token, so they need no API key. Otherwise they run with the
/// application's API key on behalf of the principal's name (the <c>sub</c>).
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

    /// <summary>An ABAC decision for the current principal.</summary>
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

    public LumoAuthorization(LumoAuthClient lumo, IHttpContextAccessor accessor)
    {
        _lumo = lumo;
        _accessor = accessor;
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
        return await p.Client.Abac.IsAllowedAsync(new AbacCheck(resourceType, action, resourceId) { Context = context }, cancellationToken).ConfigureAwait(false);
    }

    public async Task<LumoAuthPrincipal> GetPrincipalAsync(CancellationToken cancellationToken = default)
    {
        var context = _accessor.HttpContext ?? throw new LumoAuthPrincipalException("no HTTP request is in progress for the LumoAuth check");
        return await ResolveAsync(context, _lumo).ConfigureAwait(false);
    }

    /// <summary>Resolves the principal of a request: its name, and a client that checks under its bearer token when one was saved.</summary>
    internal static async Task<LumoAuthPrincipal> ResolveAsync(HttpContext context, LumoAuthClient lumo)
    {
        var user = context.User;
        if (user?.Identity is not { IsAuthenticated: true })
        {
            throw new LumoAuthPrincipalException("no authenticated principal for the LumoAuth check");
        }
        var name = user.FindFirst(LumoAuthDefaults.NameClaimType)?.Value
                   ?? user.FindFirst(System.Security.Claims.ClaimTypes.NameIdentifier)?.Value
                   ?? user.Identity.Name
                   ?? throw new LumoAuthPrincipalException("the authenticated principal has no sub claim");
        string? token = null;
        try
        {
            token = await context.GetTokenAsync("access_token").ConfigureAwait(false);
        }
        catch (InvalidOperationException)
        {
            // No default authentication scheme that can hand back tokens: fall through to the API key.
        }
        return string.IsNullOrEmpty(token)
            ? new LumoAuthPrincipal(name, lumo, SubjectOptions(name))
            : new LumoAuthPrincipal(name, lumo.WithAccessToken(token), CheckOptions.None);
    }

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

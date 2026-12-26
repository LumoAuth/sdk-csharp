using LumoAuth.Errors;
using LumoAuth.Internal;
using LumoAuth.Models;

namespace LumoAuth.Resources;

/// <summary>
/// RBAC permission checks for the authenticated principal: single checks, bulk checks, logical
/// combinations, and listing.
/// <para>The endpoints infer the organization from the credential, so this namespace works
/// without an org ID.</para>
/// <para>Each check runs for the caller unless <see cref="CheckOptions.UserId"/> or
/// <see cref="CheckOptions.AgentId"/> names another subject. That needs the <c>authz:check</c> scope
/// (an API key can hold it), else the server answers 403
/// <c>INSUFFICIENT_PERMISSIONS</c>. A user is named by the LumoAuth user id (a UUID); an id that the
/// organization does not have gets 404 <c>SUBJECT_NOT_FOUND</c>.</para>
/// <code>
/// bool ok = await lumo.Permissions.CheckAsync("document.edit");
/// bool ok = await lumo.Permissions.CheckAsync("document.edit", CheckOptions.ForUser(userId));
/// </code>
/// </summary>
public sealed class PermissionsResource
{
    private readonly HttpTransport _http;

    public PermissionsResource(HttpTransport http)
    {
        _http = http;
    }

    /// <summary>Whether the principal holds a permission.</summary>
    public Task<bool> CheckAsync(string permission, CheckOptions? options = null, CancellationToken cancellationToken = default)
    {
        return UnreadableAnswer.IsFalse(CheckDetailedAsync(permission, options, cancellationToken), check => check.Allowed);
    }

    /// <summary><see cref="CheckAsync"/> with the full response: the slug, the principal evaluated, the context echoed back.</summary>
    public async Task<PermissionCheck> CheckDetailedAsync(string permission, CheckOptions? options = null, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(permission))
        {
            throw new LumoAuthValidationException("a permission slug is required");
        }
        var body = CheckBody(options);
        body["permission"] = permission;
        return await _http.CallAsync<PermissionCheck>(Routes.PermissionsCheck, null, ApiRequest.Json(body), cancellationToken).ConfigureAwait(false)
               ?? throw UnreadableAnswer.Error("the permission check returned no body");
    }

    /// <summary>Evaluates many permissions in one round trip; one decision per requested slug.</summary>
    public async Task<PermissionBulkCheck> CheckBulkAsync(IEnumerable<string> permissions, CheckOptions? options = null, CancellationToken cancellationToken = default)
    {
        var slugs = RequirePermissions(permissions);
        var body = CheckBody(options);
        body["permissions"] = slugs;
        return await _http.CallAsync<PermissionBulkCheck>(Routes.PermissionsCheckBulk, null, ApiRequest.Json(body), cancellationToken).ConfigureAwait(false)
               ?? throw new LumoAuthValidationException("the bulk permission check returned no body");
    }

    /// <summary>Whether the principal holds at least one of the permissions (logical OR).</summary>
    public Task<bool> CheckAnyAsync(IEnumerable<string> permissions, CheckOptions? options = null, CancellationToken cancellationToken = default)
    {
        return UnreadableAnswer.IsFalse(CheckAnyDetailedAsync(permissions, options, cancellationToken), check => check.Allowed);
    }

    public Task<PermissionMultiCheck> CheckAnyDetailedAsync(IEnumerable<string> permissions, CheckOptions? options = null, CancellationToken cancellationToken = default)
    {
        return MultiCheckAsync(Routes.PermissionsCheckAny, permissions, options, cancellationToken);
    }

    /// <summary>Whether the principal holds every one of the permissions (logical AND).</summary>
    public Task<bool> CheckAllAsync(IEnumerable<string> permissions, CheckOptions? options = null, CancellationToken cancellationToken = default)
    {
        return UnreadableAnswer.IsFalse(CheckAllDetailedAsync(permissions, options, cancellationToken), check => check.Allowed);
    }

    public Task<PermissionMultiCheck> CheckAllDetailedAsync(IEnumerable<string> permissions, CheckOptions? options = null, CancellationToken cancellationToken = default)
    {
        return MultiCheckAsync(Routes.PermissionsCheckAll, permissions, options, cancellationToken);
    }

    /// <summary>
    /// Every permission granted to the authenticated principal. A user access token needs the
    /// <c>authz:read</c> scope (or the blanket <c>admin</c> scope). Organization API keys cannot hold
    /// that scope, so with an API key this throws <see cref="LumoAuthPermissionDeniedException"/>
    /// whose <see cref="LumoAuthPermissionDeniedException.RequiredScopes"/> is <c>["authz:read"]</c>.
    /// </summary>
    public async Task<PermissionList> ListAsync(CancellationToken cancellationToken = default)
    {
        return await _http.CallAsync<PermissionList>(Routes.PermissionsList, null, null, cancellationToken).ConfigureAwait(false)
               ?? new PermissionList();
    }

    /// <summary>Just the permission slugs granted to the principal. Needs <c>authz:read</c> like <see cref="ListAsync"/>.</summary>
    public async Task<IReadOnlyList<string>> ListSlugsAsync(CancellationToken cancellationToken = default)
    {
        return (await ListAsync(cancellationToken).ConfigureAwait(false)).Slugs;
    }

    private async Task<PermissionMultiCheck> MultiCheckAsync(string route, IEnumerable<string> permissions, CheckOptions? options, CancellationToken cancellationToken)
    {
        var slugs = RequirePermissions(permissions);
        var body = CheckBody(options);
        body["permissions"] = slugs;
        return await _http.CallAsync<PermissionMultiCheck>(route, null, ApiRequest.Json(body), cancellationToken).ConfigureAwait(false)
               ?? throw UnreadableAnswer.Error("the permission check returned no body");
    }

    private static string[] RequirePermissions(IEnumerable<string>? permissions)
    {
        var slugs = permissions?.ToArray() ?? Array.Empty<string>();
        if (slugs.Length == 0)
        {
            throw new LumoAuthValidationException("at least one permission is required");
        }
        return slugs;
    }

    private static Dictionary<string, object?> CheckBody(CheckOptions? options)
    {
        var body = new Dictionary<string, object?>(StringComparer.Ordinal);
        if (options is null)
        {
            return body;
        }
        if (options.Context is not null)
        {
            body["context"] = options.Context;
        }
        SafeValues.RefuseBlank(options.UserId, "CheckOptions.UserId");
        SafeValues.RefuseBlank(options.AgentId, "CheckOptions.AgentId");
        var hasUser = options.UserId is not null;
        var hasAgent = options.AgentId is not null;
        if (hasUser && hasAgent)
        {
            throw new LumoAuthValidationException("set UserId or AgentId on CheckOptions, not both");
        }
        // The server reads the checked principal from `subject`; a top-level `user_id` is ignored
        // and would silently answer for the caller instead.
        if (hasUser)
        {
            body["subject"] = new Dictionary<string, string> { ["type"] = "user", ["id"] = options.UserId! };
        }
        else if (hasAgent)
        {
            body["subject"] = new Dictionary<string, string> { ["type"] = "agent", ["id"] = options.AgentId! };
        }
        return body;
    }
}

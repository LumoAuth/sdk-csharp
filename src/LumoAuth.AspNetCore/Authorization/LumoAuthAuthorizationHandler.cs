using System.Text.RegularExpressions;
using LumoAuth.Errors;
using LumoAuth.Models;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;

namespace LumoAuth.AspNetCore.Authorization;

/// <summary>
/// Evaluates <see cref="PermissionRequirement"/>, <see cref="RelationRequirement"/> and
/// <see cref="AbacRequirement"/> against LumoAuth for the current principal. A LumoAuth failure
/// (network, 5xx) leaves the requirement unmet, so the request ends in 403 rather than 500, and is
/// logged at warning level.
/// <para>An <see cref="AbacRequirement"/> runs with the signed-in user's own access token (it needs the
/// <c>abac:read</c> scope). When the request has no user token, the requirement stays unmet and the
/// handler logs why. It never sends the API key to the ABAC routes, which refuse API keys.</para>
/// </summary>
public sealed partial class LumoAuthAuthorizationHandler : IAuthorizationHandler
{
    private readonly LumoAuthClient _lumo;
    private readonly IHttpContextAccessor _accessor;
    private readonly ILogger<LumoAuthAuthorizationHandler> _logger;

    public LumoAuthAuthorizationHandler(LumoAuthClient lumo, IHttpContextAccessor accessor, ILogger<LumoAuthAuthorizationHandler> logger)
    {
        _lumo = lumo;
        _accessor = accessor;
        _logger = logger;
    }

    public async Task HandleAsync(AuthorizationHandlerContext context)
    {
        var pending = context.PendingRequirements.Where(r => r is PermissionRequirement or RelationRequirement or AbacRequirement).ToArray();
        if (pending.Length == 0)
        {
            return;
        }
        var httpContext = context.Resource as HttpContext ?? _accessor.HttpContext;
        if (httpContext is null)
        {
            return;
        }
        LumoAuthPrincipal principal;
        try
        {
            principal = await LumoAuthorization.ResolveAsync(httpContext, _lumo).ConfigureAwait(false);
        }
        catch (LumoAuthPrincipalException)
        {
            return; // anonymous: RequireAuthenticatedUser already fails the policy with a 401
        }
        foreach (var requirement in pending)
        {
            try
            {
                var satisfied = requirement switch
                {
                    PermissionRequirement p => await CheckAsync(principal, p, httpContext.RequestAborted).ConfigureAwait(false),
                    RelationRequirement r => await CheckAsync(principal, r, httpContext).ConfigureAwait(false),
                    AbacRequirement a => await CheckAsync(principal, a, httpContext, _lumo, _logger).ConfigureAwait(false),
                    _ => false,
                };
                if (satisfied)
                {
                    context.Succeed(requirement);
                }
            }
            catch (LumoAuthException e)
            {
                _logger.LogWarning(e, "LumoAuth check failed for {Requirement}; access denied", requirement);
            }
        }
    }

    private static Task<bool> CheckAsync(LumoAuthPrincipal principal, PermissionRequirement requirement, CancellationToken cancellationToken)
    {
        if (requirement.Permissions.Count == 1)
        {
            return principal.Client.Permissions.CheckAsync(requirement.Permissions[0], principal.Options, cancellationToken);
        }
        return requirement.Mode == RequirementMode.Any
            ? principal.Client.Permissions.CheckAnyAsync(requirement.Permissions, principal.Options, cancellationToken)
            : principal.Client.Permissions.CheckAllAsync(requirement.Permissions, principal.Options, cancellationToken);
    }

    private static Task<bool> CheckAsync(LumoAuthPrincipal principal, RelationRequirement requirement, HttpContext httpContext)
    {
        var @object = Fill(requirement.ObjectTemplate, httpContext);
        return principal.Client.Zanzibar.CheckAsync(@object, requirement.Relation, "user:" + principal.Name, httpContext.RequestAborted);
    }

    private static Task<bool> CheckAsync(LumoAuthPrincipal principal, AbacRequirement requirement, HttpContext httpContext, LumoAuthClient root, ILogger logger)
    {
        var client = principal.UserClient(root);
        if (client is null)
        {
            logger.LogWarning(LumoAuthorization.NoUserTokenMessage, requirement.ResourceType, requirement.Action);
            return Task.FromResult(false);
        }
        var resourceId = requirement.ResourceIdTemplate is null ? null : Fill(requirement.ResourceIdTemplate, httpContext);
        return client.Abac.IsAllowedAsync(new AbacCheck(requirement.ResourceType, requirement.Action, resourceId), httpContext.RequestAborted);
    }

    /// <summary>Fills <c>{name}</c> placeholders from route values, then the query string; a placeholder with no value is a validation error (denied).</summary>
    internal static string Fill(string template, HttpContext httpContext)
    {
        return PlaceholderPattern().Replace(template, match =>
        {
            var name = match.Groups[1].Value;
            if (httpContext.Request.RouteValues.TryGetValue(name, out var routeValue) && routeValue is not null && routeValue.ToString() is { Length: > 0 } fromRoute)
            {
                return fromRoute;
            }
            if (httpContext.Request.Query.TryGetValue(name, out var queryValue) && queryValue.ToString() is { Length: > 0 } fromQuery)
            {
                return fromQuery;
            }
            throw new LumoAuthValidationException($"no route or query value named \"{name}\" for the authorization template \"{template}\"");
        });
    }

    [GeneratedRegex(@"\{([A-Za-z0-9_\-]+)\}")]
    private static partial Regex PlaceholderPattern();
}

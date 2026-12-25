using System.Text.RegularExpressions;
using LumoAuth.Errors;
using LumoAuth.Models;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;

namespace LumoAuth.AspNetCore.Authorization;

/// <summary>
/// Evaluates <see cref="PermissionRequirement"/>, <see cref="RelationRequirement"/> and
/// <see cref="AbacRequirement"/> against LumoAuth for the current principal. Only a complete answer that says
/// <c>allowed: true</c> meets a requirement.
/// <para>When LumoAuth gives no decision, the requirement stays unmet and the handler records why for the request
/// (<see cref="LumoAuthCheckFailure"/>). <see cref="LumoAuthAuthorizationResultHandler"/> then answers 503 for an
/// outage and 502 for a refused application credential, in place of the 403 of a denial. The reason goes to the log
/// once, at warning level, and never into the answer. A configuration error of the SDK is thrown, and the framework
/// answers 500.</para>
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
        catch (LumoAuthConfigException)
        {
            throw; // the application's configuration is wrong: a server error, never a decision
        }
        catch (LumoAuthException e)
        {
            // The token of the session could not be renewed, so no check can run. No requirement is met.
            var failure = LumoAuthCheckFailure.FromRenewal(e);
            LumoAuthCheckFailure.Record(httpContext, failure);
            _logger.LogWarning(e, "The LumoAuth session token could not be renewed; the request gets {StatusCode}", failure.StatusCode);
            return;
        }
        // Whether the permission and relationship checks carry the caller's own access token, or the application's API key.
        var callerToken = !ReferenceEquals(principal.Client, _lumo);
        foreach (var requirement in pending)
        {
            // An ABAC check always runs with the caller's own token.
            var asCaller = requirement is AbacRequirement || callerToken;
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
            catch (LumoAuthConfigException)
            {
                throw;
            }
            catch (LumoAuthException e)
            {
                if (LumoAuthCheckFailure.From(e, asCaller) is { } failure)
                {
                    // No decision: not a pass, and not the caller's 403. The answer holds nothing of this reason.
                    LumoAuthCheckFailure.Record(httpContext, failure);
                    _logger.LogWarning(e, "LumoAuth gave no decision for {Requirement}; the request gets {StatusCode}", requirement, failure.StatusCode);
                }
                else
                {
                    _logger.LogWarning(e, "LumoAuth check failed for {Requirement}; access denied", requirement);
                }
            }
        }
    }

    // The detailed calls are used, so that an answer that cannot be read is an error (502) and not a denial.
    private static async Task<bool> CheckAsync(LumoAuthPrincipal principal, PermissionRequirement requirement, CancellationToken cancellationToken)
    {
        if (requirement.Permissions.Count == 1)
        {
            return (await principal.Client.Permissions.CheckDetailedAsync(requirement.Permissions[0], principal.Options, cancellationToken).ConfigureAwait(false)).Allowed;
        }
        return requirement.Mode == RequirementMode.Any
            ? (await principal.Client.Permissions.CheckAnyDetailedAsync(requirement.Permissions, principal.Options, cancellationToken).ConfigureAwait(false)).Allowed
            : (await principal.Client.Permissions.CheckAllDetailedAsync(requirement.Permissions, principal.Options, cancellationToken).ConfigureAwait(false)).Allowed;
    }

    private static async Task<bool> CheckAsync(LumoAuthPrincipal principal, RelationRequirement requirement, HttpContext httpContext)
    {
        var @object = Fill(requirement.ObjectTemplate, httpContext);
        return (await principal.Client.Zanzibar.CheckDetailedAsync(@object, requirement.Relation, "user:" + principal.Name, httpContext.RequestAborted).ConfigureAwait(false)).Allowed;
    }

    private static async Task<bool> CheckAsync(LumoAuthPrincipal principal, AbacRequirement requirement, HttpContext httpContext, LumoAuthClient root, ILogger logger)
    {
        var client = principal.UserClient(root);
        if (client is null)
        {
            logger.LogWarning(principal.TokenIsForThisApiOnly ? LumoAuthorization.ResourceTokenMessage : LumoAuthorization.NoUserTokenMessage, requirement.ResourceType, requirement.Action);
            return false;
        }
        var resourceId = requirement.ResourceIdTemplate is null ? null : Fill(requirement.ResourceIdTemplate, httpContext);
        return (await client.Abac.CheckAsync(new AbacCheck(requirement.ResourceType, requirement.Action, resourceId), httpContext.RequestAborted).ConfigureAwait(false)).Allowed;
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

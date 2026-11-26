using LumoAuth.Models;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc.Filters;

namespace LumoAuth.AspNetCore.Poppy;

/// <summary>
/// Marks a controller, an action or an endpoint as one that personal agents call (Personal Agent
/// Protocol). <c>app.UsePoppySessions()</c> verifies each request to it with LumoAuth before the
/// handler runs.
/// <code>
/// [RequirePoppySession]                       // any verified request, signed in or not
/// public IActionResult Catalog() { ... }
///
/// [RequirePoppySession("orders:read")]        // the request must carry a token with this scope
/// public IActionResult Orders() => Ok(LoadOrders(HttpContext.GetPoppyVerification()!.Account!.Sub));
///
/// app.MapGet("/api/orders", Orders).RequirePoppySession("orders:read");
/// </code>
/// A verified request reaches the handler, which reads the result with
/// <see cref="PoppyHttpExtensions.GetPoppyVerification"/>. A refused request gets the response that
/// LumoAuth worded, unchanged, and the handler does not run. An attribute on an action replaces the
/// one on its controller.
/// <para>The attribute verifies nothing by itself. When <c>UsePoppySessions()</c> did not run for a
/// request to a marked endpoint, the request fails with an <see cref="InvalidOperationException"/>
/// before the handler runs.</para>
/// </summary>
[AttributeUsage(AttributeTargets.Class | AttributeTargets.Method, AllowMultiple = false)]
public sealed class RequirePoppySessionAttribute : Attribute, IAuthorizationFilter
{
    /// <param name="requiredScopes">The scopes that the operation needs. None means that a signed-out request is accepted.</param>
    public RequirePoppySessionAttribute(params string[] requiredScopes)
    {
        if (requiredScopes is null || requiredScopes.Any(string.IsNullOrWhiteSpace))
        {
            throw new ArgumentException("a required scope must not be empty", nameof(requiredScopes));
        }
        RequiredScopes = requiredScopes;
    }

    /// <summary>The scopes that the operation needs.</summary>
    public IReadOnlyList<string> RequiredScopes { get; }

    /// <summary>The resource identifier of your service, when it takes only tokens issued for it.</summary>
    public string? Resource { get; set; }

    /// <summary>Accepts a Session JWT that was verified before. Default: false.</summary>
    public bool AllowReplay { get; set; }

    internal PoppyVerifyOptions ToOptions() => new() { RequiredScopes = RequiredScopes, Resource = Resource, AllowReplay = AllowReplay };

    /// <summary>The MVC side of the guard: fails the request when the middleware did not verify it.</summary>
    void IAuthorizationFilter.OnAuthorization(AuthorizationFilterContext context) => PoppySessionMiddleware.EnsureVerified(context.HttpContext);
}

/// <summary>The same requirement for minimal API endpoints and route groups.</summary>
public static class PoppyEndpointConventionBuilderExtensions
{
    /// <summary>Requires a verified request from a personal agent. With scopes, the request must carry an access token that has them.</summary>
    public static TBuilder RequirePoppySession<TBuilder>(this TBuilder builder, params string[] requiredScopes) where TBuilder : IEndpointConventionBuilder
        => Require(builder, new RequirePoppySessionAttribute(requiredScopes));

    /// <summary>Requires a verified request from a personal agent, with a resource identifier or an accepted replay.</summary>
    public static TBuilder RequirePoppySession<TBuilder>(this TBuilder builder, PoppyVerifyOptions options) where TBuilder : IEndpointConventionBuilder
    {
        ArgumentNullException.ThrowIfNull(options);
        var scopes = ModelHelpers.SplitScopes(options.ScopeValue()).ToArray();
        return Require(builder, new RequirePoppySessionAttribute(scopes) { Resource = options.Resource, AllowReplay = options.AllowReplay });
    }

    private static TBuilder Require<TBuilder>(TBuilder builder, RequirePoppySessionAttribute requirement) where TBuilder : IEndpointConventionBuilder
    {
        ArgumentNullException.ThrowIfNull(builder);
        builder.Add(endpoint => endpoint.Metadata.Add(requirement));
        // The guard: fails the request when the middleware did not verify it.
        builder.AddEndpointFilter(static (context, next) =>
        {
            PoppySessionMiddleware.EnsureVerified(context.HttpContext);
            return next(context);
        });
        return builder;
    }
}

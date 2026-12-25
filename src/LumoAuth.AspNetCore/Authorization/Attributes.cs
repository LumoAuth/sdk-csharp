using Microsoft.AspNetCore.Authorization;

namespace LumoAuth.AspNetCore.Authorization;

/// <summary>
/// Guards an endpoint, controller or action with a LumoAuth RBAC check for the signed-in principal:
/// <code>
/// [RequirePermission("document.edit")]
/// public IActionResult Edit(string id) { ... }
///
/// [RequirePermission("document.edit", "document.publish", Mode = RequirementMode.Any)]
/// public IActionResult Publish(string id) { ... }
///
/// app.MapPost("/invoices/{id}/approve", Approve).RequirePermission("invoice.approve");
/// </code>
/// A missing permission is a 403; no signed-in principal is a 401. When LumoAuth gives no decision, the answer is
/// 503 (LumoAuth could not answer) or 502 (LumoAuth refused the application's credential), and the request never
/// passes. The check runs server-side under the caller's token when one was saved, otherwise with the application's
/// API key on their behalf. The API key then needs the <c>authz:check</c> scope.
/// </summary>
[AttributeUsage(AttributeTargets.Class | AttributeTargets.Method, AllowMultiple = true)]
public sealed class RequirePermissionAttribute : AuthorizeAttribute
{
    private RequirementMode _mode = RequirementMode.All;

    public RequirePermissionAttribute(params string[] permissions)
    {
        if (permissions is null || permissions.Length == 0 || permissions.Any(string.IsNullOrWhiteSpace))
        {
            throw new ArgumentException("at least one permission slug is required", nameof(permissions));
        }
        Permissions = permissions;
        Policy = LumoAuthPolicyProvider.PermissionPolicy(permissions, _mode);
    }

    public IReadOnlyList<string> Permissions { get; }

    /// <summary>Whether every slug is required (default) or any one suffices.</summary>
    public RequirementMode Mode
    {
        get => _mode;
        set
        {
            _mode = value;
            Policy = LumoAuthPolicyProvider.PermissionPolicy(Permissions, value);
        }
    }
}

/// <summary>
/// Guards an endpoint with a Zanzibar relation check for <c>user:&lt;principal&gt;</c>; the object
/// template takes route values: <c>[RequireRelation("viewer", "document:{id}")]</c>.
/// </summary>
[AttributeUsage(AttributeTargets.Class | AttributeTargets.Method, AllowMultiple = true)]
public sealed class RequireRelationAttribute : AuthorizeAttribute
{
    public RequireRelationAttribute(string relation, string objectTemplate)
    {
        Relation = relation;
        ObjectTemplate = objectTemplate;
        Policy = LumoAuthPolicyProvider.RelationPolicy(relation, objectTemplate);
    }

    public string Relation { get; }

    public string ObjectTemplate { get; }
}

/// <summary>
/// Guards an endpoint with an ABAC decision; the resource ID template takes route values:
/// <c>[RequireAbac("document", "read", "{id}")]</c>.
/// </summary>
[AttributeUsage(AttributeTargets.Class | AttributeTargets.Method, AllowMultiple = true)]
public sealed class RequireAbacAttribute : AuthorizeAttribute
{
    public RequireAbacAttribute(string resourceType, string action, string? resourceIdTemplate = null)
    {
        ResourceType = resourceType;
        Action = action;
        ResourceIdTemplate = resourceIdTemplate;
        Policy = LumoAuthPolicyProvider.AbacPolicy(resourceType, action, resourceIdTemplate);
    }

    public string ResourceType { get; }

    public string Action { get; }

    public string? ResourceIdTemplate { get; }
}

/// <summary>The same guards for minimal API endpoints.</summary>
public static class LumoAuthEndpointConventionBuilderExtensions
{
    /// <summary>Requires the permissions (all of them) of the signed-in principal.</summary>
    public static TBuilder RequirePermission<TBuilder>(this TBuilder builder, params string[] permissions) where TBuilder : Microsoft.AspNetCore.Builder.IEndpointConventionBuilder
        => RequirePermission(builder, RequirementMode.All, permissions);

    public static TBuilder RequirePermission<TBuilder>(this TBuilder builder, RequirementMode mode, params string[] permissions) where TBuilder : Microsoft.AspNetCore.Builder.IEndpointConventionBuilder
    {
        ArgumentNullException.ThrowIfNull(builder);
        builder.Add(endpoint => endpoint.Metadata.Add(new RequirePermissionAttribute(permissions) { Mode = mode }));
        return builder;
    }

    /// <summary>Requires a Zanzibar relation on a templated object, e.g. <c>RequireRelation("viewer", "document:{id}")</c>.</summary>
    public static TBuilder RequireRelation<TBuilder>(this TBuilder builder, string relation, string objectTemplate) where TBuilder : Microsoft.AspNetCore.Builder.IEndpointConventionBuilder
    {
        ArgumentNullException.ThrowIfNull(builder);
        builder.Add(endpoint => endpoint.Metadata.Add(new RequireRelationAttribute(relation, objectTemplate)));
        return builder;
    }

    /// <summary>Requires an ABAC decision, e.g. <c>RequireAbac("document", "read", "{id}")</c>.</summary>
    public static TBuilder RequireAbac<TBuilder>(this TBuilder builder, string resourceType, string action, string? resourceIdTemplate = null) where TBuilder : Microsoft.AspNetCore.Builder.IEndpointConventionBuilder
    {
        ArgumentNullException.ThrowIfNull(builder);
        builder.Add(endpoint => endpoint.Metadata.Add(new RequireAbacAttribute(resourceType, action, resourceIdTemplate)));
        return builder;
    }
}

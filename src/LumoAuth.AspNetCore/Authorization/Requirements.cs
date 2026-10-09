using Microsoft.AspNetCore.Authorization;

namespace LumoAuth.AspNetCore.Authorization;

/// <summary>Whether every listed permission is required or any one suffices.</summary>
public enum RequirementMode
{
    All,
    Any,
}

/// <summary>Requires the principal to hold RBAC permissions, checked live against LumoAuth.</summary>
public sealed class PermissionRequirement : IAuthorizationRequirement
{
    public PermissionRequirement(IReadOnlyList<string> permissions, RequirementMode mode = RequirementMode.All)
    {
        if (permissions is null || permissions.Count == 0)
        {
            throw new ArgumentException("at least one permission is required", nameof(permissions));
        }
        Permissions = permissions;
        Mode = mode;
    }

    public IReadOnlyList<string> Permissions { get; }

    public RequirementMode Mode { get; }

    public override string ToString() => $"LumoAuth permission ({Mode}): {string.Join(", ", Permissions)}";
}

/// <summary>
/// Requires <c>user:&lt;principal&gt;</c> to have a Zanzibar relation to an object. The object is a
/// template such as <c>document:{id}</c>; <c>{name}</c> placeholders are filled from route values, then
/// the query string.
/// </summary>
public sealed class RelationRequirement : IAuthorizationRequirement
{
    public RelationRequirement(string relation, string objectTemplate)
    {
        Relation = string.IsNullOrWhiteSpace(relation) ? throw new ArgumentException("a relation is required", nameof(relation)) : relation;
        ObjectTemplate = string.IsNullOrWhiteSpace(objectTemplate) ? throw new ArgumentException("an object template is required", nameof(objectTemplate)) : objectTemplate;
    }

    public string Relation { get; }

    public string ObjectTemplate { get; }

    public override string ToString() => $"LumoAuth relation: {Relation} on {ObjectTemplate}";
}

/// <summary>
/// Requires an ABAC decision to allow an action on a resource. The resource ID is a template such
/// as <c>{id}</c>, filled from route values, then the query string; null means no specific resource.
/// </summary>
public sealed class AbacRequirement : IAuthorizationRequirement
{
    public AbacRequirement(string resourceType, string action, string? resourceIdTemplate = null)
    {
        ResourceType = string.IsNullOrWhiteSpace(resourceType) ? throw new ArgumentException("a resource type is required", nameof(resourceType)) : resourceType;
        Action = string.IsNullOrWhiteSpace(action) ? throw new ArgumentException("an action is required", nameof(action)) : action;
        ResourceIdTemplate = string.IsNullOrWhiteSpace(resourceIdTemplate) ? null : resourceIdTemplate;
    }

    public string ResourceType { get; }

    public string Action { get; }

    public string? ResourceIdTemplate { get; }

    public override string ToString() => $"LumoAuth ABAC: {Action} on {ResourceType} {ResourceIdTemplate}";
}

/// <summary>Adds LumoAuth-backed requirements to named policies, for <c>[Authorize(Policy = "...")]</c>.</summary>
public static class LumoAuthAuthorizationOptionsExtensions
{
    /// <summary>A policy satisfied when the principal holds the permissions (all of them, or any with <see cref="RequirementMode.Any"/>).</summary>
    public static AuthorizationOptions AddLumoAuthPermissionPolicy(this AuthorizationOptions options, string name, RequirementMode mode, params string[] permissions)
    {
        ArgumentNullException.ThrowIfNull(options);
        options.AddPolicy(name, policy => policy.RequireAuthenticatedUser().AddRequirements(new PermissionRequirement(permissions, mode)));
        return options;
    }

    public static AuthorizationOptions AddLumoAuthPermissionPolicy(this AuthorizationOptions options, string name, params string[] permissions)
        => AddLumoAuthPermissionPolicy(options, name, RequirementMode.All, permissions);

    /// <summary>A policy satisfied when the principal has the relation to the templated object.</summary>
    public static AuthorizationOptions AddLumoAuthRelationPolicy(this AuthorizationOptions options, string name, string relation, string objectTemplate)
    {
        ArgumentNullException.ThrowIfNull(options);
        options.AddPolicy(name, policy => policy.RequireAuthenticatedUser().AddRequirements(new RelationRequirement(relation, objectTemplate)));
        return options;
    }

    /// <summary>A policy satisfied when ABAC allows the action on the templated resource.</summary>
    public static AuthorizationOptions AddLumoAuthAbacPolicy(this AuthorizationOptions options, string name, string resourceType, string action, string? resourceIdTemplate = null)
    {
        ArgumentNullException.ThrowIfNull(options);
        options.AddPolicy(name, policy => policy.RequireAuthenticatedUser().AddRequirements(new AbacRequirement(resourceType, action, resourceIdTemplate)));
        return options;
    }
}

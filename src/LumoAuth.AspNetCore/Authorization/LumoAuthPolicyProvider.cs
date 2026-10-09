using Microsoft.AspNetCore.Authorization;
using Microsoft.Extensions.Options;

namespace LumoAuth.AspNetCore.Authorization;

/// <summary>
/// Turns the policy names the <c>Require*</c> attributes generate (<c>LumoAuth:permission:all:a,b</c>,
/// <c>LumoAuth:relation:viewer:document:{id}</c>, <c>LumoAuth:abac:document:read:{id}</c>) into
/// policies, and delegates every other name to the default provider, so existing
/// <c>[Authorize(Policy = "...")]</c> declarations keep working.
/// </summary>
public sealed class LumoAuthPolicyProvider : IAuthorizationPolicyProvider
{
    private readonly DefaultAuthorizationPolicyProvider _fallback;

    public LumoAuthPolicyProvider(IOptions<AuthorizationOptions> options)
    {
        _fallback = new DefaultAuthorizationPolicyProvider(options);
    }

    public static string PermissionPolicy(IReadOnlyList<string> permissions, RequirementMode mode)
        => $"{LumoAuthDefaults.PolicyPrefix}permission:{mode.ToString().ToLowerInvariant()}:{string.Join(",", permissions)}";

    public static string RelationPolicy(string relation, string objectTemplate)
        => $"{LumoAuthDefaults.PolicyPrefix}relation:{relation}:{objectTemplate}";

    public static string AbacPolicy(string resourceType, string action, string? resourceIdTemplate)
        => $"{LumoAuthDefaults.PolicyPrefix}abac:{resourceType}:{action}:{resourceIdTemplate}";

    public Task<AuthorizationPolicy?> GetPolicyAsync(string policyName)
    {
        if (policyName is null || !policyName.StartsWith(LumoAuthDefaults.PolicyPrefix, StringComparison.Ordinal))
        {
            return _fallback.GetPolicyAsync(policyName!);
        }
        var requirement = Parse(policyName[LumoAuthDefaults.PolicyPrefix.Length..]);
        if (requirement is null)
        {
            return _fallback.GetPolicyAsync(policyName);
        }
        var policy = new AuthorizationPolicyBuilder().RequireAuthenticatedUser().AddRequirements(requirement).Build();
        return Task.FromResult<AuthorizationPolicy?>(policy);
    }

    public Task<AuthorizationPolicy> GetDefaultPolicyAsync() => _fallback.GetDefaultPolicyAsync();

    public Task<AuthorizationPolicy?> GetFallbackPolicyAsync() => _fallback.GetFallbackPolicyAsync();

    internal static IAuthorizationRequirement? Parse(string spec)
    {
        var kindEnd = spec.IndexOf(':', StringComparison.Ordinal);
        if (kindEnd < 0)
        {
            return null;
        }
        var kind = spec[..kindEnd];
        var rest = spec[(kindEnd + 1)..];
        switch (kind)
        {
            case "permission":
            {
                var parts = rest.Split(':', 2);
                if (parts.Length != 2)
                {
                    return null;
                }
                var mode = parts[0] == "any" ? RequirementMode.Any : RequirementMode.All;
                var permissions = parts[1].Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
                return permissions.Length == 0 ? null : new PermissionRequirement(permissions, mode);
            }
            case "relation":
            {
                var parts = rest.Split(':', 2);
                return parts.Length == 2 && parts[0].Length > 0 && parts[1].Length > 0 ? new RelationRequirement(parts[0], parts[1]) : null;
            }
            case "abac":
            {
                var parts = rest.Split(':', 3);
                return parts.Length >= 2 && parts[0].Length > 0 && parts[1].Length > 0
                    ? new AbacRequirement(parts[0], parts[1], parts.Length == 3 ? parts[2] : null)
                    : null;
            }
            default:
                return null;
        }
    }
}

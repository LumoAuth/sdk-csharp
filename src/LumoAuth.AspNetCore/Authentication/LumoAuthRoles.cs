namespace LumoAuth.AspNetCore.Authentication;

/// <summary>
/// Turns the values of LumoAuth's <c>roles</c> claim into role claims. LumoAuth sends role identifiers in the access
/// token and in UserInfo, and only for an application that turns on <b>User roles</b> in its JWT claims:
/// <c>ROLE_TENANT_ROLE_&lt;SLUG&gt;</c> for each role that the user holds (the slug in upper case, so the role
/// <c>account-manager</c> is <c>ROLE_TENANT_ROLE_ACCOUNT-MANAGER</c>), <c>ROLE_USER</c> for every signed-in user and
/// <c>ROLE_TENANT_ADMIN</c> for a user who can open the organization portal.
/// </summary>
/// <remarks>
/// A role of the organization gives two claims: the identifier as LumoAuth sends it, and the role's slug in lower
/// case, so <c>[Authorize(Roles = "account-manager")]</c> matches. Any other value is kept as it is.
/// </remarks>
public static class LumoAuthRoles
{
    /// <summary>The marker of a role of the organization, before its slug in upper case.</summary>
    public const string OrganizationRoleMarker = "ROLE_TENANT_ROLE_";

    /// <summary>The claim values for one value of the <c>roles</c> claim; empty for a blank value.</summary>
    public static IReadOnlyList<string> ClaimValues(string? role)
    {
        if (string.IsNullOrWhiteSpace(role))
        {
            return Array.Empty<string>();
        }
        var value = role.Trim();
        return Slug(value) is { } slug ? new[] { value, slug } : new[] { value };
    }

    /// <summary>
    /// The slug of an organization role, from its identifier: <c>account-manager</c> for
    /// <c>ROLE_TENANT_ROLE_ACCOUNT-MANAGER</c>. Null for <c>ROLE_USER</c>, <c>ROLE_TENANT_ADMIN</c> and any other value.
    /// </summary>
    public static string? Slug(string? role)
    {
        if (role is null || !role.StartsWith(OrganizationRoleMarker, StringComparison.Ordinal))
        {
            return null;
        }
        var slug = role[OrganizationRoleMarker.Length..].Trim();
        return slug.Length == 0 ? null : slug.ToLowerInvariant();
    }
}

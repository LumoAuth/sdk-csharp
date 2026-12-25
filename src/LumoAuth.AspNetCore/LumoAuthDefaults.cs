namespace LumoAuth.AspNetCore;

/// <summary>Names the ASP.NET Core integration registers under.</summary>
public static class LumoAuthDefaults
{
    /// <summary>The configuration section the options bind from (<c>"LumoAuth"</c> in appsettings.json).</summary>
    public const string ConfigurationSection = "LumoAuth";

    /// <summary>The named <see cref="HttpClient"/> every SDK request goes through; configure it with <c>services.AddHttpClient(LumoAuthDefaults.HttpClientName)</c> to add resilience handlers, a proxy or instrumentation.</summary>
    public const string HttpClientName = "LumoAuth";

    /// <summary>The authentication scheme that resolves LumoAuth bearer tokens to principals.</summary>
    public const string BearerScheme = "LumoAuthBearer";

    /// <summary>The OpenID Connect authentication scheme for browser sign-in.</summary>
    public const string OpenIdConnectScheme = "LumoAuth";

    /// <summary>The cookie scheme <c>AddLumoAuthWebAppAuthentication</c> registers to hold the signed-in session.</summary>
    public const string CookieScheme = "LumoAuthCookie";

    /// <summary>The claim type carrying each agent capability slug.</summary>
    public const string CapabilityClaimType = "capability";

    /// <summary>The claim type that the bearer scheme issues scopes under, one claim for each scope value.</summary>
    public const string ScopeClaimType = "scope";

    /// <summary>The claim type carrying each granted permission slug (when enabled).</summary>
    public const string PermissionClaimType = "permission";

    /// <summary>The claim type carrying the agent ID of an agent principal.</summary>
    public const string AgentIdClaimType = "agent_id";

    /// <summary>The claim type for roles; <c>[Authorize(Roles = "account-manager")]</c> reads it (see <see cref="Authentication.LumoAuthRoles"/>).</summary>
    public const string RoleClaimType = "roles";

    /// <summary>The claim type for the principal's name: the LumoAuth subject.</summary>
    public const string NameClaimType = "sub";

    /// <summary>The prefix of the policy names <see cref="Authorization.RequirePermissionAttribute"/> and friends generate.</summary>
    public const string PolicyPrefix = "LumoAuth:";
}

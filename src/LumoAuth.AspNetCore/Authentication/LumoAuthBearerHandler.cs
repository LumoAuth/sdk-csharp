using System.Security.Claims;
using System.Text.Encodings.Web;
using System.Text.Json;
using LumoAuth.Errors;
using LumoAuth.Models;
using Microsoft.AspNetCore.Authentication;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace LumoAuth.AspNetCore.Authentication;

/// <summary>Settings for the <see cref="LumoAuthDefaults.BearerScheme"/> authentication scheme.</summary>
public sealed class LumoAuthBearerOptions : AuthenticationSchemeOptions
{
    /// <summary>The claim type the principal's name comes from. Default: <c>sub</c>.</summary>
    public string NameClaimType { get; set; } = LumoAuthDefaults.NameClaimType;

    /// <summary>The claim type roles are issued under. Default: <c>roles</c>.</summary>
    public string RoleClaimType { get; set; } = LumoAuthDefaults.RoleClaimType;

    /// <summary>The claim type agent capabilities are issued under. Default: <c>capability</c>.</summary>
    public string CapabilityClaimType { get; set; } = LumoAuthDefaults.CapabilityClaimType;

    /// <summary>Also list the principal's permissions and issue each as a <see cref="PermissionClaimType"/> claim (one extra request per token). Default: false.</summary>
    public bool PermissionsAsClaims { get; set; }

    /// <summary>The claim type permissions are issued under when <see cref="PermissionsAsClaims"/> is on. Default: <c>permission</c>.</summary>
    public string PermissionClaimType { get; set; } = LumoAuthDefaults.PermissionClaimType;

    /// <summary>Keep the bearer token in the authentication properties (<c>HttpContext.GetTokenAsync("access_token")</c>), so checks can run as the caller. Default: true.</summary>
    public bool SaveToken { get; set; } = true;

    /// <summary>The realm reported in the <c>WWW-Authenticate</c> challenge.</summary>
    public string Realm { get; set; } = "LumoAuth";
}

/// <summary>
/// Resolves a LumoAuth bearer token to a <see cref="ClaimsPrincipal"/> through the UserInfo
/// endpoint. The principal's name is the <c>sub</c> claim; roles, agent capabilities and (optionally)
/// permissions become claims, so <c>[Authorize(Roles = "account-manager")]</c> and policy checks work unchanged
/// (each role as LumoAuth names it and as its slug, see <see cref="LumoAuthRoles"/>).
/// </summary>
public sealed class LumoAuthBearerHandler : AuthenticationHandler<LumoAuthBearerOptions>
{
    private readonly LumoAuthClient _lumo;

    public LumoAuthBearerHandler(IOptionsMonitor<LumoAuthBearerOptions> options, ILoggerFactory logger, UrlEncoder encoder, LumoAuthClient lumo)
        : base(options, logger, encoder)
    {
        _lumo = lumo;
    }

    protected override async Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        var token = ReadBearerToken();
        if (token is null)
        {
            return AuthenticateResult.NoResult();
        }
        UserInfo info;
        try
        {
            info = await _lumo.Auth.UserInfoAsync(token, Context.RequestAborted).ConfigureAwait(false);
        }
        catch (LumoAuthApiException e) when (e.StatusCode is 401 or 403)
        {
            return AuthenticateResult.Fail("LumoAuth rejected the access token: " + e.Message);
        }
        catch (LumoAuthException e)
        {
            Logger.LogWarning(e, "LumoAuth userinfo failed while authenticating a bearer token");
            return AuthenticateResult.Fail("LumoAuth is unavailable: " + e.Message);
        }
        if (string.IsNullOrWhiteSpace(info.Sub))
        {
            return AuthenticateResult.Fail("userinfo has no sub claim");
        }

        var identity = new ClaimsIdentity(Scheme.Name, Options.NameClaimType, Options.RoleClaimType);
        AddClaims(identity, info, Options);
        if (Options.PermissionsAsClaims)
        {
            using var asUser = _lumo.WithAccessToken(token);
            foreach (var slug in await asUser.Permissions.ListSlugsAsync(Context.RequestAborted).ConfigureAwait(false))
            {
                identity.AddClaim(new Claim(Options.PermissionClaimType, slug));
            }
        }

        var properties = new AuthenticationProperties();
        if (Options.SaveToken)
        {
            properties.StoreTokens(new[] { new AuthenticationToken { Name = "access_token", Value = token } });
        }
        return AuthenticateResult.Success(new AuthenticationTicket(new ClaimsPrincipal(identity), properties, Scheme.Name));
    }

    protected override Task HandleChallengeAsync(AuthenticationProperties properties)
    {
        Response.StatusCode = 401;
        Response.Headers.WWWAuthenticate = $"Bearer realm=\"{Options.Realm}\"";
        return Task.CompletedTask;
    }

    private string? ReadBearerToken()
    {
        string header = Request.Headers.Authorization.ToString();
        if (string.IsNullOrWhiteSpace(header) || !header.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }
        var token = header["Bearer ".Length..].Trim();
        return token.Length == 0 ? null : token;
    }

    /// <summary>Turns UserInfo claims into .NET claims: the typed ones under the configured types, every other scalar claim under its own name.</summary>
    internal static void AddClaims(ClaimsIdentity identity, UserInfo info, LumoAuthBearerOptions options)
    {
        identity.AddClaim(new Claim(options.NameClaimType, info.Sub!));
        identity.AddClaim(new Claim(ClaimTypes.NameIdentifier, info.Sub!));
        if (!string.IsNullOrEmpty(info.Email))
        {
            identity.AddClaim(new Claim(ClaimTypes.Email, info.Email));
        }
        foreach (var role in info.Roles.SelectMany(LumoAuthRoles.ClaimValues).Distinct(StringComparer.Ordinal))
        {
            identity.AddClaim(new Claim(options.RoleClaimType, role));
        }
        foreach (var capability in info.Capabilities)
        {
            identity.AddClaim(new Claim(options.CapabilityClaimType, capability));
        }
        if (info.Raw.ValueKind != JsonValueKind.Object)
        {
            return;
        }
        foreach (var property in info.Raw.EnumerateObject())
        {
            if (property.Name == options.NameClaimType || property.Name == "roles" || property.Name == "capabilities")
            {
                continue;
            }
            switch (property.Value.ValueKind)
            {
                case JsonValueKind.String:
                    identity.AddClaim(new Claim(property.Name, property.Value.GetString() ?? ""));
                    break;
                case JsonValueKind.Number:
                case JsonValueKind.True:
                case JsonValueKind.False:
                    identity.AddClaim(new Claim(property.Name, property.Value.GetRawText()));
                    break;
                case JsonValueKind.Object:
                case JsonValueKind.Array:
                    identity.AddClaim(new Claim(property.Name, property.Value.GetRawText(), "JSON"));
                    break;
            }
        }
    }
}

/// <summary>Adds the LumoAuth authentication schemes to an <see cref="AuthenticationBuilder"/>.</summary>
public static class LumoAuthAuthenticationBuilderExtensions
{
    /// <summary>
    /// Authenticates requests carrying <c>Authorization: Bearer &lt;LumoAuth access token&gt;</c>
    /// (users and agents alike) under the <see cref="LumoAuthDefaults.BearerScheme"/> scheme.
    /// <code>
    /// builder.Services.AddAuthentication(LumoAuthDefaults.BearerScheme).AddLumoAuthBearer();
    /// </code>
    /// </summary>
    public static AuthenticationBuilder AddLumoAuthBearer(this AuthenticationBuilder builder, Action<LumoAuthBearerOptions>? configure = null)
        => AddLumoAuthBearer(builder, LumoAuthDefaults.BearerScheme, configure);

    public static AuthenticationBuilder AddLumoAuthBearer(this AuthenticationBuilder builder, string scheme, Action<LumoAuthBearerOptions>? configure = null)
    {
        ArgumentNullException.ThrowIfNull(builder);
        return builder.AddScheme<LumoAuthBearerOptions, LumoAuthBearerHandler>(scheme, "LumoAuth bearer token", configure);
    }
}

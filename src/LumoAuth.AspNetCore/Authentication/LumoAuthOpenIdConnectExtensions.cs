using System.Security.Claims;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.OAuth.Claims;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;

namespace LumoAuth.AspNetCore.Authentication;

/// <summary>
/// Browser sign-in with LumoAuth through ASP.NET Core's OpenID Connect handler (authorization
/// code + PKCE, discovery from the organization's issuer, tokens saved for later checks).
/// </summary>
public static class LumoAuthOpenIdConnectExtensions
{
    /// <summary>
    /// The one-liner for a web app: a cookie session plus LumoAuth OpenID Connect sign-in, with the
    /// cookie as the default scheme and LumoAuth as the challenge. Call <c>AddLumoAuth</c> first.
    /// <code>
    /// builder.Services.AddLumoAuth(builder.Configuration);
    /// builder.Services.AddLumoAuthWebAppAuthentication(builder.Configuration);   // reads LumoAuth:Login
    /// </code>
    /// </summary>
    public static AuthenticationBuilder AddLumoAuthWebAppAuthentication(this IServiceCollection services, IConfiguration configuration, Action<OpenIdConnectOptions>? configure = null)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        var login = LumoAuthServiceCollectionExtensions.Section(configuration).GetSection("Login");
        services.Configure<LumoAuthLoginOptions>(login);
        return AddLumoAuthWebAppAuthentication(services, _ => { }, configure);
    }

    /// <summary><see cref="AddLumoAuthWebAppAuthentication(IServiceCollection, IConfiguration, Action{OpenIdConnectOptions}?)"/> with the login settings set in code.</summary>
    public static AuthenticationBuilder AddLumoAuthWebAppAuthentication(this IServiceCollection services, Action<LumoAuthLoginOptions> configureLogin, Action<OpenIdConnectOptions>? configure = null)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configureLogin);
        services.Configure(configureLogin);
        return services
            .AddAuthentication(options =>
            {
                options.DefaultScheme = LumoAuthDefaults.CookieScheme;
                options.DefaultChallengeScheme = LumoAuthDefaults.OpenIdConnectScheme;
                options.DefaultSignOutScheme = LumoAuthDefaults.OpenIdConnectScheme;
            })
            .AddCookie(LumoAuthDefaults.CookieScheme)
            .AddLumoAuthOpenIdConnect(configure);
    }

    /// <summary>
    /// Adds LumoAuth as an OpenID Connect provider under the <see cref="LumoAuthDefaults.OpenIdConnectScheme"/>
    /// scheme, for apps that configure <c>AddAuthentication</c> and a cookie scheme themselves. The
    /// login settings come from <see cref="LumoAuthLoginOptions"/> (bind them from <c>LumoAuth:Login</c>
    /// or configure them in code) and the issuer from <see cref="LumoAuthOptions"/>.
    /// </summary>
    public static AuthenticationBuilder AddLumoAuthOpenIdConnect(this AuthenticationBuilder builder, Action<OpenIdConnectOptions>? configure = null)
        => AddLumoAuthOpenIdConnect(builder, LumoAuthDefaults.OpenIdConnectScheme, configure);

    public static AuthenticationBuilder AddLumoAuthOpenIdConnect(this AuthenticationBuilder builder, string scheme, Action<OpenIdConnectOptions>? configure = null)
    {
        ArgumentNullException.ThrowIfNull(builder);
        builder.Services.AddOptions<OpenIdConnectOptions>(scheme)
            .Configure<IOptions<LumoAuthOptions>, IOptions<LumoAuthLoginOptions>>((options, lumo, login) =>
            {
                Configure(options, lumo.Value, login.Value);
                configure?.Invoke(options);
            });
        return builder.AddOpenIdConnect(scheme, "LumoAuth", _ => { });
    }

    /// <summary>
    /// The organization's OpenID Connect issuer: <c>{BaseUrl}/orgs/{OrgId}/api/v1</c>, or the bare
    /// custom domain when <see cref="LumoAuthOptions.CustomDomain"/> (or <c>LUMOAUTH_CUSTOM_DOMAIN</c>) is set.
    /// </summary>
    public static string Issuer(LumoAuthOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (CustomDomainOf(options) is { } customDomain)
        {
            return customDomain;
        }
        var baseUrl = (LumoAuthOptions.FirstNonBlank(options.BaseUrl, LumoAuthOptions.Env(LumoAuthOptions.EnvBaseUrl), LumoAuthOptions.DefaultBaseUrl) ?? LumoAuthOptions.DefaultBaseUrl).TrimEnd('/');
        var orgId = LumoAuthOptions.FirstNonBlank(options.OrgId, LumoAuthOptions.Env(LumoAuthOptions.EnvOrgId))
                    ?? throw new Errors.LumoAuthConfigException("OrgId (or LUMOAUTH_ORG_ID) is required for OpenID Connect sign-in");
        return $"{baseUrl}/orgs/{Uri.EscapeDataString(orgId)}/api/v1";
    }

    /// <summary>
    /// The address of the organization's OpenID Connect discovery document:
    /// <c>{issuer}/.well-known/openid-configuration</c> on the platform host,
    /// <c>{customDomain}/api/v1/.well-known/openid-configuration</c> on a custom domain.
    /// </summary>
    public static string MetadataAddress(LumoAuthOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        const string Document = "/.well-known/openid-configuration";
        return CustomDomainOf(options) is { } customDomain ? customDomain + "/api/v1" + Document : Issuer(options) + Document;
    }

    private static string? CustomDomainOf(LumoAuthOptions options)
        => Internal.CustomDomain.Normalize(LumoAuthOptions.FirstNonBlank(options.CustomDomain, LumoAuthOptions.Env(LumoAuthOptions.EnvCustomDomain)));

    internal static void Configure(OpenIdConnectOptions options, LumoAuthOptions lumo, LumoAuthLoginOptions login)
    {
        if (string.IsNullOrWhiteSpace(login.ClientId))
        {
            throw new Errors.LumoAuthConfigException("LumoAuth:Login:ClientId is required for OpenID Connect sign-in");
        }
        var issuer = Issuer(lumo);
        options.Authority = issuer;
        options.MetadataAddress = MetadataAddress(lumo);
        options.ClientId = login.ClientId;
        options.ClientSecret = string.IsNullOrWhiteSpace(login.ClientSecret) ? null : login.ClientSecret;
        options.ResponseType = OpenIdConnectResponseType.Code;
        options.ResponseMode = OpenIdConnectResponseMode.Query;
        options.UsePkce = true;
        options.SaveTokens = login.SaveTokens;
        options.GetClaimsFromUserInfoEndpoint = login.GetClaimsFromUserInfoEndpoint;
        options.CallbackPath = login.CallbackPath;
        options.SignedOutCallbackPath = login.SignedOutCallbackPath;
        options.SignedOutRedirectUri = login.SignedOutRedirectUri;
        options.MapInboundClaims = false;
        options.TokenValidationParameters.NameClaimType = LumoAuthDefaults.NameClaimType;
        options.TokenValidationParameters.RoleClaimType = LumoAuthDefaults.RoleClaimType;
        options.TokenValidationParameters.ValidIssuer = issuer;
        options.Scope.Clear();
        foreach (var scope in login.Scopes.Count > 0 ? login.Scopes : new List<string> { "openid", "profile", "email" })
        {
            options.Scope.Add(scope);
        }
        options.ClaimActions.Add(new JsonArrayClaimAction(LumoAuthDefaults.RoleClaimType, "roles"));
        options.ClaimActions.Add(new JsonArrayClaimAction(LumoAuthDefaults.CapabilityClaimType, "capabilities"));
        options.ClaimActions.MapJsonKey(LumoAuthDefaults.AgentIdClaimType, "agent_id");
        options.ClaimActions.MapJsonKey(ClaimTypes.Email, "email");
        options.ClaimActions.MapJsonKey("name", "name");
        options.ClaimActions.MapJsonKey("picture", "picture");
        options.ClaimActions.MapJsonKey("preferred_username", "preferred_username");
    }

    /// <summary>Issues one claim per element of a JSON array in the UserInfo response.</summary>
    private sealed class JsonArrayClaimAction : ClaimAction
    {
        private readonly string _jsonKey;

        public JsonArrayClaimAction(string claimType, string jsonKey) : base(claimType, ClaimValueTypes.String)
        {
            _jsonKey = jsonKey;
        }

        public override void Run(JsonElement userData, ClaimsIdentity identity, string issuer)
        {
            if (!userData.TryGetProperty(_jsonKey, out var array) || array.ValueKind != JsonValueKind.Array)
            {
                return;
            }
            foreach (var item in array.EnumerateArray())
            {
                var value = item.ValueKind == JsonValueKind.String ? item.GetString() : item.GetRawText();
                if (!string.IsNullOrEmpty(value) && !identity.HasClaim(ClaimType, value))
                {
                    identity.AddClaim(new Claim(ClaimType, value, ValueType, issuer));
                }
            }
        }
    }
}

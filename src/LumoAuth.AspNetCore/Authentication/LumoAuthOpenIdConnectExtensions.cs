using System.Security.Claims;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.OAuth.Claims;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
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

    /// <remarks>
    /// The handler keeps its sign-in data on the server (<see cref="ServerSideStateDataFormat"/>) and sends a
    /// 32-character <c>state</c>, because LumoAuth refuses a <c>state</c> longer than 255 characters. The data
    /// waits in the app's <see cref="IDistributedCache"/>; when the app registers none, an in-memory cache is
    /// added. An app on more than one server registers a shared one. A <c>StateDataFormat</c> that
    /// <paramref name="configure"/> sets is used instead.
    /// <para>A sign-out through this scheme also signs out of the app's session (the handler's sign-in
    /// scheme, the cookie), so <c>HttpContext.SignOutAsync()</c> ends both sessions. Every sign-out, also one of the
    /// cookie alone, revokes the session's refresh token, and with it the access tokens issued with it.</para>
    /// <para>With <see cref="LumoAuthLoginOptions.UsePushedAuthorization"/> every authorization request is pushed to
    /// LumoAuth first (RFC 9126): by the handler itself where it has <c>PushedAuthorizationBehavior</c> (ASP.NET Core 9 and
    /// newer), else by the integration. A FAPI 2 sign-in adds <see cref="LumoAuthLoginOptions.PrivateKey"/>
    /// (<c>private_key_jwt</c>), <see cref="LumoAuthLoginOptions.UseSignedRequestObject"/> (JAR),
    /// <see cref="LumoAuthLoginOptions.ResponseMode"/> <c>jwt</c> (JARM) and <see cref="LumoAuthLoginOptions.UseDpop"/>; the
    /// integration then works in the handler's backchannel and in its message events, and <see cref="LumoAuthSessionTokens"/>
    /// refreshes the session's tokens the same way.</para>
    /// </remarks>
    public static AuthenticationBuilder AddLumoAuthOpenIdConnect(this AuthenticationBuilder builder, string scheme, Action<OpenIdConnectOptions>? configure = null)
    {
        ArgumentNullException.ThrowIfNull(builder);
        // Without LumoAuth:Login:ClientId the sign-in uses the application of the client options (LumoAuth:ClientId or
        // LUMOAUTH_CLIENT_ID) with its secret. A client ID of the Login section never gets that secret: it can be a
        // public client.
        builder.Services.AddOptions<LumoAuthLoginOptions>().PostConfigure<IOptions<LumoAuthOptions>>((login, lumo) =>
        {
            if (string.IsNullOrWhiteSpace(login.ClientId) && !string.IsNullOrWhiteSpace(lumo.Value.ClientId))
            {
                login.ClientId = lumo.Value.ClientId;
                if (string.IsNullOrWhiteSpace(login.ClientSecret) && string.IsNullOrWhiteSpace(login.PrivateKey) && login.ClientAssertionSigner is null)
                {
                    login.ClientSecret = lumo.Value.ClientSecret;
                }
            }
        });
        builder.Services.AddDistributedMemoryCache();
        builder.Services.AddOptions<OpenIdConnectOptions>(scheme)
            .Configure<IOptions<LumoAuthOptions>, IOptions<LumoAuthLoginOptions>, IDistributedCache, IDataProtectionProvider>((options, lumo, login, cache, dataProtection) =>
            {
                Configure(options, lumo.Value, login.Value);
                var protector = dataProtection.CreateProtector(typeof(ServerSideStateDataFormat).FullName!, scheme, "v1");
                options.StateDataFormat = new ServerSideStateDataFormat(cache, protector, () => options.RemoteAuthenticationTimeout);
                configure?.Invoke(options);
            });
        // After every Configure of the app, so that an event handler of the app is kept and runs after this one.
        builder.Services.PostConfigure<OpenIdConnectOptions>(scheme, EndTheAppSessionOnSignOut);
        // Whichever cookie scheme holds the session: only a session that this scheme started is concerned.
        builder.Services.PostConfigureAll<CookieAuthenticationOptions>(options => SignOutRevocation.RevokeWhenTheSessionEnds(options, scheme));
        builder.Services.AddHttpContextAccessor();
        // The sign-out endpoint (MapLumoAuthSignOut) checks ASP.NET Core's antiforgery token.
        builder.Services.AddAntiforgery();
        builder.Services.TryAddSingleton<LumoAuthSignIn>();
        builder.Services.Configure<LumoAuthSessionOptions>(o => o.OpenIdConnectScheme = scheme);
        builder.Services.TryAddScoped(sp => new LumoAuthSessionTokens(
            sp.GetRequiredService<Microsoft.AspNetCore.Http.IHttpContextAccessor>(), sp.GetRequiredService<LumoAuthSignIn>(),
            sp.GetRequiredService<IOptionsMonitor<OpenIdConnectOptions>>(), sp.GetRequiredService<IOptions<LumoAuthSessionOptions>>()));
        // After the app's own Configure (so that its event handlers run first and the parameters that they add are
        // pushed too), and before the handler's own post-configuration, which builds the backchannel from its handler.
        builder.Services.AddOptions<OpenIdConnectOptions>(scheme).PostConfigure<LumoAuthSignIn>((options, signIn) =>
        {
            if (options.Backchannel is null)
            {
                // Every backchannel request to LumoAuth carries a traceparent header (W3C Trace Context).
                HttpMessageHandler handler = new LumoAuthTraceHandler(options.BackchannelHttpHandler
                    // No redirect is followed: a token request with the client's secret or a code never goes to another server.
                    ?? new HttpClientHandler { AllowAutoRedirect = false });
                if (signIn.ChangesBackchannel)
                {
                    // private_key_jwt, the signed request object and DPoP on the PAR, token and UserInfo requests.
                    handler = new LumoAuthBackchannelHandler(signIn, handler);
                }
                options.BackchannelHttpHandler = handler;
            }
            // Before the push: the parameter must be in the message when it is pushed.
            AuthorizationDetailsParameter.Apply(options, signIn);
            if (signIn.Login.UsePushedAuthorization)
            {
                PushedAuthorization.Apply(options, signIn);
            }
            AuthorizationResponses.Apply(options, signIn);
        });
        return builder.AddOpenIdConnect(scheme, "LumoAuth", _ => { });
    }

    /// <summary>
    /// Makes a sign-out through the OpenID Connect scheme also sign out of the app's session. The handler
    /// sends the browser to LumoAuth's end-session endpoint, but by itself keeps the cookie that holds the
    /// app's session, so the person would stay signed in to the app.
    /// </summary>
    internal static void EndTheAppSessionOnSignOut(OpenIdConnectOptions options)
    {
        var events = options.Events ??= new OpenIdConnectEvents();
        var next = events.OnRedirectToIdentityProviderForSignOut;
        events.OnRedirectToIdentityProviderForSignOut = async context =>
        {
            var session = context.Options.SignInScheme;
            if (string.IsNullOrEmpty(session))
            {
                var schemes = context.HttpContext.RequestServices.GetRequiredService<IAuthenticationSchemeProvider>();
                session = (await schemes.GetDefaultSignInSchemeAsync().ConfigureAwait(false))?.Name;
            }
            if (!string.IsNullOrEmpty(session) && session != context.Scheme.Name)
            {
                // Here too: an app with its own cookie events (EventsType) does not run ours.
                await SignOutRevocation.RevokeAsync(context.HttpContext, session, context.Scheme.Name).ConfigureAwait(false);
                await context.HttpContext.SignOutAsync(session).ConfigureAwait(false);
            }
            await next(context).ConfigureAwait(false);
        };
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
            throw new Errors.LumoAuthConfigException("OpenID Connect sign-in needs the application's client ID: set LumoAuth:Login:ClientId, or LUMOAUTH_CLIENT_ID");
        }
        var issuer = Issuer(lumo);
        options.Authority = issuer;
        options.MetadataAddress = MetadataAddress(lumo);
        options.ClientId = login.ClientId;
        options.ClientSecret = string.IsNullOrWhiteSpace(login.ClientSecret) ? null : login.ClientSecret;
        options.ResponseType = OpenIdConnectResponseType.Code;
        options.ResponseMode = string.IsNullOrWhiteSpace(login.ResponseMode) ? OpenIdConnectResponseMode.Query : login.ResponseMode;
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
        options.ClaimActions.Add(new JsonArrayClaimAction(LumoAuthDefaults.RoleClaimType, "roles", LumoAuthRoles.ClaimValues));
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
        private readonly Func<string, IReadOnlyList<string>> _values;

        public JsonArrayClaimAction(string claimType, string jsonKey, Func<string, IReadOnlyList<string>>? values = null) : base(claimType, ClaimValueTypes.String)
        {
            _jsonKey = jsonKey;
            _values = values ?? (value => new[] { value });
        }

        public override void Run(JsonElement userData, ClaimsIdentity identity, string issuer)
        {
            if (!userData.TryGetProperty(_jsonKey, out var array) || array.ValueKind != JsonValueKind.Array)
            {
                return;
            }
            foreach (var item in array.EnumerateArray())
            {
                var raw = item.ValueKind == JsonValueKind.String ? item.GetString() : item.GetRawText();
                if (string.IsNullOrEmpty(raw))
                {
                    continue;
                }
                foreach (var value in _values(raw))
                {
                    if (!identity.HasClaim(ClaimType, value))
                    {
                        identity.AddClaim(new Claim(ClaimType, value, ValueType, issuer));
                    }
                }
            }
        }
    }
}

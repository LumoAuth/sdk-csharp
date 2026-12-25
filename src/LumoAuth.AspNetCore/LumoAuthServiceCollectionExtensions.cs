using LumoAuth.AAuth;
using LumoAuth.AspNetCore.Authorization;
using Microsoft.AspNetCore.Authorization;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;

namespace LumoAuth.AspNetCore;

/// <summary>
/// Registers the LumoAuth SDK with dependency injection.
/// <code>
/// builder.Services.AddLumoAuth(builder.Configuration);   // reads the "LumoAuth" section and LUMOAUTH_* variables
///
/// builder.Services.AddLumoAuth(options =>
/// {
///     options.OrgId = "acme-corp";
///     options.ApiKey = builder.Configuration["LUMOAUTH_API_KEY"];
/// });
/// </code>
/// What gets registered: a singleton <see cref="LumoAuthClient"/>, a singleton <see cref="LumoAgent"/>
/// when agent credentials are configured, a singleton <see cref="AAuthClient"/> when an agent
/// identifier and key are configured, the scoped <see cref="ILumoAuthorization"/> service, and the
/// authorization policies behind <see cref="RequirePermissionAttribute"/>, <see cref="RequireRelationAttribute"/>
/// and <see cref="RequireAbacAttribute"/>. Nothing here touches the authentication pipeline; add
/// <c>AddLumoAuthBearer</c> or <c>AddLumoAuthWebAppAuthentication</c> for that. The
/// <c>LumoAuth:Poppy</c> section configures the routes that personal agents call
/// (<see cref="LumoAuthPoppyOptions"/>); <c>app.UsePoppySessions()</c> protects them.
/// </summary>
public static class LumoAuthServiceCollectionExtensions
{
    /// <summary>
    /// Registers the SDK from configuration: the <c>LumoAuth</c> section of the given root, or the
    /// section itself when a section is passed. <c>LumoAuth:Agent</c> and <c>LumoAuth:AAuth</c>
    /// register a <see cref="LumoAgent"/> and an <see cref="AAuthClient"/> when present, and
    /// <c>LumoAuth:Poppy</c> configures the routes that personal agents call.
    /// </summary>
    public static LumoAuthBuilder AddLumoAuth(this IServiceCollection services, IConfiguration configuration)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configuration);
        var section = Section(configuration);
        services.Configure<LumoAuthOptions>(section);
        // The bearer scheme reads its audience (LumoAuth:Audience) from the same section.
        services.TryAddSingleton(new Authentication.LumoAuthConfigurationSection(section, configuration));
        var builder = AddLumoAuthCore(services);
        var agent = section.GetSection("Agent");
        // An agent is registered when the section exists, or when a standard name gives it an ID or a credential.
        var flat = new LumoAuthFlatConfiguration(configuration, null);
        if (agent.Exists() || AgentNames.Any(name => flat.Get(name) is not null))
        {
            builder.AddAgent(agent);
        }
        var aauth = section.GetSection("AAuth");
        if (aauth.Exists())
        {
            builder.AddAAuthClient(aauth);
        }
        var poppy = section.GetSection("Poppy");
        if (poppy.Exists())
        {
            builder.AddPoppySessions(poppy);
        }
        return builder;
    }

    /// <summary>Registers the SDK with options set in code; unset members fall back to <c>LUMOAUTH_*</c> environment variables.</summary>
    public static LumoAuthBuilder AddLumoAuth(this IServiceCollection services, Action<LumoAuthOptions> configure)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configure);
        services.Configure(configure);
        return AddLumoAuthCore(services);
    }

    /// <summary>Registers the SDK configured from environment variables alone.</summary>
    public static LumoAuthBuilder AddLumoAuth(this IServiceCollection services)
    {
        var builder = AddLumoAuth(services, _ => { });
        if (AgentNames.Any(name => LumoAuthEnvironment.Get(name) is not null))
        {
            builder.AddAgent();
        }
        return builder;
    }

    /// <summary>The standard names that register a <see cref="LumoAgent"/> when one of them has a value.</summary>
    private static readonly string[] AgentNames =
    {
        LumoAuthEnvironment.AgentClientId, LumoAuthEnvironment.AgentClientSecret, LumoAuthEnvironment.AgentPrivateKey, LumoAuthEnvironment.AgentApiKey,
    };

    private static LumoAuthBuilder AddLumoAuthCore(IServiceCollection services)
    {
        services.AddOptions();
        // The standard LUMOAUTH_… names fill what the LumoAuth section and the code left unset.
        services.TryAddEnumerable(ServiceDescriptor.Singleton<IPostConfigureOptions<LumoAuthOptions>, LumoAuthOptionsFromStandardNames>());
        services.TryAddEnumerable(ServiceDescriptor.Singleton<IPostConfigureOptions<LumoAgentOptions>, LumoAgentOptionsFromStandardNames>());
        services.AddHttpClient(LumoAuthDefaults.HttpClientName)
            // No redirect is followed: an API key, a token or a request body never goes on to another server. The
            // handler that the application configured for this client is kept; only this setting is changed.
            .ConfigurePrimaryHttpMessageHandler((handler, _) =>
            {
                switch (handler)
                {
                    case SocketsHttpHandler sockets:
                        sockets.AllowAutoRedirect = false;
                        break;
                    case HttpClientHandler client:
                        client.AllowAutoRedirect = false;
                        break;
                }
            });
        services.AddHttpContextAccessor();
        services.TryAddSingleton(sp =>
        {
            var options = sp.GetRequiredService<IOptions<LumoAuthOptions>>().Value.Clone();
            options.HttpClient ??= ResolveHttpClient(sp, options.SkipCertValidation);
            return new LumoAuthClient(options);
        });
        services.TryAddScoped<ILumoAuthorization, LumoAuthorization>();
        services.TryAddEnumerable(ServiceDescriptor.Scoped<IAuthorizationHandler, LumoAuthAuthorizationHandler>());
        services.TryAddSingleton<IAuthorizationPolicyProvider, LumoAuthPolicyProvider>();
        WrapAuthorizationResultHandler(services);
        return new LumoAuthBuilder(services);
    }

    /// <summary>
    /// Puts <see cref="LumoAuthAuthorizationResultHandler"/> around the result handler that is registered so far, or
    /// around ASP.NET Core's own. It answers 503 or 502 when a LumoAuth check gave no decision, and passes every other
    /// result on. A later <c>AddAuthorization</c> does not replace it.
    /// </summary>
    private static void WrapAuthorizationResultHandler(IServiceCollection services)
    {
        if (services.Any(d => d.ServiceType == typeof(WrappedAuthorizationResultHandler)))
        {
            return;
        }
        var resultHandler = typeof(Microsoft.AspNetCore.Authorization.IAuthorizationMiddlewareResultHandler);
        var previous = services.LastOrDefault(d => d.ServiceType == resultHandler && !d.IsKeyedService);
        if (previous is not null)
        {
            services.Remove(previous);
        }
        services.Add(new ServiceDescriptor(
            typeof(WrappedAuthorizationResultHandler),
            sp => new WrappedAuthorizationResultHandler(
                previous is null
                    ? new Microsoft.AspNetCore.Authorization.Policy.AuthorizationMiddlewareResultHandler()
                    : (Microsoft.AspNetCore.Authorization.IAuthorizationMiddlewareResultHandler)(previous.ImplementationInstance
                        ?? previous.ImplementationFactory?.Invoke(sp)
                        ?? ActivatorUtilities.CreateInstance(sp, previous.ImplementationType!))),
            previous?.Lifetime ?? ServiceLifetime.Singleton));
        services.AddTransient<Microsoft.AspNetCore.Authorization.IAuthorizationMiddlewareResultHandler>(
            sp => new LumoAuthAuthorizationResultHandler(sp.GetRequiredService<WrappedAuthorizationResultHandler>().Handler));
    }

    internal static HttpClient? ResolveHttpClient(IServiceProvider sp, bool skipCertValidation)
    {
        // A self-signed development instance needs the SDK's own handler; otherwise the named
        // client is the hook for resilience handlers, proxies and instrumentation.
        return skipCertValidation ? null : sp.GetService<IHttpClientFactory>()?.CreateClient(LumoAuthDefaults.HttpClientName);
    }

    /// <summary>The <c>LumoAuth</c> section of a root configuration, or the configuration itself when it already is that section.</summary>
    internal static IConfiguration Section(IConfiguration configuration)
    {
        var section = configuration.GetSection(LumoAuthDefaults.ConfigurationSection);
        return section.Exists() ? section : configuration;
    }
}

/// <summary>Continues an <c>AddLumoAuth</c> registration with the optional agent clients.</summary>
public sealed class LumoAuthBuilder
{
    internal LumoAuthBuilder(IServiceCollection services)
    {
        Services = services;
    }

    public IServiceCollection Services { get; }

    /// <summary>
    /// Registers a singleton <see cref="LumoAgent"/> from the <c>LumoAuth:Agent</c> section. What the section leaves
    /// unset comes from the standard names (<c>LUMOAUTH_AGENT_CLIENT_ID</c>, <c>LUMOAUTH_AGENT_CLIENT_SECRET</c>,
    /// <c>LUMOAUTH_AGENT_PRIVATE_KEY</c>, <c>LUMOAUTH_AGENT_API_KEY</c>), and without any credential the agent loads
    /// its stored enrollment.
    /// </summary>
    public LumoAuthBuilder AddAgent(IConfiguration? section = null)
    {
        if (section is not null)
        {
            Services.Configure<LumoAgentOptions>(section);
        }
        return AddAgent(_ => { });
    }

    /// <summary>Registers a singleton <see cref="LumoAgent"/> with options set in code.</summary>
    public LumoAuthBuilder AddAgent(Action<LumoAgentOptions> configure)
    {
        Services.Configure(configure);
        Services.TryAddSingleton(sp =>
        {
            var lumo = sp.GetRequiredService<IOptions<LumoAuthOptions>>().Value;
            var options = sp.GetRequiredService<IOptions<LumoAgentOptions>>().Value;
            options.BaseUrl ??= lumo.BaseUrl;
            options.OrgId ??= lumo.OrgId;
            options.CustomDomain ??= lumo.CustomDomain;
            options.HttpClient ??= LumoAuthServiceCollectionExtensions.ResolveHttpClient(sp, options.SkipCertValidation || lumo.SkipCertValidation);
            options.SkipCertValidation |= lumo.SkipCertValidation;
            return new LumoAgent(options);
        });
        return this;
    }

    /// <summary>Registers a singleton <see cref="AAuthClient"/> from the <c>LumoAuth:AAuth</c> section.</summary>
    public LumoAuthBuilder AddAAuthClient(IConfiguration? section = null)
    {
        if (section is not null)
        {
            Services.Configure<AAuthClientOptions>(section);
        }
        return AddAAuthClient(_ => { });
    }

    /// <summary>Registers a singleton <see cref="AAuthClient"/> with options set in code.</summary>
    public LumoAuthBuilder AddAAuthClient(Action<AAuthClientOptions> configure)
    {
        Services.Configure(configure);
        Services.TryAddSingleton(sp =>
        {
            var lumo = sp.GetRequiredService<IOptions<LumoAuthOptions>>().Value;
            var options = sp.GetRequiredService<IOptions<AAuthClientOptions>>().Value;
            options.BaseUrl ??= lumo.BaseUrl;
            options.OrgId ??= lumo.OrgId;
            options.CustomDomain ??= lumo.CustomDomain;
            options.HttpClient ??= LumoAuthServiceCollectionExtensions.ResolveHttpClient(sp, options.SkipCertValidation || lumo.SkipCertValidation);
            options.SkipCertValidation |= lumo.SkipCertValidation;
            return new AAuthClient(options);
        });
        return this;
    }

    /// <summary>
    /// Configures the routes that personal agents call from the <c>LumoAuth:Poppy</c> section
    /// (<see cref="LumoAuthPoppyOptions.PublicOrigin"/>). The origin is checked when the application
    /// starts.
    /// </summary>
    public LumoAuthBuilder AddPoppySessions(IConfiguration? section = null)
    {
        if (section is not null)
        {
            Services.Configure<LumoAuthPoppyOptions>(section);
        }
        return AddPoppySessions(_ => { });
    }

    /// <summary>Configures the routes that personal agents call with options set in code. The origin is checked when the application starts.</summary>
    public LumoAuthBuilder AddPoppySessions(Action<LumoAuthPoppyOptions> configure)
    {
        ArgumentNullException.ThrowIfNull(configure);
        Services.AddOptions<LumoAuthPoppyOptions>()
            .Configure(configure)
            .Validate(options => options.RequirePublicOrigin().Length > 0)
            .ValidateOnStart();
        return this;
    }
}

using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

namespace LumoAuth.AspNetCore;

/// <summary>
/// Reads the standard <c>LUMOAUTH_…</c> names for the integration. A value can be set in two forms: as a member of the
/// <c>LumoAuth</c> configuration section (<c>LumoAuth:OrgId</c>, or the environment variable <c>LumoAuth__OrgId</c>),
/// or under the standard name (<c>LUMOAUTH_ORG_ID</c>) as an environment variable or as a key of the application's
/// configuration. The section wins. For one name, the standard name is read first in the application's configuration
/// and then in the environment, and after it each name of an earlier release in the same way.
/// </summary>
internal sealed class LumoAuthFlatConfiguration
{
    private readonly IConfiguration? _given;
    private readonly IConfiguration? _root;

    public LumoAuthFlatConfiguration(IConfiguration? given, IConfiguration? root)
    {
        _given = given;
        _root = root;
    }

    /// <summary>The value of a standard name, or null.</summary>
    public string? Get(string name)
        => LumoAuthEnvironment.Get(name, key => LumoAuthOptions.FirstNonBlank(_given?[key], _root?[key], Environment.GetEnvironmentVariable(key)));

    public static LumoAuthFlatConfiguration From(IServiceProvider services)
        => new(services.GetService<Authentication.LumoAuthConfigurationSection>()?.Given, services.GetService<IConfiguration>());
}

/// <summary>Fills the client options that the section and the code left unset from the standard names.</summary>
internal sealed class LumoAuthOptionsFromStandardNames : IPostConfigureOptions<LumoAuthOptions>
{
    private readonly IServiceProvider _services;

    public LumoAuthOptionsFromStandardNames(IServiceProvider services)
    {
        _services = services;
    }

    public void PostConfigure(string? name, LumoAuthOptions options)
    {
        var flat = LumoAuthFlatConfiguration.From(_services);
        options.BaseUrl = LumoAuthOptions.FirstNonBlank(options.BaseUrl, flat.Get(LumoAuthEnvironment.Url));
        options.OrgId = LumoAuthOptions.FirstNonBlank(options.OrgId, flat.Get(LumoAuthEnvironment.OrgId));
        options.CustomDomain = LumoAuthOptions.FirstNonBlank(options.CustomDomain, flat.Get(LumoAuthEnvironment.CustomDomain));
        // An empty value in a configuration file is a placeholder: it counts as unset, as an empty environment variable does.
        options.ApiKey = LumoAuthOptions.FirstNonBlank(options.ApiKey, flat.Get(LumoAuthEnvironment.ApiKey));
        options.ClientId = LumoAuthOptions.FirstNonBlank(options.ClientId, flat.Get(LumoAuthEnvironment.ClientId));
        options.ClientSecret = LumoAuthOptions.FirstNonBlank(options.ClientSecret, flat.Get(LumoAuthEnvironment.ClientSecret));
    }
}

/// <summary>Fills the agent options that the section and the code left unset from the standard names.</summary>
internal sealed class LumoAgentOptionsFromStandardNames : IPostConfigureOptions<LumoAgentOptions>
{
    private readonly IServiceProvider _services;

    public LumoAgentOptionsFromStandardNames(IServiceProvider services)
    {
        _services = services;
    }

    public void PostConfigure(string? name, LumoAgentOptions options)
    {
        var flat = LumoAuthFlatConfiguration.From(_services);
        options.ClientId = LumoAuthOptions.FirstNonBlank(options.ClientId, flat.Get(LumoAuthEnvironment.AgentClientId));
        // An agent has one credential method. A method that the section or the code names is not joined by another
        // one from the standard names, and among the standard names the order is: private key, client secret, API key.
        var signs = options.ClientAssertionSigner is not null || !string.IsNullOrWhiteSpace(options.PrivateKey);
        // An empty value in a configuration file is a placeholder: it counts as unset, as an empty environment variable does.
        options.PrivateKey = LumoAuthOptions.FirstNonBlank(options.PrivateKey);
        options.ClientSecret = LumoAuthOptions.FirstNonBlank(options.ClientSecret);
        options.ApiKey = LumoAuthOptions.FirstNonBlank(options.ApiKey);
        var named = signs || !string.IsNullOrWhiteSpace(options.ClientSecret) || !string.IsNullOrWhiteSpace(options.ApiKey);
        if (!named)
        {
            if (flat.Get(LumoAuthEnvironment.AgentPrivateKey) is { } key)
            {
                options.PrivateKey = key;
                signs = true;
            }
            else if (flat.Get(LumoAuthEnvironment.AgentClientSecret) is { } secret)
            {
                options.ClientSecret = secret;
            }
            else if (flat.Get(LumoAuthEnvironment.AgentApiKey) is { } apiKey)
            {
                options.ApiKey = apiKey;
            }
        }
        if (signs)
        {
            options.KeyId = LumoAuthOptions.FirstNonBlank(options.KeyId, flat.Get(LumoAuthEnvironment.AgentKeyId));
        }
        options.Profile = LumoAuthOptions.FirstNonBlank(options.Profile, flat.Get(LumoAuthEnvironment.AgentProfile));
        options.Home = LumoAuthOptions.FirstNonBlank(options.Home, flat.Get(LumoAuthEnvironment.Home));
        if (options.ReportUsage is null && flat.Get(LumoAuthEnvironment.ReportUsage) is { } reportUsage)
        {
            options.ReportUsage = LumoAuthEnvironment.IsOnValue(reportUsage);
        }
    }
}

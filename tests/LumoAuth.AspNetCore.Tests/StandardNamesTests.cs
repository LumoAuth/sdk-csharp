using LumoAuth.AspNetCore.Authentication;
using LumoAuth.Tests.Support;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Xunit;

namespace LumoAuth.AspNetCore.Tests;

/// <summary>
/// <c>sdk-contract/env.json</c> in ASP.NET Core: a value reaches the options as a member of the <c>LumoAuth</c> section
/// (also as the environment variable <c>LumoAuth__…</c>) or under its standard <c>LUMOAUTH_…</c> name.
/// </summary>
public class StandardNamesTests
{
    private static readonly string[] Names =
    {
        "LUMOAUTH_URL", "LUMOAUTH_ORG_ID", "LUMO_ORG_ID", "LUMOAUTH_CUSTOM_DOMAIN", "LUMOAUTH_API_KEY", "LUMOAUTH_CLIENT_ID", "LUMO_CLIENT_ID",
        "LUMOAUTH_CLIENT_SECRET", "LUMO_CLIENT_SECRET", "LUMOAUTH_AGENT_CLIENT_ID", "AGENT_CLIENT_ID", "LUMOAUTH_AGENT_CLIENT_SECRET", "AGENT_CLIENT_SECRET",
        "LUMOAUTH_AGENT_PRIVATE_KEY", "AGENT_PRIVATE_KEY", "LUMOAUTH_AGENT_KEY_ID", "AGENT_KEY_ID", "LUMOAUTH_AGENT_API_KEY", "LUMOAUTH_AGENT_PROFILE",
        "LUMOAUTH_HOME", "LUMOAUTH_REPORT_USAGE", "LUMOAUTH_AUDIENCE", "LumoAuth__OrgId", "LumoAuth__ApiKey", "LumoAuth__Agent__ClientId", "LumoAuth__Agent__ClientSecret",
    };

    /// <summary>Runs a body with exactly these environment values of the LumoAuth names, and puts the earlier values back.</summary>
    private static void WithEnvironment(Dictionary<string, string?> values, Action body)
    {
        var before = Names.ToDictionary(n => n, Environment.GetEnvironmentVariable);
        try
        {
            foreach (var name in Names)
            {
                Environment.SetEnvironmentVariable(name, values.GetValueOrDefault(name));
            }
            body();
        }
        finally
        {
            foreach (var (name, value) in before)
            {
                Environment.SetEnvironmentVariable(name, value);
            }
        }
    }

    private static ServiceProvider Build(Dictionary<string, string?> config, Action<IServiceCollection>? extra = null)
    {
        var configuration = new ConfigurationBuilder().AddInMemoryCollection(config).Build();
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSingleton<IConfiguration>(configuration);
        services.AddLumoAuth(configuration);
        extra?.Invoke(services);
        return services.BuildServiceProvider();
    }

    [Fact]
    public void AStandardNameInTheConfigurationReachesTheOptions()
    {
        WithEnvironment(new(), () =>
        {
            using var sp = Build(new()
            {
                ["LUMOAUTH_URL"] = "https://eu.lumo.example/", ["LUMOAUTH_ORG_ID"] = "flat-org", ["LUMOAUTH_API_KEY"] = "lmk_flat",
                ["LUMOAUTH_CLIENT_ID"] = "flat-app", ["LUMOAUTH_CLIENT_SECRET"] = "flat-secret",
            });
            var options = sp.GetRequiredService<IOptions<LumoAuthOptions>>().Value;
            Assert.Equal("flat-org", options.OrgId);
            Assert.Equal("lmk_flat", options.ApiKey);
            Assert.Equal("flat-app", options.ClientId);
            Assert.Equal("flat-secret", options.ClientSecret);
            var lumo = sp.GetRequiredService<LumoAuthClient>();
            Assert.Equal("https://eu.lumo.example", lumo.BaseUrl);
            Assert.Equal("flat-org", lumo.OrgId);
            Assert.Null(sp.GetService<LumoAgent>());
        });
    }

    [Fact]
    public void TheSectionWinsThenTheStandardNameThenTheLegacyName()
    {
        WithEnvironment(new() { ["LUMOAUTH_ORG_ID"] = "env-org", ["LUMOAUTH_API_KEY"] = "lmk_env" }, () =>
        {
            // The section wins over the standard name, in the configuration and in the environment.
            using (var sp = Build(new() { ["LumoAuth:OrgId"] = "section-org", ["LUMOAUTH_ORG_ID"] = "flat-org" }))
            {
                Assert.Equal("section-org", sp.GetRequiredService<LumoAuthClient>().OrgId);
            }
            // The standard name of the configuration wins over the environment.
            using (var sp = Build(new() { ["LUMOAUTH_ORG_ID"] = "flat-org" }))
            {
                Assert.Equal("flat-org", sp.GetRequiredService<LumoAuthClient>().OrgId);
            }
            // The environment alone.
            using (var sp = Build(new()))
            {
                Assert.Equal("env-org", sp.GetRequiredService<LumoAuthClient>().OrgId);
                Assert.Equal("lmk_env", sp.GetRequiredService<IOptions<LumoAuthOptions>>().Value.ApiKey);
            }
            // The standard name wins over a legacy name, wherever the two are set.
            using (var sp = Build(new() { ["LUMO_ORG_ID"] = "legacy-flat-org" }))
            {
                Assert.Equal("env-org", sp.GetRequiredService<LumoAuthClient>().OrgId);
            }
        });
        WithEnvironment(new() { ["LUMOAUTH_API_KEY"] = "k" }, () =>
        {
            // A legacy name alone works, and an empty standard name falls back to it.
            using (var sp = Build(new() { ["LUMO_ORG_ID"] = "legacy-org" }))
            {
                Assert.Equal("legacy-org", sp.GetRequiredService<LumoAuthClient>().OrgId);
            }
            using (var sp = Build(new() { ["LUMOAUTH_ORG_ID"] = "", ["LUMO_ORG_ID"] = "legacy-org" }))
            {
                Assert.Equal("legacy-org", sp.GetRequiredService<LumoAuthClient>().OrgId);
            }
        });
        WithEnvironment(new() { ["LUMO_ORG_ID"] = "legacy-env-org", ["LUMOAUTH_API_KEY"] = "k" }, () =>
        {
            using var sp = Build(new());
            Assert.Equal("legacy-env-org", sp.GetRequiredService<LumoAuthClient>().OrgId);
        });
    }

    [Fact]
    public void TheSectionFormOfAnEnvironmentVariableWorks()
    {
        WithEnvironment(new() { ["LumoAuth__OrgId"] = "double-underscore-org", ["LumoAuth__ApiKey"] = "k", ["LUMOAUTH_ORG_ID"] = "flat-org" }, () =>
        {
            var configuration = new ConfigurationBuilder().AddEnvironmentVariables().Build();
            var services = new ServiceCollection();
            services.AddSingleton<IConfiguration>(configuration);
            services.AddLumoAuth(configuration);
            using var sp = services.BuildServiceProvider();
            Assert.Equal("double-underscore-org", sp.GetRequiredService<LumoAuthClient>().OrgId);
        });
        // The standard name alone, read from the environment by the configuration and by the SDK.
        WithEnvironment(new() { ["LUMOAUTH_ORG_ID"] = "flat-org", ["LUMOAUTH_API_KEY"] = "k" }, () =>
        {
            var configuration = new ConfigurationBuilder().AddEnvironmentVariables().Build();
            var services = new ServiceCollection();
            services.AddLumoAuth(configuration);
            using var sp = services.BuildServiceProvider();
            Assert.Equal("flat-org", sp.GetRequiredService<LumoAuthClient>().OrgId);
            // And with no configuration at all.
            var bare = new ServiceCollection();
            bare.AddLumoAuth();
            using var bareSp = bare.BuildServiceProvider();
            Assert.Equal("flat-org", bareSp.GetRequiredService<LumoAuthClient>().OrgId);
            Assert.Null(bareSp.GetService<LumoAgent>());
        });
    }

    [Fact]
    public void AnAgentIsRegisteredFromTheStandardNames()
    {
        var home = Path.Combine(Path.GetTempPath(), "lumoauth-aspnet-" + Guid.NewGuid().ToString("N"));
        WithEnvironment(new(), () =>
        {
            using (var sp = Build(new()
                   {
                       ["LumoAuth:BaseUrl"] = FakeServer.Url, ["LumoAuth:OrgId"] = "acme", ["LumoAuth:ApiKey"] = "k",
                       ["LUMOAUTH_AGENT_CLIENT_ID"] = "flat-agent", ["LUMOAUTH_AGENT_CLIENT_SECRET"] = "flat-secret", ["LUMOAUTH_REPORT_USAGE"] = "1", ["LUMOAUTH_HOME"] = home,
                   }))
            {
                var agent = sp.GetRequiredService<LumoAgent>();
                Assert.Equal("flat-agent", agent.ClientId);
                Assert.Equal("flat-secret", agent.ClientSecret);
                Assert.True(agent.ReportsUsage);
                Assert.Equal("acme", agent.OrgId);
            }
            // A legacy name registers the agent too, and the section wins over the standard name.
            using (var sp = Build(new() { ["LumoAuth:OrgId"] = "acme", ["AGENT_CLIENT_ID"] = "legacy-agent", ["AGENT_CLIENT_SECRET"] = "legacy-secret" }))
            {
                Assert.Equal("legacy-agent", sp.GetRequiredService<LumoAgent>().ClientId);
            }
            using (var sp = Build(new()
                   {
                       ["LumoAuth:OrgId"] = "acme", ["LumoAuth:Agent:ClientId"] = "section-agent", ["LumoAuth:Agent:ClientSecret"] = "section-secret",
                       ["LUMOAUTH_AGENT_CLIENT_ID"] = "flat-agent", ["LUMOAUTH_AGENT_API_KEY"] = "agk_flat", ["LUMOAUTH_REPORT_USAGE"] = "yes",
                   }))
            {
                var agent = sp.GetRequiredService<LumoAgent>();
                Assert.Equal("section-agent", agent.ClientId);
                Assert.Equal("section-secret", agent.ClientSecret);
                Assert.False(agent.UsesApiKey); // a method of the section is not joined by another one
                Assert.False(agent.ReportsUsage);
            }
            // An API key under its standard name.
            using (var sp = Build(new() { ["LumoAuth:OrgId"] = "acme", ["LUMOAUTH_AGENT_API_KEY"] = "agk_flat" }))
            {
                Assert.True(sp.GetRequiredService<LumoAgent>().UsesApiKey);
            }
        });
        // From the environment alone, with AddLumoAuth().
        WithEnvironment(new() { ["LUMOAUTH_ORG_ID"] = "acme", ["LUMOAUTH_AGENT_CLIENT_ID"] = "env-agent", ["LUMOAUTH_AGENT_CLIENT_SECRET"] = "env-secret" }, () =>
        {
            var services = new ServiceCollection();
            services.AddLumoAuth();
            using var sp = services.BuildServiceProvider();
            Assert.Equal("env-agent", sp.GetRequiredService<LumoAgent>().ClientId);
        });
    }

    [Fact]
    public void WebSignInUsesTheApplicationOfTheStandardNamesWhenTheLoginSectionNamesNone()
    {
        OpenIdConnectOptions Oidc(Dictionary<string, string?> config)
        {
            using var sp = Build(config, services => services.AddLumoAuthWebAppAuthentication(new ConfigurationBuilder().AddInMemoryCollection(config).Build()));
            return sp.GetRequiredService<IOptionsMonitor<OpenIdConnectOptions>>().Get(LumoAuthDefaults.OpenIdConnectScheme);
        }
        WithEnvironment(new(), () =>
        {
            var fromNames = Oidc(new() { ["LumoAuth:OrgId"] = "acme", ["LUMOAUTH_CLIENT_ID"] = "web-app", ["LUMOAUTH_CLIENT_SECRET"] = "web-secret" });
            Assert.Equal("web-app", fromNames.ClientId);
            Assert.Equal("web-secret", fromNames.ClientSecret);
            // A client of the Login section never gets the secret of another application: it can be a public client.
            var fromLogin = Oidc(new() { ["LumoAuth:OrgId"] = "acme", ["LumoAuth:Login:ClientId"] = "spa", ["LUMOAUTH_CLIENT_ID"] = "web-app", ["LUMOAUTH_CLIENT_SECRET"] = "web-secret" });
            Assert.Equal("spa", fromLogin.ClientId);
            Assert.Null(fromLogin.ClientSecret);
        });
    }

    [Fact]
    public void TheAudienceOfTheBearerSchemeComesFromEitherForm()
    {
        LumoAuthBearerOptions Bearer(Dictionary<string, string?> config)
        {
            using var sp = Build(config, services => services.AddAuthentication().AddLumoAuthBearer());
            return sp.GetRequiredService<IOptionsMonitor<LumoAuthBearerOptions>>().Get(LumoAuthDefaults.BearerScheme);
        }
        WithEnvironment(new() { ["LUMOAUTH_AUDIENCE"] = "https://env.api.test" }, () =>
        {
            Assert.Equal("https://section.api.test", Bearer(new() { ["LumoAuth:OrgId"] = "acme", ["LumoAuth:Audience"] = "https://section.api.test", ["LUMOAUTH_AUDIENCE"] = "https://flat.api.test" }).Audience);
            Assert.Equal("https://flat.api.test", Bearer(new() { ["LumoAuth:OrgId"] = "acme", ["LUMOAUTH_AUDIENCE"] = "https://flat.api.test" }).Audience);
            Assert.Equal("https://env.api.test", Bearer(new() { ["LumoAuth:OrgId"] = "acme" }).Audience);
        });
    }
}

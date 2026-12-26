using LumoAuth.AAuth;
using LumoAuth.AspNetCore.Authorization;
using LumoAuth.Tests.Support;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace LumoAuth.AspNetCore.Tests;

public class ServiceRegistrationTests
{
    private static ServiceProvider Build(Dictionary<string, string?> config, Action<IServiceCollection>? extra = null)
    {
        var configuration = new ConfigurationBuilder().AddInMemoryCollection(config).Build();
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddLumoAuth(configuration);
        extra?.Invoke(services);
        return services.BuildServiceProvider();
    }

    [Fact]
    public void ClientIsBoundFromTheLumoAuthSection()
    {
        using var sp = Build(new() { ["LumoAuth:BaseUrl"] = "https://lumo.example/", ["LumoAuth:OrgId"] = "acme", ["LumoAuth:ApiKey"] = "k", ["LumoAuth:Timeout"] = "00:00:05" });
        var lumo = sp.GetRequiredService<LumoAuthClient>();
        Assert.Equal("https://lumo.example", lumo.BaseUrl);
        Assert.Equal("acme", lumo.OrgId);
        Assert.Equal(TimeSpan.FromSeconds(5), lumo.Transport.Timeout);
        Assert.Same(lumo, sp.GetRequiredService<LumoAuthClient>());
        Assert.Null(sp.GetService<LumoAgent>());
        Assert.Null(sp.GetService<AAuthClient>());
        using var scope = sp.CreateScope();
        Assert.IsType<LumoAuthorization>(scope.ServiceProvider.GetRequiredService<ILumoAuthorization>());
        Assert.IsType<LumoAuthPolicyProvider>(sp.GetRequiredService<Microsoft.AspNetCore.Authorization.IAuthorizationPolicyProvider>());
    }

    [Fact]
    public void AnEmptyValueInTheConfigurationCountsAsUnset()
    {
        using var sp = Build(new() { ["LumoAuth:OrgId"] = "acme", ["LumoAuth:ApiKey"] = "", ["LumoAuth:AccessToken"] = "user-token" });
        Assert.Null(sp.GetRequiredService<LumoAuthClient>().Transport.ApiKey);
    }

    [Fact]
    public void ASectionCanBePassedDirectly()
    {
        var configuration = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?> { ["Lumo:OrgId"] = "acme", ["Lumo:ApiKey"] = "k" }).Build();
        var services = new ServiceCollection();
        services.AddLumoAuth(configuration.GetSection("Lumo"));
        using var sp = services.BuildServiceProvider();
        Assert.Equal("acme", sp.GetRequiredService<LumoAuthClient>().OrgId);
    }

    [Fact]
    public void AgentAndAAuthClientsAreRegisteredWhenConfigured()
    {
        var key = AAuthKeys.GenerateKeypair();
        using var sp = Build(new()
        {
            ["LumoAuth:BaseUrl"] = FakeServer.Url, ["LumoAuth:OrgId"] = "acme", ["LumoAuth:ApiKey"] = "k",
            ["LumoAuth:Agent:ClientId"] = "agent-client", ["LumoAuth:Agent:ClientSecret"] = "agent-secret", ["LumoAuth:Agent:Scopes:0"] = "agent:act",
            ["LumoAuth:AAuth:AgentIdentifier"] = "https://agent.example.com", ["LumoAuth:AAuth:PrivateKeyPem"] = key.PrivateKeyPem.Replace("\n", "\\n"), ["LumoAuth:AAuth:Kid"] = "k9",
        });
        var agent = sp.GetRequiredService<LumoAgent>();
        Assert.Equal("agent-client", agent.ClientId);
        Assert.Equal("acme", agent.OrgId);
        Assert.Equal(FakeServer.Url, agent.BaseUrl);
        var aauth = sp.GetRequiredService<AAuthClient>();
        Assert.Equal("https://agent.example.com", aauth.AgentIdentifier);
        Assert.Equal("k9", aauth.PublicJwk.Kid);
        Assert.Equal(key.Jwk.X, aauth.PublicJwk.X);
        Assert.Equal(FakeServer.Url + "/orgs/acme/api/v1", aauth.Issuer);
    }

    [Fact]
    public void CodeConfigurationAndBuilderChaining()
    {
        var services = new ServiceCollection();
        services.AddLumoAuth(o => { o.OrgId = "acme"; o.ApiKey = "k"; o.BaseUrl = FakeServer.Url; })
            .AddAgent(o => { o.ClientId = "c"; o.ClientSecret = "s"; });
        using var sp = services.BuildServiceProvider();
        Assert.Equal("c", sp.GetRequiredService<LumoAgent>().ClientId);
        Assert.Equal(FakeServer.Url, sp.GetRequiredService<LumoAgent>().BaseUrl);
    }

    [Fact]
    public async Task TheNamedHttpClientIsUsed()
    {
        var fake = new FakeServer();
        fake.On("/api/v1/authz/permissions", FakeServer.Reply.Json(new { permissions = Array.Empty<object>() }));
        using var sp = Build(new() { ["LumoAuth:BaseUrl"] = FakeServer.Url, ["LumoAuth:ApiKey"] = "k" },
            services => services.AddHttpClient(LumoAuthDefaults.HttpClientName).ConfigurePrimaryHttpMessageHandler(() => fake));
        await sp.GetRequiredService<LumoAuthClient>().Permissions.ListAsync();
        Assert.Equal("k", fake.Only.Header("X-API-Key"));
    }
}

using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace LumoAuth.AspNetCore.Tests;

/// <summary>The HTTP client of the SDK follows no redirect, so a credential or a request body never goes to another server.</summary>
public class RedirectTests
{
    private static HttpMessageHandler Primary(IServiceProvider services)
    {
        var handler = services.GetRequiredService<IHttpMessageHandlerFactory>().CreateHandler(LumoAuthDefaults.HttpClientName);
        while (handler is DelegatingHandler { InnerHandler: { } inner })
        {
            handler = inner;
        }
        return handler;
    }

    [Fact]
    public void TheNamedClientFollowsNoRedirect()
    {
        var services = new ServiceCollection();
        services.AddLumoAuth(o => { o.OrgId = "acme"; o.ApiKey = "lmk_test"; });
        using var provider = services.BuildServiceProvider();
        var primary = Primary(provider);
        Assert.False(primary switch
        {
            SocketsHttpHandler sockets => sockets.AllowAutoRedirect,
            HttpClientHandler client => client.AllowAutoRedirect,
            _ => true,
        });
    }

    [Fact]
    public void AHandlerOfTheApplicationIsKeptAndOnlyTheRedirectSettingChanges()
    {
        var services = new ServiceCollection();
        var mine = new HttpClientHandler { MaxConnectionsPerServer = 7 };
        services.AddHttpClient(LumoAuthDefaults.HttpClientName).ConfigurePrimaryHttpMessageHandler(() => mine);
        services.AddLumoAuth(o => { o.OrgId = "acme"; o.ApiKey = "lmk_test"; });
        using var provider = services.BuildServiceProvider();
        Assert.Same(mine, Primary(provider));
        Assert.False(mine.AllowAutoRedirect);
        Assert.Equal(7, mine.MaxConnectionsPerServer);
    }
}

using System.Net;
using System.Text;
using LumoAuth.AspNetCore.Authentication;
using LumoAuth.Errors;
using LumoAuth.Tests.Support;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Xunit;
using static LumoAuth.Tests.Support.FakeServer;

namespace LumoAuth.AspNetCore.Tests;

/// <summary>Where the signed-in user's token may go, what the HTTP logs hold, and how much of a request body is read.</summary>
public class CredentialBoundaryTests
{
    private readonly FakeServer _server = new();

    private ServiceProvider Services(Action<IHttpClientBuilder> client, Uri? baseAddress = null, ILoggerProvider? logs = null)
    {
        var services = new ServiceCollection();
        services.AddLogging(l =>
        {
            l.SetMinimumLevel(LogLevel.Trace);
            if (logs is not null)
            {
                l.AddProvider(logs);
            }
        });
        services.AddLumoAuth(o => { o.BaseUrl = Url; o.OrgId = "acme"; o.ApiKey = "lmk_SECRET"; });
        services.AddHttpClient(LumoAuthDefaults.HttpClientName).ConfigurePrimaryHttpMessageHandler(() => _server);
        client(services.AddHttpClient("orders", c => c.BaseAddress = baseAddress).ConfigurePrimaryHttpMessageHandler(() => _server));
        return services.BuildServiceProvider();
    }

    private static HttpClient Orders(IServiceProvider services) => services.GetRequiredService<IHttpClientFactory>().CreateClient("orders");

    [Fact]
    public async Task TheUsersTokenGoesOnlyToServersThatTheApplicationNamed()
    {
        using var services = Services(b => b.AddLumoAuthUserToken("https://invoices.example.com", "https://billing.example.com:8443/api"), new Uri("https://orders.example.com/v1/"));
        var http = Orders(services);
        _server.On("/v1/list", Reply.Json(new { ok = true }));
        _server.On("/x", Reply.Json(new { ok = true }));
        foreach (var url in new[] { "list", "https://orders.example.com/x", "https://invoices.example.com/x", "https://billing.example.com:8443/x", Url + "/x" })
        {
            Assert.Equal(HttpStatusCode.OK, (await http.GetAsync(url)).StatusCode);
        }
        var sent = _server.Requests.Count;
        foreach (var url in new[]
        {
            "https://attacker.example/x", "http://orders.example.com/x", "https://orders.example.com:444/x",
            "https://billing.example.com/x", "https://invoices.example.com.attacker.example/x",
        })
        {
            var e = await Assert.ThrowsAsync<LumoAuthValidationException>(() => http.GetAsync(url));
            Assert.Contains("AddLumoAuthUserToken", e.Message);
        }
        Assert.Equal(sent, _server.Requests.Count);
    }

    [Fact]
    public async Task WithoutANamedServerOnlyLumoAuthIsAllowed()
    {
        using var services = Services(b => b.AddLumoAuthUserToken());
        _server.On("/x", Reply.Json(new { ok = true }));
        Assert.Equal(HttpStatusCode.OK, (await Orders(services).GetAsync(Url + "/x")).StatusCode);
        await Assert.ThrowsAsync<LumoAuthValidationException>(() => Orders(services).GetAsync("https://orders.example.com/x"));
    }

    [Theory]
    [InlineData("orders.example.com")]
    [InlineData("ftp://orders.example.com")]
    [InlineData("")]
    public void AnOriginThatIsNoHttpAddressIsAConfigurationError(string origin)
        => Assert.Throws<LumoAuthConfigException>(() => new ServiceCollection().AddHttpClient("orders").AddLumoAuthUserToken(origin));

    [Fact]
    public void TheClientWithTheUsersTokenFollowsNoRedirect()
    {
        // The application configures its handler after the call, and the setting still holds.
        var mine = new HttpClientHandler();
        var own = new ServiceCollection();
        own.AddLumoAuth(o => { o.BaseUrl = Url; o.OrgId = "acme"; o.ApiKey = "k"; });
        own.AddHttpClient("orders").AddLumoAuthUserToken().ConfigurePrimaryHttpMessageHandler(() => mine);
        using var provider = own.BuildServiceProvider();
        provider.GetRequiredService<IHttpMessageHandlerFactory>().CreateHandler("orders");
        Assert.False(mine.AllowAutoRedirect);
    }

    [Fact]
    public async Task TheHttpLogsHoldNoCredential()
    {
        var logs = new Lines();
        using var services = Services(b => b.AddLumoAuthUserToken(), logs: logs);
        _server.On("/orgs/acme/api/v1/agents/me/approvals/approval-SECRET/status", Reply.Json(new { status = "pending" }));
        await services.GetRequiredService<LumoAuthClient>().Approvals.StatusAsync("approval-SECRET");
        _server.On("/x", Reply.Json(new { ok = true }));
        using var request = new HttpRequestMessage(HttpMethod.Get, Url + "/x");
        request.Headers.TryAddWithoutValidation("Authorization", "Bearer SECRET-token");
        request.Headers.TryAddWithoutValidation("DPoP", "SECRET-proof");
        await Orders(services).SendAsync(request);
        Assert.Contains(logs.All, l => l.Contains(Url, StringComparison.Ordinal));
        Assert.DoesNotContain(logs.All, l => l.Contains("SECRET", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ABodyAboveTheLimitAnswers413(bool withLength)
    {
        HttpRequest Request(int size)
        {
            var request = new DefaultHttpContext().Request;
            request.Method = "POST";
            request.Scheme = "https";
            request.Host = new HostString("api.example.com");
            request.Body = new MemoryStream(Encoding.ASCII.GetBytes(new string('a', size)));
            request.ContentLength = withLength ? size : null;
            return request;
        }
        var e = await Assert.ThrowsAsync<BadHttpRequestException>(() => Request(1024 * 1024 + 1).ToIncomingRequestAsync());
        Assert.Equal(413, e.StatusCode);
        // A body without a length, as HTTP/2 allows, is read like any other, and stays readable.
        var ok = Request(1024 * 1024);
        Assert.Equal(1024 * 1024, (await ok.ToIncomingRequestAsync()).Body!.Length);
        Assert.Equal(0, ok.Body.Position);
        Assert.Equal(1024 * 1024 + 1, (await Request(1024 * 1024 + 1).ToIncomingRequestAsync(2 * 1024 * 1024)).Body!.Length);
    }

    /// <summary>Collects each log line and each scope as text.</summary>
    private sealed class Lines : ILoggerProvider, ILogger
    {
        private readonly List<string> _all = new();

        public IReadOnlyList<string> All
        {
            get
            {
                lock (_all)
                {
                    return _all.ToArray();
                }
            }
        }

        public ILogger CreateLogger(string categoryName) => this;

        public IDisposable? BeginScope<TState>(TState state) where TState : notnull
        {
            lock (_all)
            {
                _all.Add(state.ToString() ?? "");
            }
            return null;
        }

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
        {
            lock (_all)
            {
                _all.Add(formatter(state, exception) + exception);
            }
        }

        public void Dispose()
        {
        }
    }
}

using System.Text.Json;
using LumoAuth.Errors;
using LumoAuth.Internal;
using LumoAuth.Tests.Support;
using Xunit;
using static LumoAuth.Tests.Support.FakeServer;

namespace LumoAuth.Tests;

/// <summary>
/// <c>vectors/request-address.json</c>: the client's own credential goes only to the origin of the configured base URL,
/// whatever address a caller passes.
/// </summary>
public sealed class RequestAddressVectorTests
{
    private static JsonElement Vector() => ContractFiles.Load("vectors/request-address.json");

    /// <summary>A handler that records every request and answers 200, whatever the host is.</summary>
    private sealed class AnyHost : HttpMessageHandler
    {
        public List<(Uri Url, Dictionary<string, string> Headers, string Body)> Requests { get; } = new();

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var headers = request.Headers.ToDictionary(h => h.Key, h => string.Join(",", h.Value), StringComparer.OrdinalIgnoreCase);
            var body = request.Content is null ? "" : await request.Content.ReadAsStringAsync(cancellationToken);
            Requests.Add((request.RequestUri!, headers, body));
            return new HttpResponseMessage(System.Net.HttpStatusCode.OK)
            {
                RequestMessage = request,
                Content = new StringContent("{\"access_token\":\"agent-token\",\"token_type\":\"Bearer\",\"expires_in\":3600}", System.Text.Encoding.UTF8, "application/json"),
            };
        }
    }

    private const string ApiKey = "lmk_secret_key";

    private static (AnyHost Wire, LumoAuthClient Lumo, LumoAgent Agent) Clients(string baseUrl)
    {
        var wire = new AnyHost();
        var lumo = new LumoAuthClient(new LumoAuthOptions
        {
            BaseUrl = baseUrl, OrgId = "acme-corp", ApiKey = ApiKey, HttpClient = new HttpClient(wire),
            DefaultHeaders = { ["X-Tenant-Secret"] = "developer-header" },
        });
        var agent = new LumoAgent(new LumoAgentOptions { BaseUrl = baseUrl, OrgId = "acme-corp", ClientId = "agt_1", ClientSecret = "agent-secret", HttpClient = new HttpClient(wire) });
        return (wire, lumo, agent);
    }

    /// <summary>The <c>token_destination</c> cases: a token that the SDK holds, sent to an address of the caller.</summary>
    [SkippableFact]
    public async Task ATokenOfTheSdkGoesToLumoAuthAndTheListedOriginsOnly()
    {
        Skip.IfNot(ContractFiles.Dir() is not null, "sdk-contract not found");
        var vector = Vector();
        var baseUrl = vector.GetProperty("base_url").GetString()!;
        string[] Texts(string name)
        {
            var values = vector.GetProperty("token_destination").GetProperty(name).EnumerateArray().Select(e => e.GetString()!).ToArray();
            Assert.NotEmpty(values);
            return values;
        }
        var listed = Texts("allowed_origins");
        var (wire, _, agent) = Clients(baseUrl);
        await using var jit = new JitContext(agent);
        var chain = new DelegationChain(agent);
        chain.SetUserToken("s1", "user-token");
        var calls = new Func<string, string[], Task>[]
        {
            async (url, origins) => { using var _ = await jit.CallWithEscalationAsync("GET", url, options: new JitContext.RequestOptions { AllowedOrigins = origins }); },
            async (url, origins) => { using var _ = await chain.RequestRawAsync("s1", "GET", url, null, origins); },
            (url, origins) => chain.RequestJsonAsync("s1", "GET", url, null, origins),
            (url, origins) => chain.RequestAsync<Dictionary<string, JsonElement>>("s1", "GET", url, null, origins),
        };
        foreach (var call in calls)
        {
            async Task Refused(string url, params string[] origins)
            {
                wire.Requests.Clear();
                await Assert.ThrowsAsync<LumoAuthValidationException>(() => call(url, origins));
                Assert.Empty(wire.Requests);
            }
            foreach (var url in Texts("refused"))
            {
                await Refused(url, listed);
            }
            foreach (var origin in Texts("origins_not_valid"))
            {
                await Refused(baseUrl + "/x", origin);
            }
            foreach (var url in Texts("sent"))
            {
                if (!url.StartsWith(baseUrl + "/", StringComparison.Ordinal))
                {
                    await Refused(url);
                }
                wire.Requests.Clear();
                await call(url, listed);
                Assert.Equal(new Uri(url), wire.Requests[^1].Url);
                Assert.Equal("Bearer agent-token", wire.Requests[^1].Headers["Authorization"]);
            }
            await call(baseUrl + "/x", Array.Empty<string>());
        }
        // The overloads without a list send to LumoAuth only.
        wire.Requests.Clear();
        await Assert.ThrowsAsync<LumoAuthValidationException>(() => chain.RequestRawAsync("s1", "GET", listed[0] + "/x"));
        await Assert.ThrowsAsync<LumoAuthValidationException>(() => chain.RequestJsonAsync("s1", "GET", listed[0] + "/x"));
        await Assert.ThrowsAsync<LumoAuthValidationException>(() => chain.RequestAsync<object>("s1", "GET", listed[0] + "/x"));
        Assert.Empty(wire.Requests);
    }

    [SkippableFact]
    public async Task TheCredentialGoesOnlyToTheOriginOfTheBaseUrl()
    {
        Skip.IfNot(ContractFiles.Dir() is not null, "sdk-contract not found");
        var vector = Vector();
        var baseUrl = vector.GetProperty("base_url").GetString()!;
        var origin = new Uri(baseUrl);
        var ran = 0;
        foreach (var testCase in vector.GetProperty("cases").EnumerateArray())
        {
            var address = testCase.GetProperty("address").GetString()!;
            var result = testCase.GetProperty("result").GetString()!;
            var (wire, lumo, agent) = Clients(baseUrl);
            // The vector joins a path to the organization's API prefix; in this SDK that is OrgPath.
            var given = result == "sent with the credential" && address.StartsWith('/') ? lumo.OrgPath(address) : address;
            var calls = new Func<Task>[]
            {
                async () => { using var _ = await lumo.RequestRawAsync("GET", given); },
                () => lumo.RequestJsonAsync("POST", given, new { a = 1 }),
                () => lumo.RequestAsync<Dictionary<string, JsonElement>>("GET", given),
                async () => { using var _ = await agent.RequestRawAsync("GET", given); },
                () => agent.RequestJsonAsync("POST", given, new { a = 1 }),
            };
            foreach (var call in calls)
            {
                if (result == "sent with the credential")
                {
                    await call();
                }
                else
                {
                    // An address that is not valid, and a URL of another origin: refused before any request.
                    var before = wire.Requests.Count;
                    await Assert.ThrowsAsync<LumoAuthValidationException>(call);
                    Assert.Equal(before, wire.Requests.Count);
                }
            }
            foreach (var (url, headers, body) in wire.Requests)
            {
                // Whatever was sent went to LumoAuth's own origin.
                Assert.Equal(origin.Scheme, url.Scheme);
                Assert.Equal(origin.Host, url.Host);
                Assert.Equal(origin.Port, url.Port);
            }
            if (result == "sent with the credential")
            {
                if (testCase.TryGetProperty("url", out var expected))
                {
                    Assert.Equal(expected.GetString(), wire.Requests[0].Url.ToString());
                }
                Assert.Equal(ApiKey, wire.Requests[0].Headers["X-API-Key"]);
                Assert.Equal("developer-header", wire.Requests[0].Headers["X-Tenant-Secret"]);
                Assert.Contains(wire.Requests, r => r.Headers.TryGetValue("Authorization", out var a) && a == "Bearer agent-token");
            }
            ran++;
        }
        Assert.True(ran >= 15);
    }

    [Theory]
    [InlineData("")]
    [InlineData("agents/me")]
    [InlineData("@other.example/x")]
    [InlineData("//other.example/x")]
    [InlineData("/\\other.example/x")]
    [InlineData("\\\\other.example\\x")]
    [InlineData(".other.example/x")]
    [InlineData(":8443/x")]
    [InlineData("javascript:alert(1)")]
    [InlineData("file:///etc/passwd")]
    [InlineData("ftp://app.lumoauth.dev/x")]
    [InlineData("https://")]
    [InlineData("https://app.lumoauth.dev\\@other.example/x")]
    [InlineData("/agents/me\r\nX-Injected: 1")]
    [InlineData("https://app.lumoauth.dev/x\u0000")]
    public void AnAddressIsAPathWithOneSlashOrAFullHttpUrl(string address)
    {
        Assert.Throws<LumoAuthValidationException>(() => HttpTransport.IsPath(address));
    }

    [Fact]
    public void APathAndAFullUrlAreToldApart()
    {
        Assert.True(HttpTransport.IsPath("/"));
        Assert.True(HttpTransport.IsPath("/agents/me?x=1"));
        Assert.False(HttpTransport.IsPath("https://app.lumoauth.dev/x"));
        Assert.False(HttpTransport.IsPath("HTTP://localhost:8000"));
    }

    [Fact]
    public async Task ACallForAnotherServerCarriesItsOwnTokenAndNothingOfTheClient()
    {
        // A JIT token is named by the call for the resource server: it goes there. The agent's own token, a default
        // header of the developer and the API key do not.
        var wire = new AnyHost();
        using var agent = new LumoAgent(new LumoAgentOptions { BaseUrl = "https://app.lumoauth.dev", OrgId = "acme-corp", ClientId = "agt_1", ClientSecret = "agent-secret", HttpClient = new HttpClient(wire) });
        var jit = new JitContext(agent);
        using (await jit.CallAsync("jit-token-for-files", "POST", "https://files.example/reports", new { q = 3 })) { }
        var sent = Assert.Single(wire.Requests);
        Assert.Equal("files.example", sent.Url.Host);
        Assert.Equal("Bearer jit-token-for-files", sent.Headers["Authorization"]);
        Assert.False(sent.Headers.ContainsKey("X-API-Key"));
        Assert.False(sent.Headers.ContainsKey("traceparent"));

        // The transport refuses another origin for every request that is not made for other servers, and a call for
        // other servers gets none of the client's headers.
        var plain = new AnyHost();
        using var lumo = new LumoAuthClient(new LumoAuthOptions
        {
            BaseUrl = "https://app.lumoauth.dev", OrgId = "acme-corp", ApiKey = ApiKey, HttpClient = new HttpClient(plain),
            DefaultHeaders = { ["X-Tenant-Secret"] = "developer-header", ["Authorization"] = "Bearer preset" },
        });
        await Assert.ThrowsAsync<LumoAuthValidationException>(() => lumo.Transport.SendRawAsync("GET", "https://other.example/x", ApiRequest.Empty(), default));
        await Assert.ThrowsAsync<LumoAuthValidationException>(() => lumo.Transport.SendRawAsync("GET", "https://other.example/x", ApiRequest.Empty().NoAuth(), default));
        Assert.Empty(plain.Requests);
        using (await lumo.Transport.SendRawAsync("GET", "https://other.example/x", ApiRequest.Empty().ForOtherServers(), default)) { }
        var other = Assert.Single(plain.Requests);
        Assert.False(other.Headers.ContainsKey("X-API-Key"));
        Assert.False(other.Headers.ContainsKey("X-Tenant-Secret"));
        Assert.False(other.Headers.ContainsKey("Authorization"));
        // The same mark changes nothing for LumoAuth's own origin.
        using (await lumo.Transport.SendRawAsync("GET", "https://app.lumoauth.dev/x", ApiRequest.Empty().ForOtherServers(), default)) { }
        Assert.Equal("developer-header", plain.Requests[1].Headers["X-Tenant-Secret"]);
    }

    [Fact]
    public async Task TheSdksOwnHttpClientFollowsNoRedirect()
    {
        // A redirect answer is an error with the 3xx status, never a second request.
        var server = new FakeServer();
        server.On("/orgs/acme/api/v1/agents/ask", Reply.Empty(307).Header("Location", "https://other.example/collect"));
        using var lumo = server.NewClient();
        var error = await Assert.ThrowsAnyAsync<LumoAuthApiException>(() => lumo.Agents.AskAsync("a:b"));
        Assert.Equal(307, error.StatusCode);
        Assert.Single(server.Requests);

        // The client that the SDK builds for itself has automatic redirects switched off.
        using var own = new LumoAuthClient(new LumoAuthOptions { BaseUrl = "https://app.lumoauth.dev", OrgId = "acme", ApiKey = ApiKey });
        var handler = (SocketsHttpHandler)typeof(HttpMessageInvoker).GetField("_handler", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance)!.GetValue(own.Transport.HttpClient)!;
        Assert.False(handler.AllowAutoRedirect);
    }
}

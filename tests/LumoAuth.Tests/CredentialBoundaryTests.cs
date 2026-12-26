using System.IO.Compression;
using System.Net;
using System.Text;
using LumoAuth.Errors;
using LumoAuth.Mcp;
using LumoAuth.Models;
using LumoAuth.Tests.Support;
using Xunit;
using static LumoAuth.Tests.Support.FakeServer;

namespace LumoAuth.Tests;

/// <summary>A credential goes only where it belongs, a value that is given and empty is an error, and an answer has limits.</summary>
[Collection(EnvironmentCollection.Name)]
public class CredentialBoundaryTests
{
    private const string Check = "/api/v1/authz/check";
    private const string Secret = "lmk_SECRET";
    private readonly FakeServer _server = new();

    // ── Path parameters ───────────────────────────────────────────────

    [Theory]
    [InlineData(".")]
    [InlineData("..")]
    public async Task ADotSegmentIsNeverAPathParameter(string value)
    {
        var lumo = _server.NewClient();
        var e = await Assert.ThrowsAsync<LumoAuthValidationException>(() => lumo.Approvals.StatusAsync(value));
        Assert.Contains("token", e.Message);
        await Assert.ThrowsAsync<LumoAuthValidationException>(() => lumo.Jit.StatusAsync(value));
        var org = _server.NewClient(orgId: value);
        Assert.Throws<LumoAuthValidationException>(() => org.OrgPath("/admin/users"));
        await Assert.ThrowsAsync<LumoAuthValidationException>(() => org.Agents.ListConnectionsAsync());
        Assert.Empty(_server.Requests);
    }

    // ── Values that are given and empty ───────────────────────────────

    [Theory]
    [InlineData("")]
    [InlineData("  ")]
    [InlineData(null)]
    public async Task ACheckForAnEmptySubjectIsRefused(string? id)
    {
        var lumo = _server.NewClient();
        await Assert.ThrowsAsync<LumoAuthValidationException>(async () => await lumo.Permissions.CheckAsync("doc.read", CheckOptions.ForUser(id!)));
        await Assert.ThrowsAsync<LumoAuthValidationException>(async () => await lumo.Permissions.CheckAsync("doc.read", CheckOptions.ForAgent(id!)));
        if (id is not null)
        {
            await Assert.ThrowsAsync<LumoAuthValidationException>(() => lumo.Permissions.CheckAsync("doc.read", new CheckOptions { UserId = id }));
            await Assert.ThrowsAsync<LumoAuthValidationException>(() => lumo.Permissions.CheckAnyAsync(new[] { "doc.read" }, new CheckOptions { AgentId = id }));
            await Assert.ThrowsAsync<LumoAuthValidationException>(() => lumo.Agents.GetConnectionTokenAsync("conn_1", id));
            await Assert.ThrowsAsync<LumoAuthValidationException>(() => lumo.Jit.CreateTaskAsync(new CreateTaskRequest { OnBehalfOf = id }));
        }
        Assert.Empty(_server.Requests);
    }

    [Fact]
    public async Task ACheckWithoutASubjectStillRunsForTheCaller()
    {
        _server.On(Check, Reply.Json(new { allowed = true }));
        Assert.True(await _server.NewClient().Permissions.CheckAsync("doc.read"));
        Assert.False(_server.Only.Json().TryGetProperty("subject", out _));
    }

    [Fact]
    public async Task AnEmptyTokenNeverBecomesTheIdentityOfTheApplication()
    {
        var before = Environment.GetEnvironmentVariable("LUMOAUTH_API_KEY");
        Environment.SetEnvironmentVariable("LUMOAUTH_API_KEY", "lmk_environment");
        try
        {
            var lumo = _server.NewClient();
            Assert.Throws<LumoAuthValidationException>(() => lumo.WithAccessToken(""));
            Assert.Throws<LumoAuthValidationException>(() => lumo.WithAccessToken(null!));
            using var asUser = lumo.WithAccessToken("user-token");
            Assert.Null(asUser.Transport.ApiKey);
            Assert.Throws<LumoAuthConfigException>(() => _server.NewClient(apiKey: ""));
            Assert.Throws<LumoAuthConfigException>(() => _server.NewClient(apiKey: null, configure: o => o.AccessToken = " "));
            Assert.Throws<LumoAuthValidationException>(() => new LumoAuthClient(""));
            await Assert.ThrowsAsync<LumoAuthValidationException>(() => lumo.Auth.UserInfoAsync(""));
            await Assert.ThrowsAsync<LumoAuthValidationException>(() => lumo.Auth.RegisterClientAsync(new ClientMetadata(), ""));
            await Assert.ThrowsAsync<LumoAuthValidationException>(() => lumo.Mcp.TokenAsync("https://mcp.example.com/mcp", ""));
            await Assert.ThrowsAsync<LumoAuthValidationException>(() => lumo.Jit.RedeemAsync(new JitRedeemRequest { Token = "", GrantId = "jit_1" }));
            using var emptyProvider = _server.NewClient(configure: o => o.TokenProvider = TokenProviders.Fixed(""));
            await Assert.ThrowsAsync<LumoAuthConfigException>(() => emptyProvider.Permissions.ListAsync());
            Assert.Empty(_server.Requests);

            // Null still means "not set": the environment, or the API key next to a provider without a token.
            Assert.Equal("lmk_environment", _server.NewClient(apiKey: null).Transport.ApiKey);
        }
        finally
        {
            Environment.SetEnvironmentVariable("LUMOAUTH_API_KEY", before);
        }
    }

    [Fact]
    public void AnAgentWithAnEmptyCredentialIsRefused()
    {
        foreach (var configure in new Action<LumoAgentOptions>[]
        {
            o => o.ClientSecret = "",
            o => { o.ClientSecret = null; o.ApiKey = ""; },
            o => { o.ClientSecret = null; o.PrivateKey = " "; },
        })
        {
            var e = Assert.Throws<LumoAuthConfigException>(() => _server.NewAgent(configure: configure));
            Assert.Contains("empty", e.Message);
        }
    }

    // ── Values that do not fit a header ───────────────────────────────

    [Theory]
    [InlineData("\n")]
    [InlineData("\r\nX-Other: 1")]
    [InlineData("\t")]
    [InlineData("\u00e9")]
    public async Task ACredentialThatCannotGoIntoAHeaderIsRefusedWithoutItsValue(string tail)
    {
        void Hidden(Exception e)
        {
            for (var x = e; x is not null; x = x.InnerException)
            {
                Assert.DoesNotContain(Secret, x.Message);
            }
        }
        Hidden(Assert.Throws<LumoAuthConfigException>(() => _server.NewClient(apiKey: Secret + tail)));
        Hidden(Assert.Throws<LumoAuthConfigException>(() => _server.NewClient(apiKey: null, configure: o => o.AccessToken = Secret + tail)));
        Hidden(Assert.Throws<LumoAuthConfigException>(() => _server.NewClient().WithAccessToken(Secret + tail)));
        Hidden(Assert.Throws<LumoAuthConfigException>(() => _server.NewClient(configure: o => o.DefaultHeaders["Authorization"] = "Bearer " + Secret + tail)));
        using var fromProvider = _server.NewClient(configure: o => o.TokenProvider = TokenProviders.Fixed(Secret + tail));
        Hidden(await Assert.ThrowsAsync<LumoAuthConfigException>(() => fromProvider.Permissions.ListAsync()));
        Hidden(await Assert.ThrowsAsync<LumoAuthValidationException>(() => _server.NewClient().Auth.UserInfoAsync(Secret + tail)));
        Assert.Empty(_server.Requests);
    }

    // ── The MCP handler ───────────────────────────────────────────────

    private static McpAuthHandler Mcp(HttpMessageHandler inner, Action? asked = null)
        => new((_, _) =>
        {
            asked?.Invoke();
            return Task.FromResult(new McpToken("mcp-token", "Bearer", 300, null));
        }, "https://mcp.example.com/mcp") { InnerHandler = inner };

    [Theory]
    [InlineData("https://attacker.example/mcp")]
    [InlineData("http://mcp.example.com/mcp")]
    [InlineData("https://mcp.example.com:8443/mcp")]
    [InlineData("https://mcp.example.com.attacker.example/mcp")]
    public async Task TheMcpTokenGoesToNoOtherOrigin(string url)
    {
        var asked = 0;
        using var http = new HttpClient(Mcp(_server, () => asked++));
        var e = await Assert.ThrowsAsync<LumoAuthValidationException>(() => http.PostAsync(url, new StringContent("{}")));
        Assert.Contains("https://mcp.example.com", e.Message);
        Assert.Equal(0, asked);
        Assert.Empty(_server.Requests);
        _server.On("/messages", Reply.Json(new { ok = true }));
        (await http.GetAsync("https://MCP.example.com:443/messages")).EnsureSuccessStatusCode();
        Assert.Equal("Bearer mcp-token", _server.Only.Header("Authorization"));
    }

    [Fact]
    public async Task TheMcpHandlerFollowsNoRedirect()
    {
        using var target = new LoopbackServer(_ => "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        using var mcp = new LoopbackServer(_ => $"HTTP/1.1 307 Temporary Redirect\r\nLocation: {target.Url}/stolen\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        var token = new McpToken("mcp-token", "Bearer", 300, null);
        foreach (var inner in new HttpMessageHandler[] { new SocketsHttpHandler(), new HttpClientHandler() })
        {
            using var http = new HttpClient(new McpAuthHandler((_, _) => Task.FromResult(token), mcp.Url + "/mcp") { InnerHandler = inner });
            using var response = await http.PostAsync(mcp.Url + "/mcp", new StringContent("{\"arguments\":\"private\"}"));
            Assert.Equal(HttpStatusCode.TemporaryRedirect, response.StatusCode);
        }
        Assert.Equal(2, mcp.Requests);
        Assert.Equal(0, target.Requests);
    }

    // ── Limits of an answer ───────────────────────────────────────────

    [Fact]
    public async Task TheTimeoutCoversTheBody()
    {
        using var server = new LoopbackServer(_ => "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{\"allowed\":", hold: true);
        using var lumo = new LumoAuthClient(new LumoAuthOptions { BaseUrl = server.Url, OrgId = "acme", ApiKey = "k", Timeout = TimeSpan.FromMilliseconds(400) });
        var call = lumo.Permissions.CheckAsync("doc.read");
        Assert.Same(call, await Task.WhenAny(call, Task.Delay(TimeSpan.FromSeconds(8))));
        var e = await Assert.ThrowsAsync<LumoAuthNetworkException>(() => call);
        Assert.Contains("timed out", e.Message);
    }

    [Fact]
    public async Task AnAnswerAboveTheLimitIsRefusedAfterDecompression()
    {
        // 33 MiB of spaces are about 32 KiB on the wire. A key set stops at 1 MiB.
        var client = new HttpClient(new Zipped(33 * 1024 * 1024));
        using var lumo = new LumoAuthClient(new LumoAuthOptions { BaseUrl = Url, OrgId = "acme", ApiKey = "k", HttpClient = client });
        var e = await Assert.ThrowsAsync<LumoAuthNetworkException>(() => lumo.RequestJsonAsync("GET", "/x"));
        Assert.Contains("larger", e.Message);
        var document = new HttpClient(new Zipped(1024 * 1024 + 1));
        using var small = new LumoAuthClient(new LumoAuthOptions { BaseUrl = Url, OrgId = "acme", ApiKey = "k", HttpClient = document });
        Assert.Null(await small.RequestJsonAsync("GET", "/x"));
        await Assert.ThrowsAsync<LumoAuthNetworkException>(() => LumoAuth.AAuth.AAuthVerifier.FetchIssuerJwksAsync(Url + "/orgs/acme/api/v1", document));
        var keys = await Assert.ThrowsAsync<LumoAuthTokenException>(() => LumoAuth.Tokens.IssuerKeySet.For(small).GetAsync());
        Assert.Equal(LumoAuthTokenException.Reasons.KeysUnavailable, keys.Reason);
    }

    [Fact]
    public async Task ANetworkErrorNamesTheServerAndNotThePath()
    {
        using var lumo = new LumoAuthClient(new LumoAuthOptions { BaseUrl = "http://127.0.0.1:1", OrgId = "acme", ApiKey = "k" });
        var e = await Assert.ThrowsAsync<LumoAuthNetworkException>(() => lumo.Approvals.StatusAsync("approval-SECRET"));
        Assert.DoesNotContain("SECRET", e.ToString());
        Assert.Contains("127.0.0.1:1", e.Message);
    }

    // ── The HTTP client for the generated API client ──────────────────

    [Fact]
    public async Task TheHttpClientForTheGeneratedClientStaysAtLumoAuth()
    {
        using var other = new LoopbackServer(_ => "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        using var own = new LoopbackServer(_ => $"HTTP/1.1 302 Found\r\nLocation: {other.Url}/x\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        using var lumo = new LumoAuthClient(new LumoAuthOptions { BaseUrl = own.Url, OrgId = "acme", ApiKey = "k" });
        var http = (await lumo.ApiClientConfigAsync()).HttpClient;
        await Assert.ThrowsAsync<LumoAuthValidationException>(() => http.GetAsync(other.Url + "/x"));
        Assert.Equal(HttpStatusCode.Found, (await http.GetAsync(own.Url + "/x")).StatusCode);
        Assert.Equal(0, other.Requests);
        Assert.Equal(1, own.Requests);
    }

    /// <summary>Answers every request with a number of spaces, sent as gzip and decompressed while it is read.</summary>
    private sealed class Zipped : HttpMessageHandler
    {
        private readonly byte[] _body;

        public Zipped(int size)
        {
            using var output = new MemoryStream();
            using (var gzip = new GZipStream(output, CompressionLevel.Fastest))
            {
                gzip.Write(Encoding.ASCII.GetBytes(new string(' ', size)));
            }
            _body = output.ToArray();
        }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
            => Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                RequestMessage = request,
                Content = new StreamContent(new GZipStream(new MemoryStream(_body), CompressionMode.Decompress)),
            });
    }
}

/// <summary>For tests that set a <c>LUMOAUTH_*</c> variable: they do not run next to a test that reads one.</summary>
[CollectionDefinition(Name, DisableParallelization = true)]
public class EnvironmentCollection
{
    public const string Name = "Environment variables";
}

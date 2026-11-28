using System.Net;
using System.Text;
using LumoAuth.Errors;
using LumoAuth.Jose;
using LumoAuth.Mcp;
using LumoAuth.Models;
using LumoAuth.Tests.Support;
using Xunit;

namespace LumoAuth.Tests;

public class McpAuthHandlerTests
{
    private const string Resource = "https://mcp.example.com/mcp";
    private const string Metadata = "https://mcp.example.com/.well-known/oauth-protected-resource/mcp";

    /// <summary>The MCP server: answers from a function, records each request with its headers and body.</summary>
    private sealed class McpServer : HttpMessageHandler
    {
        public List<(HttpMethod Method, Uri Url, string? Authorization, string? Dpop, string Body)> Seen { get; } = new();

        public Func<HttpRequestMessage, int, HttpResponseMessage> Answer { get; set; } = (_, _) => Ok();

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var body = request.Content is null ? "" : await request.Content.ReadAsStringAsync(cancellationToken);
            Seen.Add((request.Method, request.RequestUri!, request.Headers.Authorization?.ToString(),
                request.Headers.TryGetValues("DPoP", out var d) ? d.Single() : null, body));
            return Answer(request, Seen.Count);
        }

        public static HttpResponseMessage Ok() => new(HttpStatusCode.OK) { Content = new StringContent("{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}", Encoding.UTF8, "application/json") };

        public static HttpResponseMessage Unauthorized(string challenge, string? nonce = null)
        {
            var response = new HttpResponseMessage(HttpStatusCode.Unauthorized);
            response.Headers.TryAddWithoutValidation("WWW-Authenticate", challenge);
            if (nonce is not null)
            {
                response.Headers.TryAddWithoutValidation("DPoP-Nonce", nonce);
            }
            return response;
        }

        public static HttpResponseMessage Json(string json) => new(HttpStatusCode.OK) { Content = new StringContent(json, Encoding.UTF8, "application/json") };
    }

    private sealed class Tokens
    {
        public int Calls;
        public string Type = "Bearer";
        public int ExpiresIn = 300;

        public Task<McpToken> Get(string resource, CancellationToken _)
        {
            Calls++;
            Assert.Equal(Resource, resource);
            return Task.FromResult(new McpToken("mcp-token-" + Calls, Type, ExpiresIn, "invoices:read"));
        }
    }

    private static HttpRequestMessage Rpc() => new(HttpMethod.Post, Resource) { Content = new StringContent("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}", Encoding.UTF8, "application/json") };

    [Fact]
    public async Task EveryRequestCarriesTheMcpTokenWhichIsRenewedBeforeItExpires()
    {
        var time = new ManualTimeProvider();
        var tokens = new Tokens();
        var server = new McpServer();
        using var http = new HttpClient(new McpAuthHandler(tokens.Get, Resource, options: new McpAuthHandlerOptions { TimeProvider = time }) { InnerHandler = server });
        (await http.SendAsync(Rpc())).EnsureSuccessStatusCode();
        (await http.SendAsync(Rpc())).EnsureSuccessStatusCode();
        Assert.Equal(1, tokens.Calls);
        Assert.All(server.Seen, s => Assert.Equal("Bearer mcp-token-1", s.Authorization));
        Assert.All(server.Seen, s => Assert.Null(s.Dpop));
        time.Advance(TimeSpan.FromSeconds(241));
        (await http.SendAsync(Rpc())).EnsureSuccessStatusCode();
        Assert.Equal(2, tokens.Calls);
        Assert.Equal("Bearer mcp-token-2", server.Seen[^1].Authorization);
    }

    [Fact]
    public async Task ADpopBoundTokenGoesWithAProofAndANonceIsRetriedOnce()
    {
        using var dpop = DpopProofSigner.Generate();
        var tokens = new Tokens { Type = "DPoP" };
        var server = new McpServer { Answer = (_, n) => n == 1 ? McpServer.Unauthorized("DPoP error=\"use_dpop_nonce\"", "mcp-nonce") : McpServer.Ok() };
        using var http = new HttpClient(new McpAuthHandler(tokens.Get, Resource, dpop) { InnerHandler = server });
        var response = await http.SendAsync(Rpc());
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(2, server.Seen.Count);
        Assert.All(server.Seen, s => Assert.Equal("DPoP mcp-token-1", s.Authorization));
        var first = Jwt.Claims(server.Seen[0].Dpop!);
        var second = Jwt.Claims(server.Seen[1].Dpop!);
        Assert.Equal(DpopProofSigner.AccessTokenHash("mcp-token-1"), first.GetProperty("ath").GetString());
        Assert.Equal(Resource, first.GetProperty("htu").GetString());
        Assert.False(first.TryGetProperty("nonce", out _));
        Assert.Equal("mcp-nonce", second.GetProperty("nonce").GetString());
        Assert.NotEqual(first.GetProperty("jti").GetString(), second.GetProperty("jti").GetString());
        Assert.Equal(server.Seen[0].Body, server.Seen[1].Body);
        Assert.Equal(1, tokens.Calls);
    }

    [Fact]
    public async Task A401WithTheMetadataOfThisResourceGetsANewTokenOnce()
    {
        var tokens = new Tokens();
        var server = new McpServer
        {
            Answer = (request, n) => request.RequestUri!.ToString() == Metadata
                ? McpServer.Json("{\"resource\":\"" + Resource + "\",\"authorization_servers\":[\"https://lumo.test/orgs/acme/api/v1\"]}")
                : request.Headers.Authorization!.Parameter == "mcp-token-1"
                    ? McpServer.Unauthorized($"Bearer error=\"invalid_token\", resource_metadata=\"{Metadata}\"")
                    : McpServer.Ok(),
        };
        var handler = new McpAuthHandler(tokens.Get, Resource) { InnerHandler = server };
        using var http = new HttpClient(handler);
        Assert.Equal(HttpStatusCode.OK, (await http.SendAsync(Rpc())).StatusCode);
        Assert.Equal(2, tokens.Calls);
        Assert.Equal(new[] { Resource, Metadata, Resource }, server.Seen.Select(s => s.Url.ToString()));
        Assert.Null(server.Seen[1].Authorization);   // the metadata request carries no token
        Assert.Equal(Resource, handler.ResourceMetadata!.Value.GetProperty("resource").GetString());
    }

    [Fact]
    public async Task MetadataThatNamesAnotherResourceOrAnotherOriginStopsTheRetry()
    {
        var tokens = new Tokens();
        var server = new McpServer
        {
            Answer = (request, _) => request.RequestUri!.ToString() == Metadata
                ? McpServer.Json("{\"resource\":\"https://bank.example.com/mcp\"}")
                : McpServer.Unauthorized($"Bearer resource_metadata=\"{Metadata}\""),
        };
        using var http = new HttpClient(new McpAuthHandler(tokens.Get, Resource) { InnerHandler = server });
        Assert.Equal(HttpStatusCode.Unauthorized, (await http.SendAsync(Rpc())).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await http.SendAsync(Rpc())).StatusCode);
        // One token only (no token for the other resource), and the metadata was read once.
        Assert.Equal(1, tokens.Calls);
        Assert.Single(server.Seen, s => s.Url.ToString() == Metadata);

        var elsewhere = new McpServer { Answer = (_, _) => McpServer.Unauthorized("Bearer resource_metadata=\"https://attacker.example/.well-known/oauth-protected-resource\"") };
        var tokens2 = new Tokens();
        using var http2 = new HttpClient(new McpAuthHandler(tokens2.Get, Resource) { InnerHandler = elsewhere });
        Assert.Equal(HttpStatusCode.Unauthorized, (await http2.SendAsync(Rpc())).StatusCode);
        Assert.DoesNotContain(elsewhere.Seen, s => s.Url.Host == "attacker.example");
        Assert.Equal(1, tokens2.Calls);
    }

    [Fact]
    public async Task TheAgentConstructorUsesTheAgentsMcpExchangeAndDpopSigner()
    {
        var lumo = new FakeServer();
        lumo.Queue("/orgs/acme/api/v1/oauth/token",
            FakeServer.Reply.Json(new { access_token = "agent-token", token_type = "Bearer", expires_in = 3600 }),
            FakeServer.Reply.Json(new { access_token = "exchanged-mcp-token", token_type = "Bearer", expires_in = 300 }));
        using var agent = lumo.NewAgent();
        var server = new McpServer();
        var handler = new McpAuthHandler(agent, Resource) { InnerHandler = server };
        using var http = new HttpClient(handler);
        (await http.SendAsync(Rpc())).EnsureSuccessStatusCode();
        Assert.Equal("Bearer exchanged-mcp-token", server.Seen.Single().Authorization);
        var exchange = lumo.Requests.Last(r => r.Path.EndsWith("/oauth/token", StringComparison.Ordinal)).Form();
        Assert.Equal("urn:ietf:params:oauth:grant-type:token-exchange", exchange["grant_type"]);
        Assert.Equal(Resource, exchange["resource"]);
        Assert.Equal("agent-token", exchange["subject_token"]);
        Assert.DoesNotContain("token", handler.ToString().Replace("McpAuthHandler", "", StringComparison.Ordinal), StringComparison.OrdinalIgnoreCase);
        Assert.Throws<LumoAuthConfigException>(() => new McpAuthHandler(agent, "not a url"));
    }
}

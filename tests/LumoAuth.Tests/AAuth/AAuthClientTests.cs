using System.Text;
using LumoAuth.AAuth;
using LumoAuth.Errors;
using LumoAuth.Tests.Support;
using Xunit;
using static LumoAuth.Tests.Support.FakeServer;

namespace LumoAuth.Tests.AAuth;

public class AAuthClientTests
{
    private readonly FakeServer _server = new();
    private readonly Keypair _key = AAuthKeys.GenerateKeypair("agent-key");

    private AAuthClient Client(string? orgId = "acme") => new(new AAuthClientOptions
    {
        AgentIdentifier = "https://agent.example.com",
        PrivateKeyPem = _key.PrivateKeyPem,
        BaseUrl = Url,
        OrgId = orgId,
        Kid = "agent-key",
        HttpClient = _server.Client,
    });

    [Fact]
    public async Task RequestAuthTokenSignsTheExactBytesSent()
    {
        _server.On("/orgs/acme/api/v1/aauth/agent/token", Reply.Json(new { auth_token = "auth.jwt", expires_in = 300, token_type = "auth+jwt", refresh_token = "r" }));
        using var client = Client();
        var result = await client.RequestAuthTokenAsync("resource.jwt", "read write", "agent.jwt");
        Assert.False(result.AuthorizationRequired);
        Assert.Equal("auth.jwt", result.AuthToken);
        Assert.Equal("r", result.RefreshToken);
        var request = _server.Only;
        Assert.Equal("agent_token=agent.jwt", request.Header("Agent-Auth"));
        Assert.Null(request.Header("Authorization"));
        Assert.Equal(AAuthSigner.ContentDigestSha256(Encoding.UTF8.GetBytes(request.Body)), request.Header("Content-Digest"));
        Assert.Equal("auth", request.Json().GetProperty("request_type").GetString());
        Assert.Equal("read write", request.Json().GetProperty("scope").GetString());
        Assert.StartsWith("sig1=(\"@method\" \"@authority\" \"@path\" \"signature-key\" \"content-digest\" \"content-type\" \"authorization\");created=", request.Header("Signature-Input"));
        // The signature verifies with the agent's public key over the received request.
        var claims = new AAuthClaims { Confirmation = _key.Jwk };
        claims.VerifyProofOfPossession(new IncomingRequest("POST", new Uri(Url + "/orgs/acme/api/v1/aauth/agent/token"), request.Headers, Encoding.UTF8.GetBytes(request.Body)));
        Assert.Equal(Url + "/orgs/acme/api/v1", client.Issuer);
        Assert.Equal("agent-key", client.PublicJwk.Kid);
        Assert.Equal(_key.Jwk.Thumbprint(), client.PublicJwkThumbprint);
    }

    [Fact]
    public async Task ConsentIsSignalledThrough401OrA200WithARequestToken()
    {
        _server.On("/orgs/acme/api/v1/aauth/agent/token", Reply.Json(401, new { error = "authorization_required", request_token = "rt1", authorization_uri = "https://lumo/consent?request_token=rt1", expires_in = 600 }));
        using var client = Client();
        var consent = await client.RequestAuthTokenAsync("resource.jwt", null, "agent.jwt");
        Assert.True(consent.AuthorizationRequired);
        Assert.Equal("rt1", consent.RequestToken);
        Assert.Equal("https://lumo/consent?request_token=rt1", consent.AuthorizationUri);
        Assert.Equal(600, consent.ExpiresIn);
        _server.On("/orgs/acme/api/v1/aauth/agent/token", Reply.Json(new { request_token = "rt2", auth_url = "https://lumo/consent?request_token=rt2" }));
        var consent2 = await client.RequestAuthTokenAsync("resource.jwt", null, "agent.jwt", "https://agent.example.com/cb");
        Assert.True(consent2.AuthorizationRequired);
        Assert.Equal("https://agent.example.com/cb", _server.Last.Json().GetProperty("redirect_uri").GetString());
        Assert.Equal(Url + "/orgs/acme/api/v1/aauth/agent/auth?request_token=rt2", client.ConsentUrl("rt2"));
        _server.On("/orgs/acme/api/v1/aauth/agent/token", Reply.Json(401, new { error = "invalid_agent" }));
        await Assert.ThrowsAsync<LumoAuthAuthenticationException>(() => client.RequestAuthTokenAsync("resource.jwt", null, "agent.jwt"));
    }

    [Fact]
    public async Task OtherFlowsAndValidation()
    {
        _server.On("/orgs/acme/api/v1/aauth/agent/token", Reply.Json(new { auth_token = "t", request_type = "code" }));
        _server.On("/orgs/acme/api/v1/aauth/token/revoke", Reply.Empty(200));
        using var client = Client();
        Assert.Equal("code", (await client.ExchangeCodeAsync("c", "https://agent.example.com/cb", "agent.jwt")).RequestType);
        await client.ExchangeTokenAsync("up", "res", "agent.jwt");
        Assert.Equal("exchange", _server.Last.Json().GetProperty("request_type").GetString());
        await client.RefreshAsync("r", "res", "read", "agent.jwt");
        Assert.Equal("refresh", _server.Last.Json().GetProperty("request_type").GetString());
        await client.RevokeAsync("jti", null, "agent.jwt");
        Assert.Equal("auth_token", _server.Last.Json().GetProperty("token_type").GetString());
        await Assert.ThrowsAsync<LumoAuthValidationException>(() => client.RequestAuthTokenAsync("resource.jwt", null, ""));
        await Assert.ThrowsAsync<LumoAuthValidationException>(() => client.RefreshAsync("r", "", null, "agent.jwt"));
        await Assert.ThrowsAsync<LumoAuthValidationException>(() => client.ExchangeCodeAsync("c", "", "agent.jwt"));
        using var noOrg = Client(null);
        await Assert.ThrowsAsync<LumoAuthConfigException>(() => noOrg.RequestAuthTokenAsync("resource.jwt", null, "agent.jwt"));
        Assert.Throws<LumoAuthConfigException>(() => new AAuthClient(new AAuthClientOptions { AgentIdentifier = "x" }));
    }

    [Fact]
    public async Task SignedRequestCarriesBearerAndSignatureOverIt()
    {
        _server.On("/v1/items", Reply.Json(201, new { id = 1 }));
        using var client = Client();
        using var response = await client.SignedRequestAsync("POST", Url + "/v1/items", "auth.jwt", new { name = "x" });
        Assert.Equal(201, (int)response.StatusCode);
        var request = _server.Only;
        Assert.Equal("Bearer auth.jwt", request.Header("Authorization"));
        Assert.Null(request.Header("Agent-Auth"));
        var claims = new AAuthClaims { Confirmation = _key.Jwk };
        claims.VerifyProofOfPossession(new IncomingRequest("POST", new Uri(Url + "/v1/items"), request.Headers, Encoding.UTF8.GetBytes(request.Body)));
    }

    [Fact]
    public async Task Discovery()
    {
        _server.On("/orgs/acme/api/v1/.well-known/aauth-issuer", Reply.Json(new { issuer = Url + "/orgs/acme/api/v1", jwks_uri = "j", agent_signing_algs_supported = new[] { "EdDSA" } }));
        _server.On("/orgs/acme/api/v1/.well-known/aauth-agent", Reply.Json(new { agent = "https://agent.example.com", jwks_uri = "j" }));
        _server.On("/.well-known/aauth-resource", Reply.Json(new[] { new { resource = "https://api.example.com", supported_scopes = new[] { "read" } } }));
        _server.On("/orgs/acme/api/v1/aauth/jwks.json", Reply.Json(_key.Jwks));
        using var client = Client();
        Assert.Equal(new[] { "EdDSA" }, (await client.DiscoverIssuerAsync()).AgentSigningAlgsSupported);
        Assert.Single(await client.DiscoverAgentsAsync());
        Assert.Equal(new[] { "read" }, (await client.DiscoverResourceAsync(Url + "/"))[0].SupportedScopes);
        Assert.Equal("agent-key", (await client.JwksAsync()).Keys[0].Kid);
        Assert.All(_server.Requests, r => Assert.Null(r.Header("Authorization")));
    }
}

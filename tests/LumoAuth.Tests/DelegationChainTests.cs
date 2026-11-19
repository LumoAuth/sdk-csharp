using System.Text;
using LumoAuth.Errors;
using LumoAuth.Internal;
using LumoAuth.Resources;
using LumoAuth.Tests.Support;
using Xunit;
using static LumoAuth.Tests.Support.FakeServer;

namespace LumoAuth.Tests;

public class DelegationChainTests
{
    private readonly FakeServer _server = new();

    private static string Jwt(object claims)
    {
        var payload = Base64Url.Encode(Json.Encode(claims));
        return "eyJhbGciOiJub25lIn0." + payload + ".sig";
    }

    [Fact]
    public async Task ConsentExchangeRequestAndRevoke()
    {
        _server.On("/orgs/acme/api/v1/oauth/token", request => request.Form()["grant_type"] switch
        {
            "client_credentials" => Reply.Json(new { access_token = "agent-token", expires_in = 3600 }),
            "authorization_code" => Reply.Json(new { access_token = "user-token", refresh_token = "user-refresh", expires_in = 3600, scope = "documents:read" }),
            _ => Reply.Json(new { access_token = "delegated-token", expires_in = 300 }),
        });
        _server.On("/orgs/acme/api/v1/oauth/revoke", Reply.Empty(200));
        _server.On("/orgs/acme/api/v1/documents", Reply.Json(new { items = new[] { 1, 2 } }));
        var chain = new DelegationChain(_server.NewAgent(), "https://agent.example.com/callback");

        var url = chain.ConsentUrl("s1", new[] { "documents:read" });
        Assert.Contains("prompt=consent", url);
        Assert.Contains("access_type=offline", url);
        Assert.Contains("state=session%3As1", url);
        Assert.Contains("client_id=agent-client", url);

        await chain.HandleConsentCallbackAsync("s1", "code-123");
        var form = _server.Last.Form();
        Assert.Equal("code-123", form["code"]);
        Assert.Equal("agent-secret", form["client_secret"]);
        Assert.Equal(new[] { "s1" }, chain.ActiveSessions);
        Assert.False(chain.HasDelegation("s1"));

        var docs = await chain.RequestJsonAsync("s1", "GET", "/orgs/acme/api/v1/documents");
        Assert.Equal(2, docs!.Value.GetProperty("items").GetArrayLength());
        Assert.Equal("Bearer delegated-token", _server.Last.Header("Authorization"));
        var exchange = _server.Requests.Single(r => r.Path.EndsWith("/oauth/token", StringComparison.Ordinal) && r.Form()["grant_type"] == AuthResource.GrantTypeTokenExchange).Form();
        Assert.Equal("user-token", exchange["subject_token"]);
        Assert.Equal("agent-token", exchange["actor_token"]);
        Assert.True(chain.HasDelegation("s1"));

        var child = await chain.DelegateToSubAgentAsync("s1", "sub-agent-token", new[] { "documents:read" });
        Assert.Equal("delegated-token", child);
        Assert.Equal("sub-agent-token", _server.Last.Form()["actor_token"]);

        await chain.RevokeAsync("s1");
        Assert.Equal("/orgs/acme/api/v1/oauth/revoke", _server.Last.Path);
        Assert.Equal("user-refresh", _server.Last.Form()["token"]);
        Assert.Empty(chain.ActiveSessions);
        await Assert.ThrowsAsync<LumoAuthConfigException>(() => chain.ExchangeAsync("s1"));
    }

    [Fact]
    public void ConsentUrlDefaultsToDocumentsRead()
    {
        var chain = new DelegationChain(_server.NewAgent(), "https://agent.example.com/callback");
        Assert.Contains("scope=documents%3Aread", chain.ConsentUrl("s1"));
        Assert.Equal(new[] { "documents:read" }, LumoAuth.Models.ConsentUrlRequest.DefaultScopes);
    }

    [Fact]
    public async Task SetUserTokenAndDepthErrors()
    {
        _server.On("/orgs/acme/api/v1/oauth/token", request => request.Form()["grant_type"] == "client_credentials"
            ? Reply.Json(new { access_token = "agent-token", expires_in = 3600 })
            : Reply.Json(400, new { error = "delegation_depth_exceeded", max_depth = 3 }));
        var chain = new DelegationChain(_server.NewAgent());
        Assert.Throws<LumoAuthConfigException>(() => chain.ConsentUrl("s1"));
        chain.SetUserToken("s1", "held-token");
        var e = await Assert.ThrowsAsync<LumoAuthValidationException>(() => chain.ExchangeAsync("s1"));
        Assert.Contains("maximum depth: 3", e.Message);
        Assert.Throws<LumoAuthValidationException>(() => chain.SetUserToken("", "x"));
    }

    [Fact]
    public void ActorChainAndSubjectAreDecodedWithoutVerification()
    {
        var token = Jwt(new { sub = "user:ada", act = new { sub = "agent:assistant", act = new { sub = "agent:summariser" } } });
        Assert.Equal(new[] { "agent:assistant", "agent:summariser" }, DelegationChain.ActorChain(token));
        Assert.Equal("user:ada", DelegationResource.TokenSubject(token));
        Assert.Throws<LumoAuthValidationException>(() => DelegationResource.DecodeJwtPayload("not-a-jwt"));
    }
}

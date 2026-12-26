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

    private static Dictionary<string, string> Query(string url)
        => new Uri(url).Query.TrimStart('?').Split('&', StringSplitOptions.RemoveEmptyEntries)
            .Select(pair => pair.Split('=', 2))
            .ToDictionary(kv => Uri.UnescapeDataString(kv[0].Replace('+', ' ')), kv => Uri.UnescapeDataString(kv[1].Replace('+', ' ')));

    [Fact]
    public async Task TheConsentFlowRunsThroughTheApplication()
    {
        _server.On("/orgs/acme/api/v1/oauth/token", request => request.Form()["grant_type"] switch
        {
            "client_credentials" => Reply.Json(new { access_token = "agent-token", expires_in = 3600 }),
            "authorization_code" => Reply.Json(new { access_token = "user-token", refresh_token = "user-refresh", expires_in = 3600, scope = "openid documents:read offline_access" }),
            _ => Reply.Json(new { access_token = "delegated-token", expires_in = 300 }),
        });
        _server.On("/orgs/acme/api/v1/oauth/revoke", Reply.Empty(200));
        _server.On("/orgs/acme/api/v1/documents", Reply.Json(new { items = new[] { 1, 2 } }));
        var chain = new DelegationChain(_server.NewAgent(), new LumoAuth.Models.ConsentApplication("app-client", "https://app.example.com/cb", "app-secret"));

        var url = chain.ConsentUrl("s1", new[] { "documents:read" });
        var query = Query(url);
        Assert.StartsWith(Url + "/orgs/acme/api/v1/oauth/authorize?", url);
        // The application's client ID and redirect URI, never the agent's ID.
        Assert.Equal("app-client", query["client_id"]);
        Assert.Equal("https://app.example.com/cb", query["redirect_uri"]);
        Assert.Equal("openid documents:read offline_access", query["scope"]);
        Assert.Equal("S256", query["code_challenge_method"]);
        Assert.Equal("consent", query["prompt"]);
        Assert.False(query.ContainsKey("access_type"));
        Assert.True(query["state"].Length >= 20 && !query["state"].Contains("s1", StringComparison.Ordinal));

        await Assert.ThrowsAsync<LumoAuthValidationException>(() => chain.HandleConsentCallbackAsync("s1", "code-123", "wrong-state"));
        await chain.HandleConsentCallbackAsync("s1", "code-123", query["state"]);
        // The application redeems the code with the PKCE verifier of the URL; the agent's credentials play no part.
        var form = _server.Last.Form();
        Assert.Equal("authorization_code", form["grant_type"]);
        Assert.Equal("app-client", form["client_id"]);
        Assert.Equal("app-secret", form["client_secret"]);
        Assert.Equal("https://app.example.com/cb", form["redirect_uri"]);
        Assert.Equal(query["code_challenge"], LumoAuth.Web.Pkce.Challenge(form["code_verifier"]));
        Assert.DoesNotContain("agent-client", form.Values);
        Assert.DoesNotContain("agent-secret", form.Values);
        await Assert.ThrowsAsync<LumoAuthValidationException>(() => chain.HandleConsentCallbackAsync("s1", "code-again", query["state"]));
        Assert.Equal(new[] { "s1" }, chain.ActiveSessions);

        var docs = await chain.RequestJsonAsync("s1", "GET", "/orgs/acme/api/v1/documents");
        Assert.Equal(2, docs!.Value.GetProperty("items").GetArrayLength());
        var exchange = _server.Requests.Single(r => r.Path.EndsWith("/oauth/token", StringComparison.Ordinal) && r.Form()["grant_type"] == AuthResource.GrantTypeTokenExchange).Form();
        Assert.Equal("user-token", exchange["subject_token"]);
        Assert.Equal("agent-token", exchange["actor_token"]);
        Assert.Equal("delegated-token", await chain.DelegateToSubAgentAsync("s1", "sub-agent-token", new[] { "documents:read" }));

        // Revocation as the application ends the grant at LumoAuth.
        Assert.True(chain.RevokesAtServer("s1"));
        await chain.RevokeAsync("s1");
        Assert.Equal("/orgs/acme/api/v1/oauth/revoke", _server.Last.Path);
        form = _server.Last.Form();
        Assert.Equal("user-refresh", form["token"]);
        Assert.Equal("refresh_token", form["token_type_hint"]);
        Assert.Equal("app-client", form["client_id"]);
        Assert.Equal("app-secret", form["client_secret"]);
        Assert.Empty(chain.ActiveSessions);
        await Assert.ThrowsAsync<LumoAuthConfigException>(() => chain.ExchangeAsync("s1"));

        // A public application without offline_access: no secret, scope openid only.
        var publicApp = new DelegationChain(_server.NewAgent(), new LumoAuth.Models.ConsentApplication("spa", "https://spa.example.com/cb") { OfflineAccess = false });
        Assert.Equal("openid", Query(publicApp.ConsentUrl("p1"))["scope"]);
        await publicApp.HandleConsentCallbackAsync("p1", "code-2");
        Assert.Equal("spa", _server.Last.Form()["client_id"]);
        Assert.False(_server.Last.Form().ContainsKey("client_secret"));
    }

    [Fact]
    public async Task TheEarlierConstructorCannotStartAConsentAndRevokeOnlyForgets()
    {
#pragma warning disable CS0618 // the obsolete constructor is what this test is about
        var old = new DelegationChain(_server.NewAgent(), "https://agent.example.com/callback");
#pragma warning restore CS0618
        var e = Assert.Throws<LumoAuthConfigException>(() => old.ConsentUrl("s1", new[] { "documents:read" }));
        Assert.Contains("application", e.Message);
        await Assert.ThrowsAsync<LumoAuthConfigException>(() => old.HandleConsentCallbackAsync("s1", "code"));
        old.SetUserToken("s1", "user-token");
        Assert.False(old.RevokesAtServer("s1"));
        await old.RevokeAsync("s1");
        Assert.Empty(_server.Requests);
        Assert.Empty(old.ActiveSessions);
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
    public async Task ExchangesCanBeBoundToAnApi()
    {
        _server.On("/orgs/acme/api/v1/oauth/token", request =>
        {
            var form = request.Form();
            return form["grant_type"] == "client_credentials"
                ? Reply.Json(new { access_token = "AGENT", expires_in = 3600 })
                : Reply.Json(new { access_token = $"T-{(form.TryGetValue("resource", out var r) ? r : "agent")}-{form["actor_token"]}", expires_in = 600 });
        });
        var chain = new DelegationChain(_server.NewAgent());
        chain.SetUserToken("s7", "USER");
        Assert.Equal("T-https://orders.example.com-AGENT", await chain.ExchangeForResourceAsync("s7", "https://orders.example.com", new[] { "orders:read" }));
        var form = _server.Last.Form();
        Assert.Equal("USER", form["subject_token"]);
        Assert.Equal("https://orders.example.com", form["resource"]);
        Assert.Equal("orders:read", form["scope"]);
        // The session's token for this agent is not replaced by the token for the API.
        Assert.Equal("T-agent-AGENT", await chain.DelegatedTokenAsync("s7"));
        Assert.Equal("T-https://search.example.com-SUB", await chain.DelegateToSubAgentForResourceAsync("s7", "SUB", "https://search.example.com"));
        form = _server.Last.Form();
        Assert.Equal("T-agent-AGENT", form["subject_token"]);
        Assert.Equal("SUB", form["actor_token"]);
        await Assert.ThrowsAsync<LumoAuthValidationException>(() => chain.ExchangeForResourceAsync("s7", " "));
        await Assert.ThrowsAsync<LumoAuthValidationException>(() => chain.DelegateToSubAgentForResourceAsync("s7", "SUB", ""));
    }

    [Fact]
    public async Task TheServersDepthAnswerIsRecognisedAndTheLimitIsFive()
    {
        Assert.Equal(5, LumoAuth.Resources.DelegationResource.MaxDelegationDepth);
        // OAuthGrantService::assertActDepthWithinLimit() answers this for a sixth actor.
        var answer = new { error = "invalid_request", error_description = "Delegation chain too deep: act nesting depth 6 exceeds the maximum of 5" };
        _server.On("/orgs/acme/api/v1/oauth/token", request => request.Form()["grant_type"] == "client_credentials"
            ? Reply.Json(new { access_token = "agent-token", expires_in = 3600 })
            : Reply.Json(400, answer));
        var chain = new DelegationChain(_server.NewAgent());
        chain.SetUserToken("s6", "held-token");
        var e = await Assert.ThrowsAsync<LumoAuthValidationException>(() => chain.ExchangeAsync("s6"));
        Assert.Contains("maximum depth: 5", e.Message);
        Assert.IsAssignableFrom<LumoAuthApiException>(e.InnerException);
        var nested = await Assert.ThrowsAsync<LumoAuthValidationException>(() => chain.DelegateToSubAgentAsync("s6", "sub-token"));
        Assert.Contains("maximum depth: 5", nested.Message);

        // Another invalid_request stays an API error.
        _server.On("/orgs/acme/api/v1/oauth/token", request => request.Form()["grant_type"] == "client_credentials"
            ? Reply.Json(new { access_token = "agent-token", expires_in = 3600 })
            : Reply.Json(400, new { error = "invalid_request", error_description = "subject_token is required" }));
        var other = await Assert.ThrowsAsync<LumoAuthApiException>(() => chain.ExchangeAsync("s6"));
        Assert.Contains("subject_token is required", other.Message);
    }

    [Fact]
    public void ActorChainAndSubjectAreDecodedWithoutVerification()
    {
        var token = Jwt(new { sub = "user:ada", act = new { sub = "agent:assistant", act = new { sub = "agent:summariser" } } });
        Assert.Equal(new[] { "agent:assistant", "agent:summariser" }, DelegationChain.ActorChain(token));
        Assert.Equal("user:ada", DelegationResource.TokenSubject(token));
        Assert.Throws<LumoAuthValidationException>(() => DelegationResource.DecodeJwtPayload("not-a-jwt"));
    }

    /// <summary>A chain whose next exchange waits, so that something else can happen while it is under way.</summary>
    private (DelegationChain Chain, TaskCompletionSource Started, TaskCompletionSource Go) Held(int expiresIn = 600)
    {
        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var go = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        _server.On("/orgs/acme/api/v1/oauth/token", request =>
        {
            var form = request.Form();
            if (form["grant_type"] == "client_credentials")
            {
                return Reply.Json(new { access_token = "agent-token", expires_in = 3600 });
            }
            started.TrySetResult();
            go.Task.Wait(TimeSpan.FromSeconds(10));
            return Reply.Json(new { access_token = "for-" + form["subject_token"], expires_in = expiresIn });
        });
        return (new DelegationChain(_server.NewAgent()), started, go);
    }

    [Fact]
    public async Task AnExchangeThatIsUnderWayAddsNothingAfterARevocation()
    {
        var (chain, started, go) = Held();
        chain.SetUserToken("s1", "ada");
        var exchange = Task.Run(() => chain.DelegatedTokenAsync("s1"));
        await started.Task;
        await chain.RevokeAsync("s1");
        go.SetResult();
        await Assert.ThrowsAsync<LumoAuthConfigException>(() => exchange);
        Assert.False(chain.HasDelegation("s1"));
    }

    [Fact]
    public async Task AnExchangeThatIsUnderWayDoesNotOutliveTheUserToken()
    {
        var (chain, started, go) = Held();
        chain.SetUserToken("s1", "ada");
        var exchange = Task.Run(() => chain.DelegatedTokenAsync("s1"));
        await started.Task;
        chain.SetUserToken("s1", "grace");
        go.SetResult();
        Assert.Equal("for-grace", await exchange);
        Assert.Equal("for-grace", await chain.DelegatedTokenAsync("s1"));
    }

    [Fact]
    public async Task ADelegatedTokenIsRenewedWithItsScopesBeforeItExpires()
    {
        var (chain, _, go) = Held(expiresIn: 1);
        go.SetResult();
        chain.SetUserToken("s1", "ada");
        await chain.ExchangeAsync("s1", new[] { "documents:read" });
        await Task.Delay(700);
        Assert.False(chain.HasDelegation("s1"));
        var before = _server.Requests.Count;
        await chain.DelegatedTokenAsync("s1");
        Assert.Equal(before + 1, _server.Requests.Count);
        Assert.Equal("documents:read", _server.Last.Form()["scope"]);
    }

    [Fact]
    public async Task ARevocationDuringTheConsentDropsTheNewGrant()
    {
        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var go = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        _server.On("/orgs/acme/api/v1/oauth/token", _ =>
        {
            started.TrySetResult();
            go.Task.Wait(TimeSpan.FromSeconds(10));
            return Reply.Json(new { access_token = "user-token", refresh_token = "user-refresh", expires_in = 3600 });
        });
        _server.On("/orgs/acme/api/v1/oauth/revoke", Reply.Empty(200));
        var chain = new DelegationChain(_server.NewAgent(), new LumoAuth.Models.ConsentApplication("app-client", "https://app.example.com/cb", "app-secret"));
        chain.ConsentUrl("s1");
        var consent = Task.Run(() => chain.HandleConsentCallbackAsync("s1", "code"));
        await started.Task;
        await chain.RevokeAsync("s1");
        go.SetResult();
        await Assert.ThrowsAsync<LumoAuthValidationException>(() => consent);
        Assert.Empty(chain.ActiveSessions);
        Assert.Equal("/orgs/acme/api/v1/oauth/revoke", _server.Last.Path);
        Assert.Equal("user-refresh", _server.Last.Form()["token"]);
    }
}

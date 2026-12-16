using LumoAuth.Errors;
using LumoAuth.Tests.Support;
using LumoAuth.Web;
using Xunit;
using static LumoAuth.Tests.Support.FakeServer;

namespace LumoAuth.Tests.Web;

public class AuthorizationCodeFlowTests
{
    private readonly FakeServer _server = new();

    private AuthorizationCodeFlow Flow() => new(_server.NewClient(), "web-client", "https://app.example.com/cb") { ClientSecret = "web-secret" };

    [Fact]
    public async Task StartAndCompleteRoundTrip()
    {
        _server.On("/orgs/acme/api/v1/oauth/token", Reply.Json(new { access_token = "at", refresh_token = "rt", expires_in = 3600 }));
        _server.On("/orgs/acme/api/v1/oauth/userinfo", Reply.Json(new { sub = "u1", email = "ada@acme.com" }));
        var flow = Flow();
        var login = flow.Start("/dashboard");
        Assert.Equal("/dashboard", login.ReturnTo);
        Assert.Contains("code_challenge=" + Pkce.Challenge(login.CodeVerifier), login.AuthorizationUrl);
        Assert.Contains("state=" + login.State, login.AuthorizationUrl);
        Assert.Contains("scope=openid%20profile%20email", login.AuthorizationUrl);

        var user = await flow.CompleteAsync(login, new Dictionary<string, string?> { ["code"] = "c1", ["state"] = login.State });
        Assert.Equal("ada@acme.com", user.User.Email);
        Assert.Equal("rt", user.Tokens.RefreshToken);
        Assert.False(user.Expired);
        var form = _server.Requests[0].Form();
        Assert.Equal(login.CodeVerifier, form["code_verifier"]);
        Assert.Equal("web-secret", form["client_secret"]);
        Assert.Equal("Bearer at", _server.Requests[1].Header("Authorization"));

        var asUser = flow.ClientFor(user);
        _server.On("/api/v1/authz/check", Reply.Json(new { allowed = true }));
        await asUser.Permissions.CheckAsync("x");
        Assert.Equal("Bearer at", _server.Last.Header("Authorization"));
    }

    [Fact]
    public async Task CallbackErrorsAndStateMismatch()
    {
        var flow = Flow();
        var login = flow.Start();
        Assert.Equal("/", login.ReturnTo);
        await Assert.ThrowsAsync<LumoAuthAuthenticationException>(() => flow.CompleteAsync(null, new Dictionary<string, string?>()));
        var denied = await Assert.ThrowsAsync<LumoAuthAuthenticationException>(() => flow.CompleteAsync(login, new Dictionary<string, string?> { ["error"] = "access_denied", ["error_description"] = "nope" }));
        Assert.Equal("access_denied: nope", denied.Message);
        Assert.Equal("access_denied", denied.Code);
        await Assert.ThrowsAsync<LumoAuthValidationException>(() => flow.CompleteAsync(login, new Dictionary<string, string?> { ["code"] = "c" }));
        var csrf = await Assert.ThrowsAsync<LumoAuthAuthenticationException>(() => flow.CompleteAsync(login, new Dictionary<string, string?> { ["code"] = "c", ["state"] = "other" }));
        Assert.Contains("state", csrf.Message);
        Assert.Empty(_server.Requests);
    }

    [Fact]
    public async Task RefreshKeepsTheOldRefreshTokenAndRevokeNeverThrows()
    {
        _server.On("/orgs/acme/api/v1/oauth/token", Reply.Json(new { access_token = "at2", expires_in = 60 }));
        _server.On("/orgs/acme/api/v1/oauth/revoke", Reply.Json(500, new { error = "boom" }));
        var flow = Flow();
        var session = new AuthorizationCodeFlow.SignedIn(new Models.UserInfo { Sub = "u" }, new Models.TokenResponse { AccessToken = "at", RefreshToken = "rt" }, DateTimeOffset.UtcNow.AddMinutes(-1));
        Assert.True(session.Expired);
        var refreshed = await flow.RefreshAsync(session);
        Assert.Equal("at2", refreshed!.Tokens.AccessToken);
        Assert.Equal("rt", refreshed.Tokens.RefreshToken);
        Assert.Null(await flow.RefreshAsync(session with { Tokens = new Models.TokenResponse { AccessToken = "at" } }));
        await flow.RevokeAsync(session);
        Assert.Equal("/orgs/acme/api/v1/oauth/revoke", _server.Last.Path);
    }

    [Theory]
    [InlineData("/dashboard", "/dashboard")]
    [InlineData("//evil.com", "/")]
    [InlineData("/\\evil.com", "/")]
    [InlineData("/\t/evil.com", "/")]
    [InlineData("/\n/evil.com", "/")]
    [InlineData("https://evil.com", "/")]
    [InlineData(null, "/")]
    public void SanitizesReturnTo(string? value, string expected)
    {
        Assert.Equal(expected, AuthorizationCodeFlow.SanitizeReturnTo(value, "/"));
    }

    [Fact]
    public void PkceChallengeIsRfc7636()
    {
        // RFC 7636 appendix B.
        Assert.Equal("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", Pkce.Challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"));
        var pair = Pkce.Generate();
        Assert.Equal(64, pair.Verifier.Length);
        Assert.Equal(Pkce.Challenge(pair.Verifier), pair.Challenge);
    }
}

using System.Text.Json;
using LumoAuth.Errors;
using LumoAuth.Internal;
using LumoAuth.Tests.Support;
using Xunit;
using static LumoAuth.Tests.Support.FakeServer;

namespace LumoAuth.Tests;

public class HttpTransportTests
{
    private readonly FakeServer _server = new();

    [Fact]
    public async Task ApiKeyGoesInXApiKeyAndNeverAuthorization()
    {
        _server.On("/api/v1/authz/permissions", Reply.Json(new { permissions = Array.Empty<object>() }));
        var lumo = _server.NewClient();
        await lumo.Permissions.ListAsync();
        var request = _server.Only;
        Assert.Equal("test-key", request.Header("X-API-Key"));
        Assert.Null(request.Header("Authorization"));
        Assert.Equal("application/json", request.Header("Accept"));
        Assert.StartsWith("lumoauth-dotnet/", request.Header("User-Agent"));
    }

    [Fact]
    public async Task BearerTokenWinsOverApiKey()
    {
        _server.On("/api/v1/authz/permissions", Reply.Json(new { permissions = Array.Empty<object>() }));
        var lumo = _server.NewClient(configure: o => o.AccessToken = "user-token");
        await lumo.Permissions.ListAsync();
        Assert.Equal("Bearer user-token", _server.Only.Header("Authorization"));
        Assert.Null(_server.Only.Header("X-API-Key"));
    }

    [Fact]
    public async Task TokenProviderIsCalledPerRequestAndEmptyFallsBackToApiKey()
    {
        _server.On("/api/v1/authz/permissions", Reply.Json(new { permissions = Array.Empty<object>() }));
        var calls = 0;
        var lumo = _server.NewClient(configure: o => o.TokenProvider = _ => new ValueTask<string?>(++calls == 1 ? "first" : null));
        await lumo.Permissions.ListAsync();
        await lumo.Permissions.ListAsync();
        Assert.Equal("Bearer first", _server.Requests[0].Header("Authorization"));
        Assert.Null(_server.Requests[1].Header("Authorization"));
        Assert.Equal("test-key", _server.Requests[1].Header("X-API-Key"));
    }

    [Fact]
    public void CredentialIsRequiredUnlessOptional()
    {
        var e = Assert.Throws<LumoAuthConfigException>(() => new LumoAuthClient(new LumoAuthOptions { BaseUrl = Url, HttpClient = _server.Client }));
        Assert.Contains("credential", e.Message);
        var lumo = new LumoAuthClient(new LumoAuthOptions { BaseUrl = Url, HttpClient = _server.Client, CredentialOptional = true });
        Assert.Equal(Url, lumo.BaseUrl);
        Assert.Null(lumo.OrgId);
    }

    [Fact]
    public async Task DefaultHeadersAndPerRequestHeadersAreSent()
    {
        _server.On("/x", Reply.Json(new { ok = true }));
        var lumo = _server.NewClient(configure: o => o.DefaultHeaders["X-Trace"] = "abc");
        await lumo.RequestJsonAsync("GET", "/x");
        Assert.Equal("abc", _server.Only.Header("X-Trace"));
    }

    [Theory]
    [InlineData(401, typeof(LumoAuthAuthenticationException), ErrorCodes.Authentication)]
    [InlineData(403, typeof(LumoAuthPermissionDeniedException), ErrorCodes.PermissionDenied)]
    [InlineData(404, typeof(LumoAuthNotFoundException), ErrorCodes.NotFound)]
    [InlineData(429, typeof(LumoAuthRateLimitException), ErrorCodes.RateLimited)]
    [InlineData(500, typeof(LumoAuthApiException), ErrorCodes.Api)]
    public async Task StatusesMapToTheTaxonomy(int status, Type type, string code)
    {
        _server.On("/x", Reply.Json(status, new { error_description = "nope" }));
        var lumo = _server.NewClient();
        var e = await Assert.ThrowsAsync(type, () => lumo.RequestJsonAsync("GET", "/x"));
        var api = Assert.IsAssignableFrom<LumoAuthApiException>(e);
        Assert.Equal(status, api.StatusCode);
        Assert.Equal("nope", api.Message);
        // The body carried no code, so the status default applies.
        Assert.Equal(code, api.Code);
    }

    [Fact]
    public async Task ScopeRefusalExposesRequiredScopes()
    {
        _server.On("/api/v1/authz/permissions", Reply.Json(403, new
        {
            error = "forbidden",
            message = "Insufficient scope: this API key is missing a required scope",
            status = 403,
            details = new { required_scopes = new[] { "authz:read" }, granted_scopes = new[] { "admin:users:read" } },
        }));
        var lumo = _server.NewClient();
        var e = await Assert.ThrowsAsync<LumoAuthPermissionDeniedException>(() => lumo.Permissions.ListAsync());
        Assert.Equal(new[] { "authz:read" }, e.RequiredScopes);
        Assert.Equal(403, e.StatusCode);
        Assert.Equal("forbidden", e.Code); // the body's error field wins over the status default
    }

    [Fact]
    public async Task PlainPermissionDenialHasNoRequiredScopes()
    {
        _server.On("/x", Reply.Json(403, new { error = "nope" }));
        var lumo = _server.NewClient();
        var e = await Assert.ThrowsAsync<LumoAuthPermissionDeniedException>(() => lumo.RequestJsonAsync("GET", "/x"));
        Assert.Empty(e.RequiredScopes);
        Assert.Empty(LumoAuthPermissionDeniedException.Local("no").RequiredScopes);
    }

    [Fact]
    public async Task ServerCodeAndMessagePrecedence()
    {
        _server.On("/x", Reply.Json(400, new { error = "invalid_request", message = "bad thing", code = "E42" }));
        var lumo = _server.NewClient();
        var e = await Assert.ThrowsAsync<LumoAuthApiException>(() => lumo.RequestJsonAsync("GET", "/x"));
        Assert.Equal("bad thing", e.Message);
        Assert.Equal("E42", e.Code);
        Assert.Equal("invalid_request", e.BodyField("error"));
        Assert.Equal(JsonValueKind.Object, e.Body!.Value.ValueKind);
    }

    [Fact]
    public async Task NonJsonBodiesBecomeTheMessage()
    {
        _server.On("/x", Reply.Text(502, "<html>Bad Gateway</html>"));
        var lumo = _server.NewClient();
        var e = await Assert.ThrowsAsync<LumoAuthApiException>(() => lumo.RequestJsonAsync("GET", "/x"));
        Assert.Equal("HTTP 502 - <html>Bad Gateway</html>", e.Message);
        Assert.Equal(JsonValueKind.String, e.Body!.Value.ValueKind);
        _server.On("/y", Reply.Empty(500));
        var empty = await Assert.ThrowsAsync<LumoAuthApiException>(() => lumo.RequestJsonAsync("GET", "/y"));
        Assert.Equal("HTTP 500 Internal Server Error", empty.Message);
        Assert.Null(empty.Body);
    }

    [Fact]
    public async Task RetryAfterIsParsed()
    {
        _server.On("/x", Reply.Json(429, new { message = "slow down" }).Header("Retry-After", "7"));
        var lumo = _server.NewClient();
        var e = await Assert.ThrowsAsync<LumoAuthRateLimitException>(() => lumo.RequestJsonAsync("GET", "/x"));
        Assert.Equal(TimeSpan.FromSeconds(7), e.RetryAfter);
        Assert.Equal(TimeSpan.FromMilliseconds(1500), HttpTransport.ParseRetryAfter("1.5"));
        Assert.Null(HttpTransport.ParseRetryAfter("garbage"));
        Assert.Null(HttpTransport.ParseRetryAfter((string?)null));
        var date = HttpTransport.ParseRetryAfter(DateTimeOffset.UtcNow.AddSeconds(30).ToString("R"));
        Assert.True(date is { } d && d > TimeSpan.FromSeconds(20) && d <= TimeSpan.FromSeconds(31));
    }

    [Fact]
    public async Task EmptyAnd204BodiesDecodeToNull()
    {
        _server.On("/x", Reply.Empty(204));
        var lumo = _server.NewClient();
        Assert.Null(await lumo.RequestJsonAsync("GET", "/x"));
        Assert.Null(await lumo.RequestAsync<Models.TokenResponse>("GET", "/x"));
    }

    [Fact]
    public async Task MalformedJsonIsAValidationError()
    {
        _server.On("/x", Reply.Text(200, "{not json"));
        var lumo = _server.NewClient();
        await Assert.ThrowsAsync<LumoAuthValidationException>(() => lumo.RequestJsonAsync("GET", "/x"));
    }

    [Fact]
    public async Task TransportFailuresAreNetworkErrors()
    {
        var lumo = new LumoAuthClient(new LumoAuthOptions
        {
            BaseUrl = "http://127.0.0.1:1",
            ApiKey = "k",
            Timeout = TimeSpan.FromSeconds(5),
        });
        var e = await Assert.ThrowsAsync<LumoAuthNetworkException>(() => lumo.RequestJsonAsync("GET", "/x"));
        Assert.Equal(ErrorCodes.Network, e.Code);
    }

    [Fact]
    public async Task TimeoutsAreNetworkErrorsButCallerCancellationPropagates()
    {
        var slow = new SlowHandler();
        var lumo = new LumoAuthClient(new LumoAuthOptions { BaseUrl = Url, ApiKey = "k", HttpClient = new HttpClient(slow), Timeout = TimeSpan.FromMilliseconds(50) });
        var e = await Assert.ThrowsAsync<LumoAuthNetworkException>(() => lumo.RequestJsonAsync("GET", "/x"));
        Assert.Contains("timed out", e.Message);

        using var cts = new CancellationTokenSource();
        cts.CancelAfter(20);
        var patient = new LumoAuthClient(new LumoAuthOptions { BaseUrl = Url, ApiKey = "k", HttpClient = new HttpClient(slow), Timeout = TimeSpan.FromSeconds(10) });
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => patient.RequestJsonAsync("GET", "/x", null, cts.Token));
    }

    [Fact]
    public async Task OrgPathAndRequestRaw()
    {
        _server.On("/orgs/acme/api/v1/admin/users", Reply.Json(new { data = new[] { new { id = 1 } } }));
        var lumo = _server.NewClient();
        Assert.Equal("/orgs/acme/api/v1/admin/users", lumo.OrgPath("/admin/users"));
        using var response = await lumo.RequestRawAsync("GET", lumo.OrgPath("/admin/users"));
        Assert.Equal(200, (int)response.StatusCode);
        var noOrg = _server.NewClient(orgId: null);
        Assert.Throws<LumoAuthConfigException>(() => noOrg.OrgPath("/x"));
    }

    [Fact]
    public async Task ApiClientConfigCarriesOneCredential()
    {
        var lumo = _server.NewClient();
        var cfg = await lumo.ApiClientConfigAsync();
        Assert.Equal(Url, cfg.BasePath);
        Assert.Equal(new[] { "X-API-Key" }, cfg.DefaultHeaders.Keys);
        var bearer = _server.NewClient(configure: o => o.AccessToken = "t");
        Assert.Equal("Bearer t", (await bearer.ApiClientConfigAsync()).DefaultHeaders["Authorization"]);
        var none = _server.NewClient(apiKey: null, configure: o => o.CredentialOptional = true);
        await Assert.ThrowsAsync<LumoAuthConfigException>(() => none.ApiClientConfigAsync());
    }

    [Fact]
    public void EnvironmentFallbacks()
    {
        Environment.SetEnvironmentVariable("LUMOAUTH_URL", "https://env.test/");
        Environment.SetEnvironmentVariable("LUMOAUTH_ORG_ID", "env-org");
        Environment.SetEnvironmentVariable("LUMOAUTH_API_KEY", "env-key");
        try
        {
            var lumo = LumoAuthClient.FromEnvironment();
            Assert.Equal("https://env.test", lumo.BaseUrl);
            Assert.Equal("env-org", lumo.OrgId);
            Assert.Equal("env-key", lumo.Transport.ApiKey);
        }
        finally
        {
            Environment.SetEnvironmentVariable("LUMOAUTH_URL", null);
            Environment.SetEnvironmentVariable("LUMOAUTH_ORG_ID", null);
            Environment.SetEnvironmentVariable("LUMOAUTH_API_KEY", null);
        }
    }

    private sealed class SlowHandler : HttpMessageHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            await Task.Delay(TimeSpan.FromSeconds(30), cancellationToken);
            return new HttpResponseMessage(System.Net.HttpStatusCode.OK);
        }
    }
}

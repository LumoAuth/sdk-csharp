using System.Net;
using LumoAuth.AspNetCore.Authentication;
using LumoAuth.Tests.Support;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Xunit;
using static LumoAuth.Tests.Support.FakeServer;

namespace LumoAuth.AspNetCore.Tests;

public class PushedAuthorizationTests
{
    private const string Par = "/orgs/acme/api/v1/oauth/par";

    private static TestApp App(FakeServer server, bool push, string? secret = "web-secret", Microsoft.Extensions.Logging.ILoggerProvider? logs = null)
    {
        var config = new Dictionary<string, string?> { ["LumoAuth:Login:ClientId"] = "web-client", ["LumoAuth:Login:UsePushedAuthorization"] = push ? "true" : "false" };
        if (secret is not null)
        {
            config["LumoAuth:Login:ClientSecret"] = secret;
        }
        return new TestApp(config, builder =>
        {
            if (logs is not null)
            {
                builder.Logging.AddProvider(logs);
            }
            builder.Services.AddLumoAuthWebAppAuthentication(builder.Configuration, oidc =>
            {
                oidc.RequireHttpsMetadata = false;
                oidc.BackchannelHttpHandler = server;
            });
        }, bearer: false, server: server);
    }

    private sealed class Logs : Microsoft.Extensions.Logging.ILoggerProvider, Microsoft.Extensions.Logging.ILogger
    {
        public System.Collections.Concurrent.ConcurrentQueue<string> Messages { get; } = new();
        public Microsoft.Extensions.Logging.ILogger CreateLogger(string categoryName) => this;
        public void Dispose() { }
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(Microsoft.Extensions.Logging.LogLevel logLevel) => true;
        public void Log<TState>(Microsoft.Extensions.Logging.LogLevel logLevel, Microsoft.Extensions.Logging.EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
            => Messages.Enqueue(formatter(state, exception));
    }

    [Fact]
    public async Task TheRequestIsPushedAndTheBrowserCarriesOnlyTheRequestUri()
    {
        // ASP.NET Core 8's handler has no PAR switch: the integration pushes.
        Assert.False(PushedAuthorization.HandlerHasNativeSupport);
        var server = new FakeServer();
        server.On(Par, Reply.Json(201, new { request_uri = "urn:ietf:params:oauth:request_uri:pushed-1", expires_in = 60 }));
        await using var app = App(server, push: true);
        using var response = await app.GetAsync("/me");
        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        var location = response.Headers.Location!;
        Assert.Equal(Url + "/orgs/acme/api/v1/oauth/authorize", location.GetLeftPart(UriPartial.Path));
        var query = QueryHelpers.ParseQuery(location.Query);
        // Only the client ID and the request URI travel through the browser (LumoAuth refuses anything else from a FAPI
        // client): no state (it was pushed), no telemetry parameters of the handler.
        Assert.Equal(new[] { "client_id", "request_uri" }, query.Keys.OrderBy(k => k, StringComparer.Ordinal));
        Assert.Equal("web-client", query["client_id"].ToString());
        Assert.Equal("urn:ietf:params:oauth:request_uri:pushed-1", query["request_uri"].ToString());

        // The pushed body is the whole authorization request, with the short server-side state and the secret.
        var pushed = server.Requests.Single(r => r.Path == Par);
        Assert.Equal("POST", pushed.Method);
        var form = pushed.Form();
        Assert.Equal("web-client", form["client_id"]);
        Assert.Equal("web-secret", form["client_secret"]);
        Assert.Equal("code", form["response_type"]);
        Assert.Equal("S256", form["code_challenge_method"]);
        Assert.Contains("openid", form["scope"], StringComparison.Ordinal);
        Assert.Equal("http://localhost/signin-lumoauth", form["redirect_uri"]);
        Assert.InRange(form["state"].Length, 1, 255);
        var format = app.App.Services.GetRequiredService<IOptionsMonitor<OpenIdConnectOptions>>().Get(LumoAuthDefaults.OpenIdConnectScheme).StateDataFormat;
        var properties = format.Unprotect(form["state"]);
        Assert.NotNull(properties);
        Assert.Equal("/me", properties!.RedirectUri);
        Assert.True(properties.Items.ContainsKey(OpenIdConnectDefaults.RedirectUriForCodePropertiesKey));
    }

    [Fact]
    public async Task APublicClientPushesWithItsClientIdAlone()
    {
        var server = new FakeServer();
        server.On(Par, Reply.Json(201, new { request_uri = "urn:x", expires_in = 60 }));
        await using var app = App(server, push: true, secret: null);
        using var response = await app.GetAsync("/me");
        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        var form = server.Requests.Single(r => r.Path == Par).Form();
        Assert.Equal("web-client", form["client_id"]);
        Assert.False(form.ContainsKey("client_secret"));
    }

    [Fact]
    public async Task ARefusedPushStartsNoSignIn()
    {
        var server = new FakeServer();
        server.On(Par, Reply.Json(401, new { error = "invalid_client" }));
        await using var app = App(server, push: true);
        using var response = await app.GetAsync("/me");
        Assert.Equal(HttpStatusCode.BadGateway, response.StatusCode);
        Assert.Null(response.Headers.Location);
    }

    [Theory]
    [InlineData(503)]
    [InlineData(429)]
    public async Task APushThatLumoAuthCannotAnswerIs503(int status)
    {
        var server = new FakeServer();
        server.On(Par, Reply.Json(status, new { error = "upstream words" }).Header("Retry-After", "9"));
        await using var app = App(server, push: true);
        using var response = await app.GetAsync("/me");
        Assert.Equal(HttpStatusCode.ServiceUnavailable, response.StatusCode);
        Assert.Equal("9", Assert.Single(response.Headers.GetValues("Retry-After")));
        Assert.Equal("{\"error\":\"temporarily_unavailable\"}", await response.Content.ReadAsStringAsync());
        Assert.Null(response.Headers.Location);
    }

    [Fact]
    public async Task TheLogNamesTheErrorCodeOfARefusedPush()
    {
        var server = new FakeServer();
        server.On(Par, Reply.Json(400, new { error = "invalid_authorization_details", error_description = "type wire_transfer for INV-42" }));
        var logs = new Logs();
        await using var app = App(server, push: true, logs: logs);
        using var response = await app.GetAsync("/me");
        Assert.Equal(HttpStatusCode.BadGateway, response.StatusCode);
        var line = Assert.Single(logs.Messages, m => m.Contains("refused the pushed authorization request", StringComparison.Ordinal));
        Assert.Contains("400 invalid_authorization_details", line, StringComparison.Ordinal);
        Assert.DoesNotContain("INV-42", line, StringComparison.Ordinal);
    }

    [Fact]
    public async Task WithoutTheOptionNothingIsPushed()
    {
        var server = new FakeServer();
        await using var app = App(server, push: false);
        using var response = await app.GetAsync("/me");
        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.Contains("redirect_uri=", response.Headers.Location!.Query, StringComparison.Ordinal);
        Assert.DoesNotContain(server.Requests, r => r.Path == Par);
    }

    [Fact]
    public async Task ThePushEndpointOfTheDiscoveryDocumentIsUsed()
    {
        var server = new FakeServer();
        await using var app = App(server, push: true);
        server.On("/orgs/acme/api/v1/.well-known/openid-configuration", Reply.Json(new
        {
            issuer = Url + "/orgs/acme/api/v1",
            authorization_endpoint = Url + "/orgs/acme/api/v1/oauth/authorize",
            token_endpoint = Url + "/orgs/acme/api/v1/oauth/token",
            jwks_uri = Url + "/orgs/acme/api/v1/.well-known/jwks.json",
            pushed_authorization_request_endpoint = Url + "/elsewhere/par",
        }));
        server.On("/elsewhere/par", Reply.Json(201, new { request_uri = "urn:y", expires_in = 60 }));
        using var response = await app.GetAsync("/me");
        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.Contains(server.Requests, r => r.Path == "/elsewhere/par");
    }
}

using System.Collections.Concurrent;
using System.Net;
using System.Security.Claims;
using System.Text.Encodings.Web;
using LumoAuth.AspNetCore.Authentication;
using LumoAuth.AspNetCore.Authorization;
using Microsoft.AspNetCore.Authentication;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Xunit;

namespace LumoAuth.AspNetCore.Tests;

/// <summary>
/// ABAC refuses organization API keys, so ABAC checks must run with the signed-in user's own access
/// token and deny (with a log line) when there is none.
/// </summary>
public class AbacUserTokenTests
{
    private const string AbacPath = "/orgs/acme/api/v1/abac/check";

    [Fact]
    public async Task RequireAbacSendsTheSavedUserTokenAsBearer()
    {
        await using var app = new TestApp();
        using var response = await app.GetAsync("/abac/7", "user-token");
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var check = app.Server.Requests.Single(r => r.Path == AbacPath);
        Assert.Equal("Bearer " + app.Token("user-token"), check.Header("Authorization"));
        Assert.Null(check.Header("X-API-Key"));
    }

    [Fact]
    public async Task WithoutSavedTokensTheVerifiedBearerTokenIsUsed()
    {
        await using var app = new TestApp(bearer: false, configure: b =>
            b.Services.AddAuthentication(LumoAuthDefaults.BearerScheme).AddLumoAuthBearer(o => o.SaveToken = false));
        using var response = await app.GetAsync("/abac/7", "user-token");
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var check = app.Server.Requests.Single(r => r.Path == AbacPath);
        Assert.Equal("Bearer " + app.Token("user-token"), check.Header("Authorization"));
        Assert.Null(check.Header("X-API-Key"));

        // Permission checks still fall back to the API key with the user as the subject.
        using var edit = await app.GetAsync("/edit", "user-token");
        var permission = app.Server.Requests.Single(r => r.Path == "/api/v1/authz/check");
        Assert.Equal("test-key", permission.Header("X-API-Key"));
        Assert.Null(permission.Header("Authorization"));
    }

    [Fact]
    public async Task ABearerHeaderThatNoSchemeVerifiedIsNeverUsed()
    {
        var logs = new ListLoggerProvider();
        await using var app = HeaderSchemeApp(logs);
        var request = new HttpRequestMessage(HttpMethod.Get, "/abac/7");
        request.Headers.Add(TestUserHandler.HeaderName, "u1");
        request.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", "user-token");
        using var response = await app.Client.SendAsync(request);
        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.DoesNotContain(app.Server.Requests, r => r.Header("Authorization") is not null);
        Assert.Contains(logs.Messages, m => m.Contains("no user access token"));
    }

    [Fact]
    public async Task RequireAbacDeniesAndLogsWhenNoUserTokenExists()
    {
        var logs = new ListLoggerProvider();
        await using var app = HeaderSchemeApp(logs);
        var request = new HttpRequestMessage(HttpMethod.Get, "/abac/7");
        request.Headers.Add(TestUserHandler.HeaderName, "u1");
        using var response = await app.Client.SendAsync(request);
        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.DoesNotContain(app.Server.Requests, r => r.Path == AbacPath);
        Assert.Contains(logs.Messages, m => m.Contains("no user access token") && m.Contains("abac:read"));
    }

    [Fact]
    public async Task ILumoAuthorizationAbacDeniesAndLogsWhenNoUserTokenExists()
    {
        var logs = new ListLoggerProvider();
        await using var app = HeaderSchemeApp(logs);
        var request = new HttpRequestMessage(HttpMethod.Get, "/authz-abac/7");
        request.Headers.Add(TestUserHandler.HeaderName, "u1");
        using var response = await app.Client.SendAsync(request);
        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.DoesNotContain(app.Server.Requests, r => r.Path == AbacPath);
        Assert.Contains(logs.Messages, m => m.Contains("no user access token"));
    }

    [Fact]
    public async Task ILumoAuthorizationAbacUsesTheCallersToken()
    {
        await using var app = new TestApp();
        using var response = await app.GetAsync("/authz-abac/7", "user-token");
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("Bearer " + app.Token("user-token"), app.Server.Requests.Single(r => r.Path == AbacPath).Header("Authorization"));
    }

    private static TestApp HeaderSchemeApp(ListLoggerProvider logs) => new(bearer: false, configure: b =>
    {
        b.Logging.AddProvider(logs);
        b.Services.AddAuthentication(TestUserHandler.SchemeName)
            .AddScheme<AuthenticationSchemeOptions, TestUserHandler>(TestUserHandler.SchemeName, _ => { });
    });

    /// <summary>Signs a request in from a test header; it saves no tokens.</summary>
    private sealed class TestUserHandler : AuthenticationHandler<AuthenticationSchemeOptions>
    {
        public const string SchemeName = "TestUser";
        public const string HeaderName = "X-Test-User";

        public TestUserHandler(IOptionsMonitor<AuthenticationSchemeOptions> options, ILoggerFactory logger, UrlEncoder encoder)
            : base(options, logger, encoder)
        {
        }

        protected override Task<AuthenticateResult> HandleAuthenticateAsync()
        {
            var user = Request.Headers[HeaderName].ToString();
            if (user.Length == 0)
            {
                return Task.FromResult(AuthenticateResult.NoResult());
            }
            var identity = new ClaimsIdentity(new[] { new Claim(LumoAuthDefaults.NameClaimType, user) }, SchemeName, LumoAuthDefaults.NameClaimType, LumoAuthDefaults.RoleClaimType);
            return Task.FromResult(AuthenticateResult.Success(new AuthenticationTicket(new ClaimsPrincipal(identity), SchemeName)));
        }
    }

    private sealed class ListLoggerProvider : ILoggerProvider
    {
        public ConcurrentQueue<string> Messages { get; } = new();

        public ILogger CreateLogger(string categoryName) => new ListLogger(Messages);

        public void Dispose()
        {
        }

        private sealed class ListLogger(ConcurrentQueue<string> messages) : ILogger
        {
            public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

            public bool IsEnabled(LogLevel logLevel) => true;

            public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
                => messages.Enqueue(formatter(state, exception));
        }
    }
}

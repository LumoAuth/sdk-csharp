using System.Collections.Concurrent;
using System.Globalization;
using System.Net;
using System.Security.Claims;
using System.Text.Json;
using LumoAuth.AspNetCore.Authentication;
using LumoAuth.AspNetCore.Authorization;
using LumoAuth.Tests.Support;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Authorization.Policy;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Xunit;
using static LumoAuth.Tests.Support.FakeServer;

namespace LumoAuth.AspNetCore.Tests;

/// <summary>
/// <c>vectors/upstream-failure.json</c> against the real guards (<c>RequirePermission</c>, <c>RequireRelation</c>,
/// <c>RequireAbac</c>): the status that the application's caller gets when LumoAuth gave no decision. Every case runs
/// for a bearer request and for a browser session with the cookie scheme.
/// </summary>
public class UpstreamFailureVectorTests
{
    private const string PermissionPath = "/api/v1/authz/check";
    private const string RelationPath = "/api/v1/authz/zanzibar/check";
    private const string AbacPath = "/orgs/acme/api/v1/abac/check";
    private const string TokenPath = "/orgs/acme/api/v1/oauth/token";
    private const string SessionToken = "session-access-token";
    private const string RefreshToken = "session-refresh-token";
    private const string ApiKey = "test-key";

    private static readonly Dictionary<string, string> Guards = new()
    {
        ["/edit"] = PermissionPath,
        ["/documents/42"] = RelationPath,
        ["/abac/7"] = AbacPath,
    };

    private static JsonElement Vector() => ContractFiles.Load("vectors/upstream-failure.json");

    /// <summary>An API with the bearer scheme alone.</summary>
    private static TestApp Api(LogList logs) => new(configure: builder => builder.Logging.AddProvider(logs));

    /// <summary>A web application: the cookie session of the OpenID Connect sign-in is the default scheme.</summary>
    private static TestApp Web(LogList logs, Action<IServiceCollection>? services = null)
    {
        var server = new FakeServer();
        return new TestApp(
            new() { ["LumoAuth:Login:ClientId"] = "web-client", ["LumoAuth:Login:ClientSecret"] = "web-secret" },
            builder =>
            {
                builder.Logging.AddProvider(logs);
                builder.Services.AddLumoAuthWebAppAuthentication(builder.Configuration, oidc =>
                {
                    oidc.RequireHttpsMetadata = false;
                    oidc.BackchannelHttpHandler = server;
                });
                services?.Invoke(builder.Services);
            },
            bearer: false,
            server: server,
            endpoints: app => app.MapGet("/test-sign-in", (HttpContext context, string? tokens) =>
            {
                var properties = new AuthenticationProperties();
                if (tokens is "saved" or "expired")
                {
                    var expiresAt = DateTimeOffset.UtcNow.AddHours(tokens == "saved" ? 1 : -1).ToString("o", CultureInfo.InvariantCulture);
                    properties.StoreTokens(new[]
                    {
                        new AuthenticationToken { Name = "access_token", Value = SessionToken },
                        new AuthenticationToken { Name = "refresh_token", Value = RefreshToken },
                        new AuthenticationToken { Name = "expires_at", Value = expiresAt },
                    });
                }
                return context.SignInAsync(LumoAuthDefaults.CookieScheme,
                    new ClaimsPrincipal(new ClaimsIdentity(new[] { new Claim("sub", "u1") }, "test", "sub", "roles")), properties);
            }));
    }

    private static async Task<string> SignInAsync(TestApp app, string tokens)
    {
        using var response = await app.GetAsync("/test-sign-in?tokens=" + tokens);
        return response.Headers.GetValues("Set-Cookie").Single(c => c.Contains("LumoAuthCookie", StringComparison.Ordinal)).Split(';')[0];
    }

    /// <summary>A token for this API alone: LumoAuth's own API does not take it, so the checks run with the API key.</summary>
    private static string TokenForThisApiOnly(TestApp app)
    {
        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        return TestApp.SigningKey.CreateJwt(new Dictionary<string, object?> { ["typ"] = "at+jwt" }, new Dictionary<string, object?>
        {
            ["iss"] = app.App.Services.GetRequiredService<LumoAuthClient>().Issuer, ["aud"] = TestApp.Audience, ["sub"] = "u1",
            ["scope"] = "orders:read", ["client_id"] = "client_abc", ["iat"] = now, ["exp"] = now + 600,
        });
    }

    private static Func<Recorded, Reply> Upstream(JsonElement upstream)
    {
        if (upstream.TryGetProperty("network_error", out _))
        {
            return _ => throw new HttpRequestException("connection refused");
        }
        if (upstream.TryGetProperty("timeout", out _))
        {
            return _ => throw new TaskCanceledException("the request timed out");
        }
        var status = upstream.GetProperty("status").GetInt32();
        var reply = upstream.TryGetProperty("body", out var body)
            ? Reply.Json(status, body.ValueKind == JsonValueKind.String ? body.GetString()! : body.GetRawText())
            : Reply.Empty(status);
        if (upstream.TryGetProperty("headers", out var headers))
        {
            foreach (var header in headers.EnumerateObject())
            {
                reply = reply.Header(header.Name, header.Value.GetString()!);
            }
        }
        return _ => reply;
    }

    /// <summary>One case on one guarded route. <paramref name="callerToken"/> is null when the check carries the API key.</summary>
    private static async Task RunAsync(TestApp app, LogList logs, JsonElement testCase, string route, string? bearer, string? cookie, string? callerToken)
    {
        var label = $"{testCase.GetProperty("name").GetString()} on {route} ({(cookie is null ? "bearer" : "cookie")})";
        var checkPath = Guards[route];
        app.Server.On(checkPath, Upstream(testCase.GetProperty("upstream")));
        app.Server.Reset();
        logs.Clear();

        using var request = new HttpRequestMessage(HttpMethod.Get, route);
        if (bearer is not null)
        {
            request.Headers.TryAddWithoutValidation("Authorization", "Bearer " + bearer);
        }
        if (cookie is not null)
        {
            request.Headers.Add("Cookie", cookie);
        }
        using var response = await app.Client.SendAsync(request);
        var status = (int)response.StatusCode;
        var body = await response.Content.ReadAsStringAsync();

        // The credential of the one request to LumoAuth: the API key, or the caller's own token, and never both.
        var check = Assert.Single(app.Server.Requests, r => r.Path == checkPath);
        if (callerToken is null)
        {
            Assert.Equal(ApiKey, check.Header("X-API-Key"));
            Assert.Null(check.Header("Authorization"));
        }
        else
        {
            Assert.Equal("Bearer " + callerToken, check.Header("Authorization"));
            Assert.Null(check.Header("X-API-Key"));
        }

        if (testCase.TryGetProperty("caller_status_one_of", out var oneOf))
        {
            var allowed = oneOf.EnumerateArray().Select(s => s.GetInt32()).ToArray();
            Assert.True(allowed.Contains(status) || (cookie is not null && allowed.Contains(403) && IsAccessDenied(response)), label + ": " + status);
        }
        else if (testCase.GetProperty("caller_status").ValueKind == JsonValueKind.String)
        {
            Assert.Equal("pass", testCase.GetProperty("caller_status").GetString());
            Assert.True(status == 200, label + ": " + status);
        }
        else
        {
            var expected = testCase.GetProperty("caller_status").GetInt32();
            var usual = cookie is not null && ((expected == 403 && IsAccessDenied(response)) || (expected == 401 && IsSignIn(response)));
            Assert.True(status == expected || usual, label + ": " + status + " " + response.Headers.Location);
        }
        if (!(testCase.TryGetProperty("caller_status", out var pass) && pass.ValueKind == JsonValueKind.String))
        {
            Assert.True(status != 200, label + ": the request passed");
        }

        switch (status)
        {
            case 503:
                Assert.Equal("{\"error\":\"temporarily_unavailable\"}", body);
                Assert.Equal("no-store", response.Headers.CacheControl?.ToString());
                break;
            case 502:
                Assert.Equal("{\"error\":\"server_error\"}", body);
                Assert.Equal("no-store", response.Headers.CacheControl?.ToString());
                break;
            case 401:
                Assert.NotEmpty(response.Headers.WwwAuthenticate);
                Assert.Equal("", body);
                break;
            case 403:
                Assert.Equal("", body);
                break;
        }
        var retryAfter = testCase.TryGetProperty("caller_headers", out var callerHeaders) ? callerHeaders.GetProperty("Retry-After").GetString() : null;
        Assert.Equal(retryAfter, response.Headers.TryGetValues("Retry-After", out var values) ? values.Single() : null);

        // One line in the log for a failure, at warning level or higher, and no credential in any line.
        if (status is 503 or 502 || (status == 401 && callerToken is not null))
        {
            Assert.True(logs.Entries.Count(e => e.Level >= LogLevel.Warning && e.Text.Contains("LumoAuth gave no decision", StringComparison.Ordinal)) == 1, label + ": log lines");
        }
        foreach (var secret in new[] { ApiKey, bearer, callerToken, "web-secret" })
        {
            Assert.DoesNotContain(logs.Entries, e => secret is not null && e.Text.Contains(secret, StringComparison.Ordinal));
        }
    }

    private static bool IsAccessDenied(HttpResponseMessage response)
        => response.StatusCode == HttpStatusCode.Redirect && response.Headers.Location!.ToString().Contains("AccessDenied", StringComparison.Ordinal);

    private static bool IsSignIn(HttpResponseMessage response)
        => response.StatusCode == HttpStatusCode.Redirect && response.Headers.Location!.ToString().Contains("/oauth/authorize", StringComparison.Ordinal);

    private static IEnumerable<JsonElement> Cases(string credential)
        => Vector().GetProperty("cases").EnumerateArray().Where(c => c.GetProperty("credential").GetString() == credential);

    [Fact]
    public void TheVectorHasBothKindsOfCase()
    {
        if (ContractFiles.Dir() is null)
        {
            return; // the sdk-contract checkout is not next to this repository
        }
        Assert.Equal(18, Vector().GetProperty("cases").GetArrayLength());
        Assert.Equal(15, Cases("application").Count());
        Assert.Equal(3, Cases("caller").Count());
    }

    [Fact]
    public async Task ABearerRequestWhoseCheckCarriesTheApiKey()
    {
        if (ContractFiles.Dir() is null)
        {
            return;
        }
        var logs = new LogList();
        await using var app = Api(logs);
        var token = TokenForThisApiOnly(app);
        foreach (var testCase in Cases("application"))
        {
            await RunAsync(app, logs, testCase, "/edit", token, cookie: null, callerToken: null);
            await RunAsync(app, logs, testCase, "/documents/42", token, cookie: null, callerToken: null);
        }
    }

    [Fact]
    public async Task ABearerRequestWhoseCheckCarriesTheCallersToken()
    {
        if (ContractFiles.Dir() is null)
        {
            return;
        }
        var logs = new LogList();
        await using var app = Api(logs);
        var token = app.Token("user-token");
        foreach (var testCase in Cases("caller"))
        {
            foreach (var route in Guards.Keys)
            {
                await RunAsync(app, logs, testCase, route, token, cookie: null, callerToken: token);
            }
        }
    }

    [Fact]
    public async Task ABrowserSessionWithoutTokensWhoseCheckCarriesTheApiKey()
    {
        if (ContractFiles.Dir() is null)
        {
            return;
        }
        var logs = new LogList();
        await using var app = Web(logs);
        var cookie = await SignInAsync(app, "none");
        foreach (var testCase in Cases("application"))
        {
            await RunAsync(app, logs, testCase, "/edit", bearer: null, cookie, callerToken: null);
            await RunAsync(app, logs, testCase, "/documents/42", bearer: null, cookie, callerToken: null);
        }
    }

    [Fact]
    public async Task ABrowserSessionWhoseCheckCarriesTheSessionToken()
    {
        if (ContractFiles.Dir() is null)
        {
            return;
        }
        var logs = new LogList();
        await using var app = Web(logs);
        var cookie = await SignInAsync(app, "saved");
        foreach (var testCase in Cases("caller"))
        {
            foreach (var route in Guards.Keys)
            {
                await RunAsync(app, logs, testCase, route, bearer: null, cookie, callerToken: SessionToken);
            }
        }
    }

    [Fact]
    public async Task TheAnswerHoldsNothingOfLumoAuthsAnswer()
    {
        var logs = new LogList();
        await using var app = Api(logs);
        app.Server.On(PermissionPath, Reply.Json(500, new { error = "internal_marker", message = "database marker-1234 is down" })
            .Header("X-Upstream-Marker", "marker-5678").Header("Retry-After", "30"));
        using var response = await app.GetAsync("/edit", TokenForThisApiOnly(app));
        Assert.Equal(HttpStatusCode.ServiceUnavailable, response.StatusCode);
        Assert.Equal("{\"error\":\"temporarily_unavailable\"}", await response.Content.ReadAsStringAsync());
        Assert.Equal("30", response.Headers.GetValues("Retry-After").Single());
        Assert.False(response.Headers.Contains("X-Upstream-Marker"));
        Assert.DoesNotContain("marker", response.ToString(), StringComparison.Ordinal);
        // The reason is in the application's log.
        Assert.Contains(logs.Entries, e => e.Level == LogLevel.Warning && e.Text.Contains("marker-1234", StringComparison.Ordinal));
    }

    [Fact]
    public async Task ARetryAfterThatIsNoWholeNumberIsNotCopied()
    {
        await using var app = Api(new LogList());
        app.Server.On(PermissionPath, Reply.Empty(429).Header("Retry-After", "Wed, 21 Oct 2037 07:28:00 GMT"));
        using var response = await app.GetAsync("/edit", TokenForThisApiOnly(app));
        Assert.Equal(HttpStatusCode.ServiceUnavailable, response.StatusCode);
        Assert.False(response.Headers.Contains("Retry-After"));
    }

    [Fact]
    public async Task AMissingRouteValueIsADenialAndMakesNoRequest()
    {
        await using var app = new TestApp(endpoints: a => a.MapGet("/broken", () => "x").RequireRelation("viewer", "document:{missing}"));
        using var response = await app.GetAsync("/broken", "user-token");
        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.DoesNotContain(app.Server.Requests, r => r.Path == RelationPath);
    }

    [Fact]
    public async Task ARefusedRefreshTokenEndsTheSession()
    {
        var logs = new LogList();
        await using var app = Web(logs);
        var cookie = await SignInAsync(app, "expired");
        app.Server.On(TokenPath, Reply.Json(400, new { error = "invalid_grant", error_description = "the refresh token was revoked" }));
        using var request = new HttpRequestMessage(HttpMethod.Get, "/edit");
        request.Headers.Add("Cookie", cookie);
        using var response = await app.Client.SendAsync(request);
        // The usual challenge of a web application: the way to the sign-in. The session cookie is removed.
        Assert.True(IsSignIn(response), ((int)response.StatusCode).ToString(CultureInfo.InvariantCulture));
        Assert.Contains(response.Headers.GetValues("Set-Cookie"), c => c.StartsWith(".AspNetCore.LumoAuthCookie=;", StringComparison.Ordinal));
        Assert.DoesNotContain(app.Server.Requests, r => r.Path == PermissionPath);
        Assert.DoesNotContain(logs.Entries, e => e.Text.Contains(RefreshToken, StringComparison.Ordinal) || e.Text.Contains("web-secret", StringComparison.Ordinal));
    }

    [Fact]
    public async Task AnOutageAtTheRenewalIsA503AndTheSessionStays()
    {
        var logs = new LogList();
        await using var app = Web(logs);
        var cookie = await SignInAsync(app, "expired");
        app.Server.On(TokenPath, Reply.Json(503, new { error = "temporarily_unavailable" }));
        using var request = new HttpRequestMessage(HttpMethod.Get, "/edit");
        request.Headers.Add("Cookie", cookie);
        using var response = await app.Client.SendAsync(request);
        Assert.Equal(HttpStatusCode.ServiceUnavailable, response.StatusCode);
        Assert.Equal("{\"error\":\"temporarily_unavailable\"}", await response.Content.ReadAsStringAsync());
        Assert.False(response.Headers.Contains("Set-Cookie"));
        Assert.DoesNotContain(app.Server.Requests, r => r.Path == PermissionPath);
        Assert.Contains(logs.Entries, e => e.Level == LogLevel.Warning && e.Text.Contains("could not be renewed", StringComparison.Ordinal));
        Assert.DoesNotContain(logs.Entries, e => e.Text.Contains(RefreshToken, StringComparison.Ordinal) || e.Text.Contains("web-secret", StringComparison.Ordinal));
    }

    [Fact]
    public async Task AConfigurationErrorIsNeverADecision()
    {
        Assert.Null(LumoAuthCheckFailure.From(new LumoAuth.Errors.LumoAuthValidationException("a route value is missing"), callerToken: false));
        Assert.Equal(502, LumoAuthCheckFailure.From(new LumoAuth.Errors.LumoAuthException("unknown"), callerToken: true)!.StatusCode);
        var failure = LumoAuthCheckFailure.From(LumoAuth.Errors.LumoAuthApiException.Create(401, "invalid_token", "refused", null), callerToken: true)!;
        Assert.Equal(401, failure.StatusCode);
        await Assert.ThrowsAsync<InvalidOperationException>(() => failure.WriteAsync(new DefaultHttpContext()));
    }

    [Fact]
    public async Task TheResultHandlerOfTheApplicationStillGetsEveryOtherResult()
    {
        var own = new OwnResultHandler();
        var logs = new LogList();
        await using var app = new TestApp(configure: builder =>
        {
            builder.Logging.AddProvider(logs);
            // Registered after AddLumoAuth and with Add: it replaces the SDK's handler, and reads the record itself.
            builder.Services.AddSingleton<IAuthorizationMiddlewareResultHandler>(own);
        });
        app.Server.On(PermissionPath, Reply.Empty(503));
        using var response = await app.GetAsync("/edit", TokenForThisApiOnly(app));
        Assert.Equal(HttpStatusCode.ServiceUnavailable, response.StatusCode);
        Assert.Equal(1, own.Failures);

        // Registered before AddLumoAuth: the SDK's handler wraps it.
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSingleton<IAuthorizationMiddlewareResultHandler>(own);
        services.AddLumoAuth(o => { o.OrgId = "acme"; o.ApiKey = ApiKey; });
        services.AddAuthorization();
        await using var provider = services.BuildServiceProvider();
        var handler = provider.GetRequiredService<IAuthorizationMiddlewareResultHandler>();
        Assert.IsType<LumoAuthAuthorizationResultHandler>(handler);
        var context = new DefaultHttpContext { RequestServices = provider };
        var policy = new AuthorizationPolicyBuilder().RequireAssertion(_ => true).Build();
        var before = own.Calls;
        await handler.HandleAsync(_ => Task.CompletedTask, context, policy, PolicyAuthorizationResult.Forbid());
        Assert.Equal(before + 1, own.Calls);
    }

    /// <summary>A result handler of an application that reads the record, as the documentation asks.</summary>
    private sealed class OwnResultHandler : IAuthorizationMiddlewareResultHandler
    {
        private readonly AuthorizationMiddlewareResultHandler _default = new();

        public int Calls { get; private set; }

        public int Failures { get; private set; }

        public async Task HandleAsync(RequestDelegate next, HttpContext context, AuthorizationPolicy policy, PolicyAuthorizationResult authorizeResult)
        {
            Calls++;
            if (authorizeResult.Forbidden && LumoAuthCheckFailure.Get(context) is { StatusCode: not 401 } failure)
            {
                Failures++;
                await failure.WriteAsync(context);
                return;
            }
            if (context.RequestServices.GetService<IAuthenticationService>() is null)
            {
                return; // the bare container of the test has no authentication
            }
            await _default.HandleAsync(next, context, policy, authorizeResult);
        }
    }

    internal sealed record LogEntry(LogLevel Level, string Category, string Text);

    /// <summary>Every log line of the application, with its level and the text of its exception.</summary>
    internal sealed class LogList : ILoggerProvider
    {
        private readonly ConcurrentQueue<LogEntry> _entries = new();

        public IReadOnlyCollection<LogEntry> Entries => _entries.ToArray();

        public void Clear() => _entries.Clear();

        public ILogger CreateLogger(string categoryName) => new Logger(categoryName, _entries);

        public void Dispose()
        {
        }

        private sealed class Logger(string category, ConcurrentQueue<LogEntry> entries) : ILogger
        {
            public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

            public bool IsEnabled(LogLevel logLevel) => true;

            public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
                => entries.Enqueue(new LogEntry(logLevel, category, formatter(state, exception) + (exception is null ? "" : " " + exception)));
        }
    }
}

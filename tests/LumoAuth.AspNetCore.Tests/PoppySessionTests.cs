using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using LumoAuth.AspNetCore.Poppy;
using LumoAuth.Errors;
using LumoAuth.Models;
using LumoAuth.Tests.Support;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Diagnostics;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Xunit;
using static LumoAuth.Tests.Support.FakeServer;

namespace LumoAuth.AspNetCore.Tests;

/// <summary>
/// The Personal Agent Protocol helper: <c>UsePoppySessions()</c>, <c>[RequirePoppySession]</c>,
/// <c>.RequirePoppySession()</c>, <c>GetPoppyVerification()</c> and <c>WritePoppyRefusalAsync()</c>.
/// The contract cases (<c>sdk-contract/vectors/poppy-verification.json</c>) run through the real
/// pipeline when the contract is checked out; the inline cases always run.
/// </summary>
public class PoppySessionTests
{
    private const string Origin = "https://shop.example.com";
    private const string Agent = "https://agent.example/agent.json";

    private static object Verified(object? account = null) => new Dictionary<string, object?>
    {
        ["active"] = true,
        ["client_id"] = Agent,
        ["client_name"] = "Example Agent",
        ["user_id"] = "usr_Q7c1vK",
        ["agent_id"] = null,
        ["session"] = new Dictionary<string, object> { ["id"] = 4821, ["sid"] = "Yx2b7Qd_Kp8mR3vT1nWc4A", ["new"] = true, ["started_at"] = "2026-11-26T10:15:00+00:00" },
        ["signed_in"] = account is not null,
        ["account"] = account,
        ["version"] = "1.0",
        ["extensions"] = new Dictionary<string, string>(),
    };

    private static readonly object Account = new { sub = "0193a5c2-7d1e-7c7a-9a52-3f0f2b6c9e11", scope = "orders:read orders:write", aud = new[] { Origin }, exp = 1795000000, token_type = "Bearer" };

    // ── verified ──────────────────────────────────────────────────────

    [Fact]
    public async Task AVerifiedRequestReachesTheHandlerWithTheResult()
    {
        await using var app = new PoppyApp();
        app.Server.On(PoppyApp.VerifyPath, Reply.Json(Verified(Account)));
        using var request = new HttpRequestMessage(HttpMethod.Get, "/api/orders?page=2&sort=price");
        request.Headers.Host = "evil.example";
        request.Headers.TryAddWithoutValidation("Poppy-Session", "session.jwt");
        request.Headers.TryAddWithoutValidation("Poppy-Version", "1.0");
        request.Headers.TryAddWithoutValidation("Poppy-Extensions", "ext-one;v=\"1.0\"");
        request.Headers.TryAddWithoutValidation("Poppy-Extensions", "ext-two;v=\"2.1\"");
        request.Headers.TryAddWithoutValidation("Authorization", "Bearer agent.access.token");
        request.Headers.TryAddWithoutValidation("Cookie", "sid=abc");
        request.Headers.TryAddWithoutValidation("X-Api-Key", "must-not-leave");
        request.Headers.TryAddWithoutValidation("X-Forwarded-Host", "evil.example");
        request.Headers.TryAddWithoutValidation("X-Forwarded-Proto", "http");
        using var response = await app.Client.SendAsync(request);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal($"{Agent}|usr_Q7c1vK|4821|True|0193a5c2-7d1e-7c7a-9a52-3f0f2b6c9e11|orders:read,orders:write", await response.Content.ReadAsStringAsync());
        Assert.Equal(1, app.Probe.HandlerCalls);

        // What left the service: Basic credentials, the public URL, the protocol's headers, nothing else.
        var call = app.Server.Only;
        AssertPoppyCall(call);
        var body = call.Json();
        Assert.Equal("GET", body.GetProperty("method").GetString());
        Assert.Equal(Origin + "/api/orders", body.GetProperty("url").GetString());
        Assert.Equal("orders:read", body.GetProperty("required_scope").GetString());
        Assert.Equal(4, body.EnumerateObject().Count());
        var headers = body.GetProperty("headers");
        Assert.Equal(new[] { "poppy-session", "poppy-version", "poppy-extensions", "authorization" }, headers.EnumerateObject().Select(h => h.Name));
        Assert.Equal("session.jwt", headers.GetProperty("poppy-session").GetString());
        Assert.Equal("ext-one;v=\"1.0\", ext-two;v=\"2.1\"", headers.GetProperty("poppy-extensions").GetString());
        Assert.Equal("Bearer agent.access.token", headers.GetProperty("authorization").GetString());
        Assert.DoesNotContain("evil.example", call.Body);
        Assert.DoesNotContain("must-not-leave", call.Body);
        Assert.DoesNotContain("sid=abc", call.Body);
    }

    [Fact]
    public async Task ASignedOutRequestIsVerifiedWithoutAScope()
    {
        await using var app = new PoppyApp();
        app.Server.On(PoppyApp.VerifyPath, Reply.Json(Verified()));
        using var response = await app.SendAsync(HttpMethod.Get, "/api/catalog");
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal($"{Agent}|usr_Q7c1vK|4821|False||", await response.Content.ReadAsStringAsync());
        var body = app.Server.Only.Json();
        Assert.Equal(Origin + "/api/catalog", body.GetProperty("url").GetString());
        Assert.Equal(3, body.EnumerateObject().Count());
    }

    [Fact]
    public async Task EndpointsWithoutTheRequirementAreNotVerified()
    {
        await using var app = new PoppyApp();
        using var response = await app.SendAsync(HttpMethod.Get, "/public");
        Assert.Equal("home", await response.Content.ReadAsStringAsync());
        using var missing = await app.SendAsync(HttpMethod.Get, "/no-such-route");
        Assert.Equal(HttpStatusCode.NotFound, missing.StatusCode);
        Assert.Empty(app.Server.Requests);
    }

    [Fact]
    public async Task TheOptionsOverloadSendsResourceAndReplayAndTheBodyIsNotRead()
    {
        await using var app = new PoppyApp();
        app.Server.On(PoppyApp.VerifyPath, Reply.Json(Verified(Account)));
        using var response = await app.SendAsync(HttpMethod.Post, "/api/orders/ord_1042/return", content: new StringContent("{\"reason\":\"late\"}", Encoding.UTF8, "application/json"));
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        // The handler still reads the whole body: the middleware did not consume it.
        Assert.Equal("ord_1042|{\"reason\":\"late\"}", await response.Content.ReadAsStringAsync());
        var body = app.Server.Only.Json();
        Assert.Equal("POST", body.GetProperty("method").GetString());
        Assert.Equal(Origin + "/api/orders/ord_1042/return", body.GetProperty("url").GetString());
        Assert.Equal("orders:read orders:write", body.GetProperty("required_scope").GetString());
        Assert.Equal(Origin, body.GetProperty("resource").GetString());
        Assert.True(body.GetProperty("allow_replay").GetBoolean());
        Assert.DoesNotContain("late", app.Server.Only.Body);
    }

    // ── the URL ───────────────────────────────────────────────────────

    [Fact]
    public async Task MountedAndPrefixedRoutesSendTheFullPath()
    {
        await using var app = new PoppyApp(publicOrigin: "https://example.com/shop/");
        app.Server.On(PoppyApp.VerifyPath, Reply.Json(Verified()));

        // A route group prefix.
        using var grouped = await app.SendAsync(HttpMethod.Get, "/group/v1/cart/items?x=1");
        Assert.Equal(HttpStatusCode.OK, grouped.StatusCode);
        Assert.Equal("https://example.com/shop/group/v1/cart/items", app.Server.Last.Json().GetProperty("url").GetString());

        // A branch of the pipeline: the endpoint sees PathBase "/mounted" and Path "/inner".
        using var mounted = await app.SendAsync(HttpMethod.Get, "/mounted/inner?x=1");
        Assert.Equal(HttpStatusCode.OK, mounted.StatusCode);
        Assert.Equal("/mounted|/inner", await mounted.Content.ReadAsStringAsync());
        Assert.Equal("https://example.com/shop/mounted/inner", app.Server.Last.Json().GetProperty("url").GetString());
    }

    [Fact]
    public async Task TheRawRequestTargetIsSentAsReceived()
    {
        // Kestrel, HTTP.sys and IIS report the target as the client sent it. TestServer does not, so the test supplies it.
        await using var app = new PoppyApp(rawTargetHeader: true);
        app.Server.On(PoppyApp.VerifyPath, Reply.Json(Verified()));
        foreach (var (rawTarget, expected) in new[]
                 {
                     ("/raw/files/a%20b/..%2Fc//d?x=1", "/raw/files/a%20b/..%2Fc//d"),
                     ("/raw/%41%2fz/./q/../r?y=1#top", "/raw/%41%2fz/./q/../r"),
                     ("http://internal-7.shop.svc/raw/cart?x=1", "/raw/cart"),
                 })
        {
            using var response = await app.SendAsync(HttpMethod.Delete, "/raw/anything", headers: new() { ["X-Test-Raw-Target"] = rawTarget });
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            Assert.Equal(Origin + expected, app.Server.Last.Json().GetProperty("url").GetString());
            Assert.Equal("DELETE", app.Server.Last.Json().GetProperty("method").GetString());
        }
    }

    // ── refused ───────────────────────────────────────────────────────

    public static IEnumerable<object[]> Refusals()
    {
        yield return new object[]
        {
            "{\"active\":false,\"error\":\"invalid_session\",\"error_description\":\"The Session JWT was signed for another URL (htu).\",\"response\":{\"status\":400,\"headers\":{\"Cache-Control\":\"no-store\"},\"body\":{\"error\":\"invalid_session\",\"error_description\":\"The Session JWT was signed for another URL (htu).\"}}}",
        };
        yield return new object[]
        {
            "{\"active\":false,\"error\":\"account_required\",\"error_description\":\"This operation needs the user's account.\",\"response\":{\"status\":401,\"headers\":{\"Cache-Control\":\"no-store\",\"WWW-Authenticate\":\"Bearer scope=\\\"orders:read\\\"\"},\"body\":null},\"scope\":\"orders:read\"}",
        };
        yield return new object[]
        {
            "{\"active\":false,\"error\":\"insufficient_scope\",\"error_description\":\"The access token lacks a scope that this operation needs.\",\"response\":{\"status\":403,\"headers\":{\"Cache-Control\":\"no-store\",\"WWW-Authenticate\":\"Bearer error=\\\"insufficient_scope\\\", scope=\\\"orders:read orders:write\\\"\"},\"body\":null},\"scope\":\"orders:read orders:write\"}",
        };
        yield return new object[]
        {
            "{\"active\":false,\"error\":\"too_many_requests\",\"error_description\":\"Rate limit exceeded\",\"response\":{\"status\":429,\"headers\":{\"Cache-Control\":\"no-store\",\"Retry-After\":\"42\"},\"body\":{\"error\":\"too_many_requests\",\"error_description\":\"Rate limit exceeded\"}}}",
        };
    }

    [Theory]
    [MemberData(nameof(Refusals))]
    public async Task ARefusalIsRelayedUnchangedAndTheHandlerDoesNotRun(string answer)
    {
        await using var app = new PoppyApp();
        app.Server.On(PoppyApp.VerifyPath, Reply.Json(200, answer));
        var relay = JsonDocument.Parse(answer).RootElement.GetProperty("response");
        foreach (var path in new[] { "/api/orders", "/mvc/orders" })
        {
            using var response = await app.SendAsync(HttpMethod.Get, path);
            await AssertRelayedAsync(relay.GetProperty("status").GetInt32(), relay.GetProperty("headers"), relay.GetProperty("body"), response, path);
        }
        Assert.Equal(0, app.Probe.HandlerCalls);
        Assert.Empty(app.Probe.Unhandled);
    }

    [Fact]
    public async Task ARefusalCanBeRelayedByHand()
    {
        await using var app = new PoppyApp();
        var answer = (string)Refusals().First()[0];
        app.Server.On(PoppyApp.VerifyPath, Reply.Json(200, answer));
        var relay = JsonDocument.Parse(answer).RootElement.GetProperty("response");
        using var refused = await app.SendAsync(HttpMethod.Get, "/by-hand?x=1");
        await AssertRelayedAsync(400, relay.GetProperty("headers"), relay.GetProperty("body"), refused, "by hand");
        Assert.Equal(Origin + "/by-hand", app.Server.Only.Json().GetProperty("url").GetString());

        app.Server.On(PoppyApp.VerifyPath, Reply.Json(Verified()));
        using var verified = await app.SendAsync(HttpMethod.Get, "/by-hand");
        Assert.Equal("usr_Q7c1vK", await verified.Content.ReadAsStringAsync());

        // Only a refusal has a response to relay.
        var context = new DefaultHttpContext();
        var who = await app.App.Services.GetRequiredService<LumoAuthClient>().Poppy.VerifyRequestAsync(new PoppyRequest("GET", Origin + "/", new Dictionary<string, string>()));
        await Assert.ThrowsAsync<ArgumentException>(() => context.Response.WritePoppyRefusalAsync(who));
        Assert.Null(context.GetPoppyVerification());
    }

    // ── SDK errors ────────────────────────────────────────────────────

    [Theory]
    [InlineData(401)]
    [InlineData(403)]
    [InlineData(404)]
    [InlineData(429)]
    [InlineData(500)]
    [InlineData(200)]
    [InlineData(0)]
    public async Task ARequestThatCannotBeVerifiedGets503AndNothingOfLumoAuthsAnswer(int status)
    {
        const string Secret = "internal detail that must stay inside";
        await using var app = new PoppyApp();
        switch (status)
        {
            case 0:
                app.Server.On(PoppyApp.VerifyPath, _ => throw new HttpRequestException(Secret));
                break;
            case 200:
                // A 200 answer that is neither a verified result nor a well-formed refusal.
                app.Server.On(PoppyApp.VerifyPath, Reply.Json(new { active = "true", client_id = Agent, note = Secret }));
                break;
            default:
                // 404 is what LumoAuth answers while the protocol is switched off for the organization.
                app.Server.On(PoppyApp.VerifyPath, Reply.Json(status, new { error = "about_this_application", error_description = Secret })
                    .Header("WWW-Authenticate", "Basic realm=\"Personal Agent Protocol\"")
                    .Header("Retry-After", "7"));
                break;
        }
        // The middleware's routes (minimal API and MVC) answer 503 with a fixed body, never 500.
        foreach (var path in new[] { "/api/orders", "/mvc/orders" })
        {
            using var response = await app.SendAsync(HttpMethod.Get, path);
            Assert.Equal(HttpStatusCode.ServiceUnavailable, response.StatusCode);
            var text = await response.Content.ReadAsStringAsync();
            Assert.Equal(PoppyHttpExtensions.UnavailableBody, text);
            Assert.Equal("application/json", response.Content.Headers.ContentType?.MediaType);
            Assert.Equal("no-store", response.Headers.CacheControl?.ToString());
            Assert.DoesNotContain(Secret, text);
            Assert.False(response.Headers.Contains("WWW-Authenticate"), "no challenge of LumoAuth's is relayed");
            Assert.False(response.Headers.Contains("Retry-After"), "no Retry-After of LumoAuth's is relayed");
        }
        Assert.Equal(0, app.Probe.HandlerCalls);
        Assert.Empty(app.Probe.Unhandled);

        // Code that calls VerifyRequestAsync by hand gets the exception, and nothing of it is relayed.
        using var byHand = await app.SendAsync(HttpMethod.Get, "/by-hand");
        Assert.Equal(HttpStatusCode.InternalServerError, byHand.StatusCode);
        Assert.Equal("", await byHand.Content.ReadAsStringAsync());
        Assert.IsAssignableFrom<LumoAuthException>(Assert.Single(app.Probe.Unhandled));
    }

    // ── MVC ───────────────────────────────────────────────────────────

    [Fact]
    public async Task ControllersUseTheAttributeAndAnActionReplacesItsController()
    {
        await using var app = new PoppyApp();
        app.Server.On(PoppyApp.VerifyPath, Reply.Json(Verified(Account)));

        using var list = await app.SendAsync(HttpMethod.Get, "/mvc/orders?page=2");
        Assert.Equal(HttpStatusCode.OK, list.StatusCode);
        Assert.Equal($"{Agent}|0193a5c2-7d1e-7c7a-9a52-3f0f2b6c9e11", await list.Content.ReadAsStringAsync());
        var body = app.Server.Last.Json();
        Assert.Equal(Origin + "/mvc/orders", body.GetProperty("url").GetString());
        Assert.Equal("orders:read", body.GetProperty("required_scope").GetString());
        Assert.False(body.TryGetProperty("resource", out _));
        Assert.False(body.TryGetProperty("allow_replay", out _));
        AssertPoppyCall(app.Server.Last);

        using var returned = await app.SendAsync(HttpMethod.Post, "/mvc/orders/ord_1042/return");
        Assert.Equal("ord_1042|4821", await returned.Content.ReadAsStringAsync());
        body = app.Server.Last.Json();
        Assert.Equal("POST", body.GetProperty("method").GetString());
        Assert.Equal(Origin + "/mvc/orders/ord_1042/return", body.GetProperty("url").GetString());
        Assert.Equal("orders:read orders:write", body.GetProperty("required_scope").GetString());
        Assert.Equal(Origin, body.GetProperty("resource").GetString());
        Assert.True(body.GetProperty("allow_replay").GetBoolean());
        Assert.Equal(2, app.Probe.HandlerCalls);
    }

    // ── configuration and the guard ───────────────────────────────────

    [Fact]
    public async Task AMissingOrMalformedPublicOriginStopsTheStart()
    {
        foreach (var origin in new[] { null, " ", "shop.example.com", "ftp://shop.example.com", "https://shop.example.com/?x=1", "https://user:pw@shop.example.com" })
        {
            var e = Assert.Throws<LumoAuthConfigException>(() => new PoppyApp(publicOrigin: origin));
            Assert.Contains("LumoAuth:Poppy:PublicOrigin", e.Message);
        }

        // Registered but never used: the options are still checked when the host starts.
        var builder = WebApplication.CreateBuilder(new WebApplicationOptions { EnvironmentName = Environments.Production });
        builder.WebHost.UseTestServer();
        builder.Logging.ClearProviders();
        builder.Services.AddLumoAuth(o => { o.BaseUrl = Url; o.OrgId = "acme"; o.ClientId = "shop-api"; o.ClientSecret = "s3cr3t"; })
            .AddPoppySessions(o => o.PublicOrigin = "not an address");
        await using var app = builder.Build();
        await Assert.ThrowsAsync<LumoAuthConfigException>(() => app.StartAsync());
    }

    [Fact]
    public void MissingClientCredentialsStopTheStart()
    {
        var e = Assert.Throws<LumoAuthConfigException>(() => new PoppyApp(config: new() { ["LumoAuth:ClientSecret"] = null }));
        Assert.Contains("poppy:verify", e.Message);
    }

    [Fact]
    public async Task AMarkedEndpointFailsClosedWhenTheMiddlewareDidNotRun()
    {
        await using var app = new PoppyApp(usePoppySessions: false);
        foreach (var path in new[] { "/api/orders", "/api/catalog", "/group/v1/cart/items", "/mvc/orders" })
        {
            using var response = await app.SendAsync(HttpMethod.Get, path);
            Assert.Equal(HttpStatusCode.InternalServerError, response.StatusCode);
        }
        Assert.Equal(0, app.Probe.HandlerCalls);
        Assert.Equal(4, app.Probe.Unhandled.Count);
        Assert.All(app.Probe.Unhandled, e => Assert.Contains("UsePoppySessions", Assert.IsType<InvalidOperationException>(e).Message));
        Assert.Empty(app.Server.Requests);
    }

    // ── contract vector ───────────────────────────────────────────────

    [Fact]
    public async Task ContractAnswerCasesThroughThePipeline()
    {
        if (ContractFiles.Dir() is null)
        {
            return; // sdk-contract is not checked out (set LUMO_SDK_CONTRACT); the inline cases above still run
        }
        var cases = ContractFiles.Load("vectors/poppy-verification.json").GetProperty("answer_cases");
        Assert.NotEqual(0, cases.GetArrayLength());
        foreach (var c in cases.EnumerateArray())
        {
            var name = c.GetProperty("name").GetString()!;
            var answer = c.GetProperty("answer");
            var expect = c.GetProperty("expect");
            await using var app = new PoppyApp();
            var reply = Reply.Json(answer.GetProperty("status").GetInt32(), answer.GetProperty("body").GetRawText());
            foreach (var header in answer.GetProperty("headers").EnumerateObject())
            {
                reply = reply.Header(header.Name, header.Value.GetString()!);
            }
            app.Server.On(PoppyApp.VerifyPath, reply);
            foreach (var path in new[] { "/api/orders", "/mvc/orders" })
            {
                using var response = await app.SendAsync(HttpMethod.Get, path);
                switch (expect.GetProperty("outcome").GetString())
                {
                    case "verified":
                        Assert.True(HttpStatusCode.OK == response.StatusCode, name);
                        Assert.StartsWith(expect.GetProperty("client_id").GetString() + "|", await response.Content.ReadAsStringAsync());
                        break;
                    case "refused":
                        var relay = expect.GetProperty("relay");
                        await AssertRelayedAsync(relay.GetProperty("status").GetInt32(), relay.GetProperty("headers"), relay.GetProperty("body"), response, name);
                        Assert.True(relay.GetProperty("content_type").GetString() == response.Content.Headers.ContentType?.ToString(), $"{name}: content type");
                        break;
                    default:
                        // An SDK error never reaches the personal agent: the middleware answers 503 with its own body.
                        Assert.Equal("error", expect.GetProperty("outcome").GetString());
                        Assert.True(HttpStatusCode.ServiceUnavailable == response.StatusCode, name);
                        Assert.Equal(PoppyHttpExtensions.UnavailableBody, await response.Content.ReadAsStringAsync());
                        Assert.DoesNotContain(AllHeaders(response).Keys, h => h is "WWW-Authenticate" or "Retry-After");
                        break;
                }
            }
            var verified = expect.GetProperty("outcome").GetString() == "verified";
            Assert.True((verified ? 2 : 0) == app.Probe.HandlerCalls, $"{name}: the handler runs only for a verified request");
            Assert.True(app.Probe.Unhandled.Count == 0, $"{name}: nothing is thrown on to the app's error handler");
        }
    }

    [Fact]
    public async Task ContractRequestCasesThroughThePipeline()
    {
        if (ContractFiles.Dir() is null)
        {
            return; // sdk-contract is not checked out (set LUMO_SDK_CONTRACT)
        }
        var cases = ContractFiles.Load("vectors/poppy-verification.json").GetProperty("request_cases");
        Assert.NotEqual(0, cases.GetArrayLength());
        foreach (var c in cases.EnumerateArray())
        {
            var name = c.GetProperty("name").GetString()!;
            var incoming = c.GetProperty("incoming");
            var options = new PoppyVerifyOptions();
            if (c.GetProperty("options").TryGetProperty("required_scope", out var scope))
            {
                options = scope.ValueKind == JsonValueKind.Array
                    ? options with { RequiredScopes = scope.EnumerateArray().Select(s => s.GetString()!).ToArray() }
                    : options with { RequiredScope = scope.GetString() };
            }
            if (c.GetProperty("options").TryGetProperty("resource", out var resource))
            {
                options = options with { Resource = resource.GetString() };
            }
            if (c.GetProperty("options").TryGetProperty("allow_replay", out var replay))
            {
                options = options with { AllowReplay = replay.GetBoolean() };
            }
            await using var app = new PoppyApp(publicOrigin: c.GetProperty("public_origin").GetString(), catchAll: options);
            app.Server.On(PoppyApp.VerifyPath, Reply.Json(Verified()));

            using var request = new HttpRequestMessage(new HttpMethod(incoming.GetProperty("method").GetString()!), incoming.GetProperty("target").GetString());
            foreach (var pair in incoming.GetProperty("headers").EnumerateArray())
            {
                var (header, value) = (pair[0].GetString()!, pair[1].GetString()!);
                if (header.Equals("Host", StringComparison.OrdinalIgnoreCase))
                {
                    request.Headers.Host = value;
                }
                else if (header.Equals("Content-Type", StringComparison.OrdinalIgnoreCase))
                {
                    request.Content = new StringContent("{}", Encoding.UTF8, value);
                }
                else
                {
                    Assert.True(request.Headers.TryAddWithoutValidation(header, value), $"{name}: header {header}");
                }
            }
            using var response = await app.Client.SendAsync(request);
            Assert.True(HttpStatusCode.OK == response.StatusCode, name);
            var call = app.Server.Only;
            AssertPoppyCall(call);
            Assert.True(JsonNode.DeepEquals(JsonNode.Parse(c.GetProperty("expected_body").GetRawText()), JsonNode.Parse(call.Body)),
                $"{name}: expected {c.GetProperty("expected_body").GetRawText()} but sent {call.Body}");
        }
    }

    // ── helpers ───────────────────────────────────────────────────────

    /// <summary>The call to LumoAuth carries the application's Basic credentials and nothing else.</summary>
    private static void AssertPoppyCall(Recorded call)
    {
        Assert.Equal("POST", call.Method);
        Assert.Equal(PoppyApp.VerifyPath, call.Path);
        Assert.Equal("Basic " + Convert.ToBase64String(Encoding.UTF8.GetBytes("shop-api:s3cr3t")), call.Header("Authorization"));
        Assert.Null(call.Header("X-API-Key"));
        Assert.Null(call.Header("Cookie"));
        Assert.StartsWith("application/json", call.Header("Content-Type"));
        Assert.False(call.Json().TryGetProperty("client_id", out _));
        Assert.False(call.Json().TryGetProperty("client_secret", out _));
        Assert.DoesNotContain("test-key", call.Body);
    }

    /// <summary>The response is exactly the refusal: its status, its headers and its body, with nothing added.</summary>
    private static async Task AssertRelayedAsync(int status, JsonElement headers, JsonElement body, HttpResponseMessage response, string name)
    {
        Assert.True(status == (int)response.StatusCode, $"{name}: status");
        var expected = headers.EnumerateObject().ToDictionary(h => h.Name, h => h.Value.GetString()!, StringComparer.OrdinalIgnoreCase);
        var text = await response.Content.ReadAsStringAsync();
        if (body.ValueKind == JsonValueKind.Null)
        {
            Assert.True(text.Length == 0, $"{name}: no body");
            Assert.True(response.Content.Headers.ContentType is null, $"{name}: no Content-Type");
        }
        else
        {
            Assert.True(JsonNode.DeepEquals(JsonNode.Parse(body.GetRawText()), JsonNode.Parse(text)), $"{name}: body {text}");
            expected["Content-Type"] = "application/json";
            expected["Content-Length"] = Encoding.UTF8.GetByteCount(text).ToString(System.Globalization.CultureInfo.InvariantCulture);
        }
        var actual = AllHeaders(response);
        Assert.True(expected.Count == actual.Count && expected.All(h => actual.TryGetValue(h.Key, out var value) && value == h.Value),
            $"{name}: expected headers [{string.Join("; ", expected.Select(h => h.Key + ": " + h.Value))}] but got [{string.Join("; ", actual.Select(h => h.Key + ": " + h.Value))}]");
    }

    private static Dictionary<string, string> AllHeaders(HttpResponseMessage response)
    {
        var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var header in response.Headers.NonValidated)
        {
            headers[header.Key] = header.Value.ToString();
        }
        foreach (var header in response.Content.Headers.NonValidated)
        {
            headers[header.Key] = header.Value.ToString();
        }
        return headers;
    }
}

/// <summary>What the handlers of <see cref="PoppyApp"/> did, and what the pipeline threw.</summary>
public sealed class PoppyProbe
{
    private int _handlerCalls;

    public int HandlerCalls => _handlerCalls;

    public List<Exception> Unhandled { get; } = new();

    public void Called() => Interlocked.Increment(ref _handlerCalls);
}

/// <summary>An MVC controller that personal agents call. The attribute on an action replaces the one on the controller.</summary>
[ApiController]
[Route("mvc/orders")]
[RequirePoppySession("orders:read")]
public sealed class PoppyOrdersController : ControllerBase
{
    private readonly PoppyProbe _probe;

    public PoppyOrdersController(PoppyProbe probe)
    {
        _probe = probe;
    }

    [HttpGet]
    public string List()
    {
        _probe.Called();
        var who = HttpContext.GetPoppyVerification()!;
        return $"{who.ClientId}|{who.Account?.Sub}";
    }

    [HttpPost("{id}/return")]
    [RequirePoppySession("orders:read", "orders:write", Resource = "https://shop.example.com", AllowReplay = true)]
    public string Return(string id)
    {
        _probe.Called();
        return $"{id}|{HttpContext.GetPoppyVerification()!.Session!.Id}";
    }
}

/// <summary>
/// An application with routes that personal agents call, wired to a <see cref="FakeServer"/>. It
/// runs in the Production environment with the standard exception handler, so an unhandled
/// exception becomes the plain 500 that a deployed application answers.
/// </summary>
public sealed class PoppyApp : IAsyncDisposable
{
    public const string VerifyPath = "/orgs/acme/api/v1/poppy/sessions/verify";

    public FakeServer Server { get; } = new();

    public PoppyProbe Probe { get; } = new();

    public WebApplication App { get; }

    public HttpClient Client { get; }

    public PoppyApp(string? publicOrigin = "https://shop.example.com", bool usePoppySessions = true, bool rawTargetHeader = false, PoppyVerifyOptions? catchAll = null, Dictionary<string, string?>? config = null)
    {
        var builder = WebApplication.CreateBuilder(new WebApplicationOptions { EnvironmentName = Environments.Production });
        builder.WebHost.UseTestServer();
        builder.Logging.ClearProviders();
        var settings = new Dictionary<string, string?>
        {
            ["LumoAuth:BaseUrl"] = Url,
            ["LumoAuth:OrgId"] = "acme",
            // An API key is configured too, to prove that the Poppy calls never send it.
            ["LumoAuth:ApiKey"] = "test-key",
            ["LumoAuth:ClientId"] = "shop-api",
            ["LumoAuth:ClientSecret"] = "s3cr3t",
            ["LumoAuth:Poppy:PublicOrigin"] = publicOrigin,
        };
        foreach (var (key, value) in config ?? new())
        {
            settings[key] = value;
        }
        builder.Configuration.AddInMemoryCollection(settings);
        builder.Services.AddLumoAuth(builder.Configuration);
        builder.Services.AddHttpClient(LumoAuthDefaults.HttpClientName).ConfigurePrimaryHttpMessageHandler(() => Server);
        builder.Services.AddSingleton(Probe);
        builder.Services.AddControllers().AddApplicationPart(typeof(PoppyApp).Assembly);
        App = builder.Build();
        App.UseExceptionHandler(handler => handler.Run(context =>
        {
            Probe.Unhandled.Add(context.Features.Get<IExceptionHandlerFeature>()!.Error);
            return Task.CompletedTask;
        }));
        if (rawTargetHeader)
        {
            App.Use((context, next) =>
            {
                context.Features.Get<IHttpRequestFeature>()!.RawTarget = context.Request.Headers["X-Test-Raw-Target"].ToString();
                return next(context);
            });
        }
        if (usePoppySessions)
        {
            App.UsePoppySessions();
        }
        if (catchAll is not null)
        {
            // One route for every method and path, for the request cases of the contract vector.
            App.Map("/{**path}", Describe).RequirePoppySession(catchAll);
            App.StartAsync().GetAwaiter().GetResult();
            Client = App.GetTestClient();
            return;
        }
        App.MapGet("/public", () => "home");
        App.MapGet("/api/catalog", Describe).RequirePoppySession();
        App.MapGet("/api/orders", Describe).RequirePoppySession("orders:read");
        App.MapPost("/api/orders/{id}/return", async (string id, HttpContext http) =>
        {
            Probe.Called();
            using var reader = new StreamReader(http.Request.Body);
            return $"{id}|{await reader.ReadToEndAsync()}";
        }).RequirePoppySession(new PoppyVerifyOptions { RequiredScopes = new[] { "orders:read", "orders:write" }, Resource = "https://shop.example.com", AllowReplay = true });
        App.MapGroup("/group/v1").RequirePoppySession().MapGet("/cart/{**rest}", Describe);
        App.MapMethods("/raw/{**rest}", new[] { "GET", "DELETE" }, Describe).RequirePoppySession();
        App.MapGet("/by-hand", async (HttpContext http, LumoAuthClient lumo) =>
        {
            var headers = http.Request.Headers.Select(h => new KeyValuePair<string, string>(h.Key, h.Value.ToString()));
            var who = await lumo.Poppy.VerifyRequestAsync("https://shop.example.com", http.Request.Method, http.Request.Path + http.Request.QueryString, headers);
            if (!who.Active)
            {
                await http.Response.WritePoppyRefusalAsync(who);
                return;
            }
            await http.Response.WriteAsync(who.UserId!);
        });
        App.MapControllers();
        // A branch with its own routing: inside it the path is relative to the mount point.
        App.Map("/mounted", branch =>
        {
            branch.UseRouting();
            if (usePoppySessions)
            {
                branch.UsePoppySessions();
            }
            branch.UseEndpoints(endpoints => endpoints.MapGet("/inner", (HttpContext http) =>
            {
                Probe.Called();
                return $"{http.Request.PathBase}|{http.Request.Path}";
            }).RequirePoppySession());
        });
        App.StartAsync().GetAwaiter().GetResult();
        Client = App.GetTestClient();
    }

    private string Describe(HttpContext http)
    {
        Probe.Called();
        var who = http.GetPoppyVerification()!;
        return $"{who.ClientId}|{who.UserId}|{who.Session!.Id}|{who.SignedIn}|{who.Account?.Sub}|{string.Join(",", who.Account?.Scopes ?? Array.Empty<string>())}";
    }

    public Task<HttpResponseMessage> SendAsync(HttpMethod method, string path, Dictionary<string, string>? headers = null, HttpContent? content = null)
    {
        var request = new HttpRequestMessage(method, path) { Content = content };
        request.Headers.TryAddWithoutValidation("Poppy-Session", "session.jwt");
        request.Headers.TryAddWithoutValidation("Poppy-Version", "1.0");
        foreach (var (name, value) in headers ?? new())
        {
            request.Headers.TryAddWithoutValidation(name, value);
        }
        return Client.SendAsync(request);
    }

    public async ValueTask DisposeAsync()
    {
        Client.Dispose();
        await App.StopAsync();
        await App.DisposeAsync();
    }
}

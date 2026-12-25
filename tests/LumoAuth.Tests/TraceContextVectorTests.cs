using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using LumoAuth.Jose;
using LumoAuth.Models;
using LumoAuth.Tests.Support;
using Xunit;
using static LumoAuth.Tests.Support.FakeServer;

namespace LumoAuth.Tests;

/// <summary>
/// <c>vectors/trace-context.json</c>: every request to LumoAuth carries a valid <c>traceparent</c> header, the value
/// comes from the first valid source, and one SDK call uses one trace ID.
/// </summary>
public sealed class TraceContextVectorTests
{
    private const string Api = "/orgs/acme/api/v1";
    private const string Pattern = "^[0-9a-f]{2}-[0-9a-f]{32}-[0-9a-f]{16}-[0-9a-f]{2}$";

    private readonly FakeServer _server = new();

    private static JsonElement Vector() => ContractFiles.Load("vectors/trace-context.json");

    private static string TraceId(Recorded request)
    {
        var header = request.Header("traceparent");
        Assert.NotNull(header);
        Assert.Matches(Pattern, header);
        return TraceContext.TraceIdOf(header)!;
    }

    /// <summary>A current span with the given trace ID, as OpenTelemetry or ASP.NET Core would have started it.</summary>
    private static Activity StartSpan(string traceId, string parentSpanId, bool sampled)
    {
        var activity = new Activity("test");
        activity.SetIdFormat(ActivityIdFormat.W3C);
        activity.SetParentId(ActivityTraceId.CreateFromString(traceId), ActivitySpanId.CreateFromString(parentSpanId), sampled ? ActivityTraceFlags.Recorded : ActivityTraceFlags.None);
        return activity.Start();
    }

    [SkippableFact]
    public async Task AValidValueIsSentTrimmedAndInLowerCase()
    {
        Skip.IfNot(ContractFiles.Dir() is not null, "sdk-contract not found");
        _server.On(Api + "/agents/ask", Reply.Json(new { allowed = true }));
        using var lumo = _server.NewClient();
        foreach (var testCase in Vector().GetProperty("valid").EnumerateArray())
        {
            var value = testCase.GetProperty("value").GetString()!;
            Assert.True(TraceContext.IsValid(value));
            Assert.Equal(testCase.GetProperty("trace_id").GetString(), TraceContext.TraceIdOf(value));
            _server.Reset();
            await lumo.Agents.AskAsync("a:b", null, new AgentCallOptions { Traceparent = value });
            var sentAs = testCase.TryGetProperty("sent_as", out var sent) ? sent.GetString() : value;
            Assert.Equal(sentAs, _server.Only.Header("traceparent"));
        }
    }

    [SkippableFact]
    public async Task AnInvalidValueIsIgnoredAndNeverSent()
    {
        Skip.IfNot(ContractFiles.Dir() is not null, "sdk-contract not found");
        _server.On(Api + "/agents/ask", Reply.Json(new { allowed = true }));
        foreach (var value in Vector().GetProperty("invalid").EnumerateArray().Select(v => v.GetString()!))
        {
            Assert.False(TraceContext.IsValid(value));
            Assert.Null(TraceContext.TraceIdOf(value));
            // As the option of a call, as the answer of the provider and as a preset header.
            foreach (var lumo in new[]
                     {
                         _server.NewClient(),
                         _server.NewClient(configure: o => o.TraceparentProvider = () => value),
                         _server.NewClient(configure: o => o.DefaultHeaders["traceparent"] = value),
                     })
            {
                _server.Reset();
                await lumo.Agents.AskAsync("a:b", null, new AgentCallOptions { Traceparent = value });
                var sent = _server.Only;
                Assert.Matches("^00-[0-9a-f]{32}-[0-9a-f]{16}-00$", sent.Header("traceparent"));
                Assert.Null(sent.Header("X-Injected"));
                lumo.Dispose();
            }
        }
        Assert.Null(TraceContext.TraceIdOf(null));
    }

    [SkippableFact]
    public void TheValueOfASpanIsBuiltByTheSdk()
    {
        Skip.IfNot(ContractFiles.Dir() is not null, "sdk-contract not found");
        foreach (var testCase in Vector().GetProperty("from_span").EnumerateArray())
        {
            var expected = testCase.GetProperty("header").ValueKind == JsonValueKind.Null ? null : testCase.GetProperty("header").GetString();
            var traceId = testCase.GetProperty("trace_id").GetString()!;
            var spanId = testCase.GetProperty("span_id").GetString()!;
            var sampled = testCase.GetProperty("sampled").GetBoolean();
            Assert.Equal(expected, TraceContext.FromSpan(traceId, spanId, sampled));
            if (expected is not null)
            {
                using var activity = StartSpan(traceId, spanId, sampled);
                var header = TraceContext.FromActivity(Activity.Current);
                Assert.Equal($"00-{traceId}-{activity.SpanId.ToHexString()}-{(sampled ? "01" : "00")}", header);
            }
        }
        Assert.Null(TraceContext.FromActivity(null));
        // A span with the older hierarchical ID format has no W3C IDs: the SDK starts a trace.
        var old = new Activity("old");
        old.SetIdFormat(ActivityIdFormat.Hierarchical);
        using (old.Start())
        {
            Assert.Null(TraceContext.FromActivity(Activity.Current));
        }
    }

    [SkippableFact]
    public void ATraceThatTheSdkStartsIsRandomAndNotSampled()
    {
        Skip.IfNot(ContractFiles.Dir() is not null, "sdk-contract not found");
        var pattern = Vector().GetProperty("started").GetProperty("pattern").GetString()!;
        var first = TraceContext.NewTraceparent();
        var second = TraceContext.NewTraceparent();
        Assert.Matches(pattern, first);
        Assert.Matches(pattern, second);
        Assert.NotEqual(TraceContext.TraceIdOf(first), TraceContext.TraceIdOf(second));
    }

    [SkippableFact]
    public async Task TheFirstValidSourceGivesTheValue()
    {
        Skip.IfNot(ContractFiles.Dir() is not null, "sdk-contract not found");
        _server.On(Api + "/agents/ask", Reply.Json(new { allowed = true }));
        foreach (var testCase in Vector().GetProperty("precedence_cases").EnumerateArray())
        {
            string? Text(string name) => testCase.GetProperty(name).ValueKind == JsonValueKind.String ? testCase.GetProperty(name).GetString() : null;
            var provider = Text("provider");
            var providerCalls = 0;
            using var lumo = _server.NewClient(configure: o =>
            {
                if (provider is not null)
                {
                    o.TraceparentProvider = () => { providerCalls++; return provider; };
                }
            });
            var span = testCase.GetProperty("span");
            using var activity = span.ValueKind == JsonValueKind.Object
                ? StartSpan(span.GetProperty("trace_id").GetString()!, span.GetProperty("span_id").GetString()!, span.GetProperty("sampled").GetBoolean())
                : null;
            Assert.Equal(activity, Activity.Current);
            _server.Reset();

            await lumo.Agents.AskAsync("a:b", null, new AgentCallOptions { Traceparent = Text("call_argument") });

            var sent = TraceId(_server.Only);
            var expected = testCase.GetProperty("sent_trace_id").GetString();
            if (expected == "new")
            {
                Assert.Matches("^00-[0-9a-f]{32}-[0-9a-f]{16}-00$", _server.Only.Header("traceparent"));
            }
            else
            {
                Assert.Equal(expected, sent);
            }
            if (provider is not null && TraceContext.IsValid(Text("call_argument")))
            {
                Assert.Equal(0, providerCalls);
            }
            if (activity is not null && sent == activity.TraceId.ToHexString())
            {
                // From a span: the span is the parent, and the flags say that it is recorded.
                Assert.Equal($"00-{sent}-{activity.SpanId.ToHexString()}-01", _server.Only.Header("traceparent"));
            }
        }
    }

    [Fact]
    public async Task EveryRequestToLumoAuthCarriesTheHeader()
    {
        _server.On(Api + "/oauth/token", Reply.Json(new { access_token = "tok", token_type = "Bearer", expires_in = 3600 }));
        _server.On(Api + "/agents/ask", Reply.Json(new { allowed = true }));
        _server.On(Api + "/oauth/userinfo", Reply.Json(new { sub = "agent:1", capabilities = new[] { "a:b" } }));
        _server.On(Api + "/agents/me/usage", Reply.Json(new { recorded = new { tokens = 10, cost_usd = 0 }, budget = new { exhausted = false } }));
        _server.On("/api/v1/authz/check", Reply.Json(new { allowed = true }));
        using var agent = _server.NewAgent();
        using var lumo = _server.NewClient();

        await agent.AskAsync("a:b");
        await agent.CapabilitiesAsync();
        await agent.ReportUsageAsync(10);
        await lumo.Permissions.CheckAsync("documents:read");
        await Assert.ThrowsAnyAsync<Exception>(() => lumo.Jit.StatusAsync("req_1"));
        await lumo.Auth.TokenExchangeAsync(new TokenExchangeRequest("subject-token"));
        using (await lumo.RequestRawAsync("GET", "/orgs/acme/api/v1/anything")) { }

        Assert.True(_server.Requests.Count >= 8);
        Assert.All(_server.Requests, request => Assert.Matches(Pattern, request.Header("traceparent")));
        // The first call of the agent made a token request and the Ask request: one call, one trace ID.
        Assert.Equal(Api + "/oauth/token", _server.Requests[0].Path);
        Assert.Equal(TraceId(_server.Requests[0]), TraceId(_server.Requests[1]));
        Assert.NotEqual(TraceId(_server.Requests[1]), TraceId(_server.Requests[2]));
    }

    [Fact]
    public async Task OneCallUsesOneTraceIdForEveryRequest()
    {
        // require: the create request, every poll and the redemption.
        var polls = 0;
        _server.On(Api + "/agents/me/approvals", Reply.Json(new { approval_token = "tok_1", status = "pending" }));
        _server.On(Api + "/agents/me/approvals/tok_1/status", _ => Reply.Json(new { status = ++polls < 3 ? "pending" : "approved" }));
        _server.On(Api + "/agents/me/approvals/tok_1/redeem", Reply.Json(new { redeemed = true, use = 1, max_uses = 1, uses_remaining = 0 }));
        using var lumo = _server.NewClient();
        lumo.Approvals.TimeProvider = new ManualTimeProvider();
        var request = new ApprovalRequest { TaskId = "t-1", Reason = "Wire $4,500", OnBehalfOf = "ada@acme.com" };
        await lumo.Approvals.RequireAsync(request);
        Assert.Equal(5, _server.Requests.Count);
        Assert.EndsWith("/redeem", _server.Last.Path);
        var first = _server.Requests.Select(TraceId).Distinct().ToArray();
        Assert.Single(first);
        // Each request has its own parent ID.
        Assert.Equal(5, _server.Requests.Select(r => r.Header("traceparent")).Distinct().Count());

        // A second call starts another trace.
        _server.Reset();
        polls = 0;
        await lumo.Approvals.RequestAndWaitAsync(request);
        var second = _server.Requests.Select(TraceId).Distinct().ToArray();
        Assert.Single(second);
        Assert.NotEqual(first[0], second[0]);

        // Inside a scope several calls share the trace of the scope.
        var mine = TraceContext.NewTraceparent();
        _server.Reset();
        polls = 0;
        using (TraceContext.Begin(mine))
        {
            await lumo.Approvals.RequireAsync(request);
            await lumo.Approvals.StatusAsync("tok_1");
        }
        Assert.Equal(new[] { TraceContext.TraceIdOf(mine) }, _server.Requests.Select(TraceId).Distinct());
        _server.Reset();
        await lumo.Approvals.StatusAsync("tok_1");
        Assert.NotEqual(TraceContext.TraceIdOf(mine), TraceId(_server.Only));
    }

    [Fact]
    public async Task TheJitTaskAndADpopNonceRetryKeepTheTraceId()
    {
        _server.On(Api + "/jit/task", Reply.Json(new { task_id = "task_1" }));
        _server.On(Api + "/jit/request", Reply.Json(new { request_id = "req_1", status = "pending" }));
        _server.On(Api + "/jit/request/req_1/status", Reply.Json(new { request_id = "req_1", status = "approved" }));
        _server.On(Api + "/jit/request/req_1/token", Reply.Json(new { access_token = "jit-token", expires_in = 300 }));
        _server.On(Api + "/jit/task/task_1/complete", Reply.Empty(204));
        using var agent = _server.NewAgent();
        await using (var jit = new JitContext(agent) { TimeProvider = new ManualTimeProvider() })
        {
            await jit.CreateTaskAsync();
            var permission = await jit.RequestPermissionAsync(new { type = "file_access" });
            await jit.TokenAsync(permission.RequestId);
        }
        Assert.True(_server.Requests.Count >= 6, string.Join(", ", _server.Requests.Select(r => r.Path)));
        Assert.Single(_server.Requests.Select(TraceId).Distinct());

        // A retry after use_dpop_nonce carries the same trace ID, and the header is not part of the proof.
        var server = new FakeServer();
        var attempts = 0;
        server.On(Api + "/oauth/token", _ => ++attempts == 1
            ? Reply.Json(400, new { error = "use_dpop_nonce" }).Header("DPoP-Nonce", "nonce-1")
            : Reply.Json(new { access_token = "tok", token_type = "DPoP", expires_in = 3600 }));
        using var bound = server.NewAgent(configure: o => o.Dpop = DpopProofSigner.Generate());
        await bound.AuthenticateAsync();
        Assert.Equal(2, server.Requests.Count);
        Assert.Equal(TraceId(server.Requests[0]), TraceId(server.Requests[1]));
        Assert.DoesNotContain("trace", Jwt.Claims(server.Requests[1].Header("DPoP")!).GetRawText(), StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task AHeaderForAnotherHostIsTheCallersAndTheSdkAddsNone()
    {
        using var agent = _server.NewAgent();
        var jit = new JitContext(agent);
        using (await jit.CallAsync("jit-token", "GET", "http://files.example.test/reports/q3")) { }
        Assert.Null(_server.Last.Header("traceparent"));

        // A valid header that the caller set for LumoAuth is kept as it is.
        _server.On(Api + "/agents/ask", Reply.Json(new { allowed = true }));
        var preset = "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01";
        using var lumo = _server.NewClient(configure: o => o.DefaultHeaders["traceparent"] = preset);
        using (StartSpan("55555555555555555555555555555555", "6666666666666666", true))
        {
            await lumo.Agents.AskAsync("a:b");
        }
        Assert.Equal(preset, _server.Last.Header("traceparent"));
    }

    [Fact]
    public async Task ARealHttpClientSendsExactlyOneHeader()
    {
        // HttpClient's own diagnostics add a traceparent header for the current span. The SDK's header is already
        // there, so the request carries one header and not two. Checked on the wire with a local listener.
        var probe = new TcpListener(IPAddress.Loopback, 0);
        probe.Start();
        var port = ((IPEndPoint)probe.LocalEndpoint).Port;
        probe.Stop();
        using var listener = new HttpListener();
        listener.Prefixes.Add($"http://127.0.0.1:{port}/");
        try
        {
            listener.Start();
        }
        catch (HttpListenerException)
        {
            return; // no local socket in this environment
        }
        var received = new List<string[]>();
        var serving = Task.Run(async () =>
        {
            for (var i = 0; i < 2; i++)
            {
                var context = await listener.GetContextAsync();
                received.Add(context.Request.Headers.GetValues("traceparent") ?? Array.Empty<string>());
                var body = "{\"allowed\":true}"u8.ToArray();
                context.Response.ContentType = "application/json";
                await context.Response.OutputStream.WriteAsync(body);
                context.Response.Close();
            }
        });
        using var http = new HttpClient(); // HttpClientHandler, with the platform's diagnostics handler
        using var lumo = new LumoAuthClient(new LumoAuthOptions { BaseUrl = $"http://127.0.0.1:{port}", OrgId = "acme", ApiKey = "test-key", HttpClient = http });

        using (var activity = StartSpan("4bf92f3577b34da6a3ce929d0e0e4736", "00f067aa0ba902b7", true))
        {
            await lumo.Agents.AskAsync("a:b");
        }
        await lumo.Agents.AskAsync("a:b");
        await serving;

        Assert.Equal(2, received.Count);
        Assert.Single(received[0]);
        Assert.DoesNotContain(",", received[0][0]);
        Assert.Equal("4bf92f3577b34da6a3ce929d0e0e4736", TraceContext.TraceIdOf(received[0][0]));
        Assert.Single(received[1]);
        Assert.Matches("^00-[0-9a-f]{32}-[0-9a-f]{16}-00$", received[1][0]);
    }
}

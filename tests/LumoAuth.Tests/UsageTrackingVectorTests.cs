using System.Text.Json;
using System.Text.Json.Nodes;
using LumoAuth.Errors;
using LumoAuth.Tests.Support;
using Xunit;
using static LumoAuth.Tests.Support.FakeServer;

namespace LumoAuth.Tests;

/// <summary><c>vectors/usage-tracking.json</c>: usage tracking is off by default, and what it reports when it is on.</summary>
public sealed class UsageTrackingVectorTests
{
    private const string Path = "/orgs/acme/api/v1/agents/me/usage";
    private const string Ok = "{\"recorded\":{\"tokens\":1,\"cost_usd\":0},\"budget\":{\"exhausted\":false}}";

    private readonly FakeServer _server = new();

    private static JsonElement Vector() => ContractFiles.Load("vectors/usage-tracking.json");

    private IEnumerable<Recorded> Reports => _server.Requests.Where(r => r.Path == Path);

    /// <summary>A clock that the test sets by hand.</summary>
    private sealed class SetClock : TimeProvider
    {
        private readonly DateTimeOffset _start = new(2026, 12, 24, 10, 0, 0, TimeSpan.Zero);

        public double Seconds { get; set; }

        public override DateTimeOffset GetUtcNow() => _start.AddSeconds(Seconds);
    }

    [SkippableFact]
    public async Task TrackingIsOffByDefaultAndOnOnlyForTheValuesOfTheVector()
    {
        Skip.IfNot(ContractFiles.Dir() is not null, "sdk-contract not found");
        var vector = Vector().GetProperty("switch");
        Assert.False(vector.GetProperty("default").GetBoolean());
        var name = vector.GetProperty("env").GetString()!;
        var before = Environment.GetEnvironmentVariable(name);
        try
        {
            Environment.SetEnvironmentVariable(name, null);
            using (var agent = _server.NewAgent())
            {
                Assert.False(agent.ReportsUsage);
                // Off: no total, no request, also not from flush or from a large count.
                agent.TrackUsage(250_000, 1.5);
                agent.TrackUsage(new { usage = new { total_tokens = 10 } });
                Assert.Equal(0, agent.PendingUsageTokens);
                Assert.Null(await agent.FlushUsageAsync());
                // A mistake still shows.
                Assert.Throws<LumoAuthValidationException>(() => agent.TrackUsage(-1));
                Assert.Throws<LumoAuthValidationException>(() => agent.TrackUsage(1, -0.5));
                Assert.Throws<LumoAuthValidationException>(() => agent.TrackUsage(1, double.NaN));
            }
            Assert.Empty(_server.Requests);

            foreach (var value in vector.GetProperty("env_values_on").EnumerateArray().Select(v => v.GetString()))
            {
                Environment.SetEnvironmentVariable(name, value);
                using var agent = _server.NewAgent();
                Assert.True(agent.ReportsUsage, value);
                // The option has priority over the environment.
                using var off = _server.NewAgent(configure: o => o.ReportUsage = false);
                Assert.False(off.ReportsUsage);
            }
            foreach (var value in vector.GetProperty("env_values_off").EnumerateArray().Select(v => v.GetString()))
            {
                Environment.SetEnvironmentVariable(name, value);
                using var agent = _server.NewAgent();
                Assert.False(agent.ReportsUsage, value);
                using var on = _server.NewAgent(configure: o => o.ReportUsage = true);
                Assert.True(on.ReportsUsage);
            }
        }
        finally
        {
            Environment.SetEnvironmentVariable(name, before);
        }
    }

    [SkippableFact]
    public void TheTokenCountComesFromTheUsageMembersOfAnAnswer()
    {
        Skip.IfNot(ContractFiles.Dir() is not null, "sdk-contract not found");
        var ran = 0;
        foreach (var testCase in Vector().GetProperty("tokens_from_cases").EnumerateArray())
        {
            var answer = testCase.GetProperty("answer");
            var expected = testCase.GetProperty("tokens").GetInt64();
            if (answer.ValueKind == JsonValueKind.Null)
            {
                Assert.Equal(expected, UsageTracker.TokensFrom(null));
            }
            else
            {
                // As a JSON element, as a JSON node and as a dictionary.
                Assert.Equal(expected, UsageTracker.TokensFrom(answer));
                Assert.Equal(expected, UsageTracker.TokensFrom(JsonNode.Parse(answer.GetRawText())));
                Assert.Equal(expected, UsageTracker.TokensFrom(JsonSerializer.Deserialize<Dictionary<string, object?>>(answer.GetRawText())));
            }
            ran++;
        }
        Assert.True(ran >= 10);

        // Objects of a program: a member name matches whatever its case and its underscores.
        Assert.Equal(1234, UsageTracker.TokensFrom(new { usage = new { total_tokens = 1234 } }));
        Assert.Equal(1234, UsageTracker.TokensFrom(new { Usage = new { TotalTokens = 1234L } }));
        Assert.Equal(1020, UsageTracker.TokensFrom(new { Usage = new { InputTokens = 900, OutputTokens = 120 } }));
        Assert.Equal(57, UsageTracker.TokensFrom(new Dictionary<string, object?> { ["usage"] = new Dictionary<string, object?> { ["prompt_tokens"] = 50, ["completion_tokens"] = 7 } }));
        // The answer types of .NET libraries.
        Assert.Equal(77, UsageTracker.TokensFrom(new { Usage = new { TotalTokenCount = 77 } }));
        Assert.Equal(30, UsageTracker.TokensFrom(new { Usage = new { InputTokenCount = 10, OutputTokenCount = 20 } }));
        Assert.Equal(77, UsageTracker.TokensFrom(new { UsageMetadata = new { TotalTokenCount = 77 } }));
        // Not a usage form: text, a negative count, a fraction.
        Assert.Equal(0, UsageTracker.TokensFrom("usage"));
        Assert.Equal(0, UsageTracker.TokensFrom(42));
        Assert.Equal(0, UsageTracker.TokensFrom(new { usage = new { total_tokens = -1 } }));
        Assert.Equal(0, UsageTracker.TokensFrom(new { usage = new { total_tokens = 1.5 } }));
        Assert.Equal(0, UsageTracker.TokensFrom(new { usage = "many" }));
    }

    [SkippableFact]
    public async Task TheSequenceOfTheVector()
    {
        Skip.IfNot(ContractFiles.Dir() is not null, "sdk-contract not found");
        var clock = new SetClock();
        var status = 200;
        _server.On(Path, _ => status == 200 ? Reply.Json(Ok) : Reply.Json(status, new { error = "unavailable" }));
        using var agent = _server.NewAgent(configure: o => o.ReportUsage = true);
        agent.UsageClock = clock;
        await agent.AuthenticateAsync();
        foreach (var step in Vector().GetProperty("sequence").GetProperty("steps").EnumerateArray())
        {
            clock.Seconds = step.GetProperty("t").GetDouble();
            status = step.TryGetProperty("answer_status", out var answer) ? answer.GetInt32() : 200;
            var call = step.GetProperty("call").GetString()!;
            var before = Reports.Count();
            if (call.StartsWith("track(", StringComparison.Ordinal))
            {
                agent.TrackUsage(long.Parse(call[6..^1], System.Globalization.CultureInfo.InvariantCulture));
                await agent.UsageReportInFlight; // a failed report does not throw from here either
            }
            else if (status == 200)
            {
                await agent.FlushUsageAsync();
            }
            else
            {
                await Assert.ThrowsAnyAsync<LumoAuthException>(() => agent.FlushUsageAsync());
            }
            var request = step.GetProperty("request");
            if (request.ValueKind == JsonValueKind.Null)
            {
                Assert.Equal(before, Reports.Count());
            }
            else
            {
                Assert.Equal(before + 1, Reports.Count());
                Assert.True(JsonNode.DeepEquals(JsonNode.Parse(request.GetRawText()), JsonNode.Parse(Reports.Last().Body)), Reports.Last().Body);
            }
            Assert.Equal(step.GetProperty("pending_tokens").GetInt64(), agent.PendingUsageTokens);
        }
    }

    [Fact]
    public async Task AFailedReportWaitsSixtySecondsAndFlushAlwaysTries()
    {
        var clock = new SetClock();
        var status = 503;
        _server.On(Path, _ => status == 200 ? Reply.Json(Ok) : Reply.Json(status, new { error = "x" }));
        using var agent = _server.NewAgent(configure: o => o.ReportUsage = true);
        agent.UsageClock = clock;
        await agent.AuthenticateAsync();

        // 100000 pending tokens are reported at once.
        agent.TrackUsage(99_999);
        await agent.UsageReportInFlight;
        Assert.Empty(Reports);
        agent.TrackUsage(1, 0.25);
        await agent.UsageReportInFlight;
        Assert.Single(Reports);
        Assert.Equal(100_000, agent.PendingUsageTokens);

        // No automatic attempt for 60 seconds after the failure.
        clock.Seconds = 59;
        agent.TrackUsage(5);
        await agent.UsageReportInFlight;
        Assert.Single(Reports);
        clock.Seconds = 61;
        agent.TrackUsage(5);
        await agent.UsageReportInFlight;
        Assert.Equal(2, Reports.Count());
        Assert.Equal(100_010, Reports.Last().Json().GetProperty("tokens").GetInt64());
        Assert.Equal(0.25, Reports.Last().Json().GetProperty("cost_usd").GetDouble());

        // Flush tries at once and throws. A 400 answer drops the total.
        await Assert.ThrowsAnyAsync<LumoAuthApiException>(() => agent.FlushUsageAsync());
        Assert.Equal(100_010, agent.PendingUsageTokens);
        status = 400;
        await Assert.ThrowsAnyAsync<LumoAuthApiException>(() => agent.FlushUsageAsync());
        Assert.Equal(0, agent.PendingUsageTokens);
        status = 200;
        Assert.Null(await agent.FlushUsageAsync());
        Assert.Equal(4, Reports.Count());

        // A transport error keeps the total, and track never throws for it.
        _server.On(Path, _ => throw new HttpRequestException("connection refused"));
        agent.TrackUsage(200_000);
        await agent.UsageReportInFlight;
        Assert.Equal(200_000, agent.PendingUsageTokens);
    }

    [Fact]
    public async Task TheExplicitReportAndTheEndOfTheAgentWork()
    {
        _server.On(Path, Reply.Json(Ok));
        // The explicit call works with tracking off.
        using (var off = _server.NewAgent())
        {
            await off.ReportUsageAsync(10);
            Assert.Single(Reports);
        }
        _server.Reset();
        // The pending total is reported when the agent is disposed, in both forms.
        await using (var agent = _server.NewAgent(configure: o => o.ReportUsage = true))
        {
            agent.TrackUsage(new { usage = new { input_tokens = 900, output_tokens = 120 } }, 0.01);
            Assert.Empty(Reports);
        }
        Assert.Equal(1020, Reports.Single().Json().GetProperty("tokens").GetInt64());
        _server.Reset();
        using (var agent = _server.NewAgent(configure: o => o.ReportUsage = true))
        {
            int? fromALibrary = 7;
            agent.TrackUsage(fromALibrary);
            Assert.Equal(7, agent.PendingUsageTokens);
            Assert.Throws<LumoAuthValidationException>(() => agent.TrackUsage((int?)-1));
        }
        Assert.Equal(7, Reports.Single().Json().GetProperty("tokens").GetInt64());
        // The body holds the two numbers and nothing else.
        Assert.Equal(new[] { "cost_usd", "tokens" }, Reports.Single().Json().EnumerateObject().Select(p => p.Name).OrderBy(n => n, StringComparer.Ordinal));
    }
}

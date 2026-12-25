using System.Text.Json;
using System.Text.Json.Nodes;
using LumoAuth.Errors;
using LumoAuth.Models;
using LumoAuth.Tests.Support;
using Xunit;
using static LumoAuth.Tests.Support.FakeServer;

namespace LumoAuth.Tests;

/// <summary><c>vectors/tool-call-receipts.json</c>: the digest of the arguments, the body, the checks and the requests of 50.</summary>
public sealed class ToolCallReceiptsVectorTests
{
    private const string Path = "/orgs/acme/api/v1/agents/me/tool-calls";

    private readonly FakeServer _server = new();

    private static JsonElement Vector() => ContractFiles.Load("vectors/tool-call-receipts.json");

    /// <summary>A receipt from the members of a vector entry. A value outside an enum becomes a value that is not defined.</summary>
    private static ToolCallReceipt Receipt(JsonElement entry)
    {
        string? Text(string name) => entry.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;
        var decision = Enum.TryParse<ToolCallDecision>(Text("decision"), ignoreCase: true, out var parsed) ? parsed : (ToolCallDecision)99;
        ToolCallOutcome? outcome = Text("outcome") switch
        {
            null => null,
            "succeeded" => ToolCallOutcome.Succeeded,
            "failed" => ToolCallOutcome.Failed,
            "not_run" => ToolCallOutcome.NotRun,
            _ => (ToolCallOutcome)99,
        };
        var receipt = entry.TryGetProperty("arguments", out var arguments)
            ? ToolCallReceipt.ForCall(Text("tool")!, decision, arguments)
            : new ToolCallReceipt { Tool = Text("tool")!, Decision = decision, ArgumentsSha256Digest = Text("arguments_sha256") };
        return receipt with
        {
            ServerId = Text("server_id"),
            Outcome = outcome,
            DurationMs = entry.TryGetProperty("duration_ms", out var duration) ? duration.GetInt64() : null,
            AuditId = Text("audit_id"),
            OccurredAt = Text("occurred_at") is { } at ? DateTimeOffset.Parse(at, System.Globalization.CultureInfo.InvariantCulture) : DateTimeOffset.UtcNow,
            ErrorCode = Text("error_code"),
            ActionId = Text("action_id"),
            TaskId = Text("task_id"),
            Traceparent = Text("traceparent"),
        };
    }

    [SkippableFact]
    public void TheDigestIsThatOfTheCanonicalJson()
    {
        Skip.IfNot(ContractFiles.Dir() is not null, "sdk-contract not found");
        var vector = Vector();
        var ran = 0;
        foreach (var testCase in vector.GetProperty("digest_cases").EnumerateArray())
        {
            object? arguments = testCase.TryGetProperty("arguments_json", out var text)
                ? JsonDocument.Parse(text.GetString()!).RootElement
                : testCase.GetProperty("arguments").ValueKind == JsonValueKind.Null ? null : testCase.GetProperty("arguments");
            Assert.Equal(testCase.GetProperty("canonical").GetString(), ToolCallReceipt.CanonicalJson(arguments));
            Assert.Equal(testCase.GetProperty("sha256").GetString(), ToolCallReceipt.ArgumentsSha256(arguments));
            ran++;
        }
        Assert.True(ran >= 10);

        // The same arguments as objects of the program give the same digest.
        Assert.Equal(
            "a987feab6a75933260e1d4d458c1b98621809d821bc8cb92b6c228ec0f3abe79",
            ToolCallReceipt.ArgumentsSha256(new Dictionary<string, object?> { ["to"] = "alex@example.com", ["subject"] = "Report", ["amount"] = 4500, ["urgent"] = false }));
        Assert.Equal(
            "a987feab6a75933260e1d4d458c1b98621809d821bc8cb92b6c228ec0f3abe79",
            ToolCallReceipt.ArgumentsSha256(new { urgent = false, to = "alex@example.com", amount = 4500.0m, subject = "Report" }));

        // A value with no JSON form.
        var unserializable = vector.GetProperty("unserializable");
        var cycle = new Dictionary<string, object?>();
        cycle["self"] = cycle;
        foreach (var value in new object[] { new { ratio = double.NaN }, new { big = double.PositiveInfinity }, cycle, new { handle = (Action)(() => { }) } })
        {
            Assert.Equal(unserializable.GetProperty("canonical").GetString(), ToolCallReceipt.CanonicalJson(value));
            Assert.Equal(unserializable.GetProperty("sha256").GetString(), ToolCallReceipt.ArgumentsSha256(value));
        }
    }

    [Theory]
    [InlineData(0d, "0")]
    [InlineData(4500d, "4500")]
    [InlineData(-12.5d, "-12.5")]
    [InlineData(0.1d, "0.1")]
    [InlineData(0.000001d, "0.000001")]
    [InlineData(0.0000001d, "1e-7")]
    [InlineData(1.5e-7d, "1.5e-7")]
    [InlineData(1e21d, "1e+21")]
    [InlineData(1e20d, "100000000000000000000")]
    [InlineData(1.2345678901234568e20d, "123456789012345680000")]
    [InlineData(9007199254740993d, "9007199254740992")]
    [InlineData(123.456d, "123.456")]
    [InlineData(5e-324d, "5e-324")]
    [InlineData(1.7976931348623157e308d, "1.7976931348623157e+308")]
    public void ANumberIsWrittenAsJavaScriptWritesIt(double value, string expected)
    {
        Assert.Equal(expected, ToolCallReceipt.EcmaNumber(value));
    }

    [SkippableFact]
    public async Task TheBodyHasOnlyTheMembersThatHaveAValue()
    {
        Skip.IfNot(ContractFiles.Dir() is not null, "sdk-contract not found");
        var vector = Vector();
        using var agent = _server.NewAgent();
        foreach (var name in new[] { "body_case", "linked_case" })
        {
            var testCase = vector.GetProperty(name);
            _server.On(Path, Reply.Json(testCase.TryGetProperty("answer", out var answer) ? answer.GetRawText() : "{\"recorded\":1}"));
            var recorded = await agent.ReportToolCallsAsync(testCase.GetProperty("input").EnumerateArray().Select(Receipt));
            Assert.Equal(testCase.TryGetProperty("result", out var result) ? result.GetInt32() : 1, recorded);
            Assert.Equal("POST", _server.Last.Method);
            Assert.True(JsonNode.DeepEquals(JsonNode.Parse(testCase.GetProperty("body").GetRawText()), JsonNode.Parse(_server.Last.Body)), _server.Last.Body);
            Assert.DoesNotContain("null", _server.Last.Body);
            Assert.DoesNotContain("acme/api", _server.Last.Body); // the arguments never leave the machine
        }
        Assert.Equal("Bearer agent-token", _server.Last.Header("Authorization"));

        // The time defaults to the creation of the receipt, in UTC with a Z.
        var before = DateTimeOffset.UtcNow.AddSeconds(-1);
        var body = new ToolCallReceipt { Tool = "t", Decision = ToolCallDecision.Allowed }.ToBody();
        var at = DateTimeOffset.Parse((string)body["occurred_at"]!, System.Globalization.CultureInfo.InvariantCulture);
        Assert.EndsWith("Z", (string)body["occurred_at"]!);
        Assert.InRange(at, before, DateTimeOffset.UtcNow.AddSeconds(1));
        Assert.False(body.ContainsKey("outcome"));
        // The receipt type has no member for arguments or a result.
        Assert.DoesNotContain(typeof(ToolCallReceipt).GetProperties(), p => p.Name is "Arguments" or "Result" or "Error" or "ErrorMessage");
    }

    [SkippableFact]
    public async Task AnInvalidReceiptIsRefusedBeforeAnyRequest()
    {
        Skip.IfNot(ContractFiles.Dir() is not null, "sdk-contract not found");
        _server.On(Path, Reply.Json(new { recorded = 1 }));
        using var lumo = _server.NewClient();
        var valid = new ToolCallReceipt { Tool = "t", Decision = ToolCallDecision.Allowed };
        var ran = 0;
        foreach (var testCase in Vector().GetProperty("invalid_receipts").EnumerateArray())
        {
            var receipt = Receipt(testCase.GetProperty("receipt"));
            var why = testCase.GetProperty("why").GetString();
            // Also as the last receipt of a list: nothing of the list is sent.
            var error = await Assert.ThrowsAsync<LumoAuthValidationException>(() => lumo.Agents.ReportToolCallsAsync(new[] { valid, receipt }));
            Assert.False(string.IsNullOrWhiteSpace(error.Message), why);
            if (receipt.ErrorCode is { } message)
            {
                Assert.DoesNotContain(message, error.Message); // a message with data in it is not repeated
            }
            ran++;
        }
        Assert.True(ran >= 11);
        foreach (var receipt in new[]
                 {
                     valid with { Tool = new string('t', 201) },
                     valid with { DurationMs = 86_400_001 },
                     valid with { Decision = ToolCallDecision.Blocked, Outcome = ToolCallOutcome.Failed },
                     valid with { ErrorCode = "" },
                     valid with { TaskId = new string('a', 101) },
                     valid with { ArgumentsSha256Digest = new string('a', 64) + "\n" },
                 })
        {
            await Assert.ThrowsAsync<LumoAuthValidationException>(() => lumo.Agents.ReportToolCallsAsync(new[] { receipt }));
        }
        Assert.Empty(_server.Requests);

        // Each decision that means "did not run" gets the outcome not_run, and may state it.
        foreach (var decision in new[] { ToolCallDecision.Denied, ToolCallDecision.Refused, ToolCallDecision.Expired, ToolCallDecision.Blocked })
        {
            Assert.Equal("not_run", (valid with { Decision = decision }).ToBody()["outcome"]);
            Assert.Equal("not_run", (valid with { Decision = decision, Outcome = ToolCallOutcome.NotRun }).ToBody()["outcome"]);
        }
        Assert.Equal("failed", (valid with { Decision = ToolCallDecision.Approved, Outcome = ToolCallOutcome.Failed, ErrorCode = "disk.full" }).ToBody()["outcome"]);
    }

    [SkippableFact]
    public async Task ALongListGoesOutInRequestsOfFiftyInOrder()
    {
        Skip.IfNot(ContractFiles.Dir() is not null, "sdk-contract not found");
        var chunking = Vector().GetProperty("chunking");
        var answers = chunking.GetProperty("answers").EnumerateArray().Select(a => a.GetRawText()).ToArray();
        var next = 0;
        _server.On(Path, _ => Reply.Json(answers[next++]));
        using var lumo = _server.NewClient();
        var receipts = Enumerable.Range(0, chunking.GetProperty("receipts").GetInt32()).Select(i => new ToolCallReceipt { Tool = "tool_" + i, Decision = ToolCallDecision.Allowed });

        var recorded = await lumo.Agents.ReportToolCallsAsync(receipts);

        Assert.Equal(chunking.GetProperty("result").GetInt32(), recorded);
        Assert.Equal(chunking.GetProperty("requests").EnumerateArray().Select(r => r.GetInt32()), _server.Requests.Select(r => r.Json().GetProperty("calls").GetArrayLength()));
        Assert.Equal("tool_0", _server.Requests[0].Json().GetProperty("calls")[0].GetProperty("tool").GetString());
        Assert.Equal("tool_50", _server.Requests[1].Json().GetProperty("calls")[0].GetProperty("tool").GetString());
        Assert.Equal("tool_119", _server.Requests[2].Json().GetProperty("calls")[19].GetProperty("tool").GetString());

        // An empty list makes no request.
        _server.Reset();
        Assert.Equal(0, await lumo.Agents.ReportToolCallsAsync(Array.Empty<ToolCallReceipt>()));
        Assert.Empty(_server.Requests);
    }

    [Fact]
    public async Task AFailedRequestIsNotRepeatedAndAnAnswerWithoutACountIsAnError()
    {
        var one = new[] { new ToolCallReceipt { Tool = "t", Decision = ToolCallDecision.Allowed } };
        _server.On(Path, Reply.Json(500, new { error = "server_error" }));
        using var lumo = _server.NewClient();
        await Assert.ThrowsAnyAsync<LumoAuthApiException>(() => lumo.Agents.ReportToolCallsAsync(one));
        Assert.Single(_server.Requests);
        _server.On(Path, _ => throw new HttpRequestException("connection refused"));
        await Assert.ThrowsAsync<LumoAuthNetworkException>(() => lumo.Agents.ReportToolCallsAsync(one));
        Assert.Equal(2, _server.Requests.Count);
        foreach (var body in new[] { "{}", "{\"recorded\":\"2\"}", "{\"recorded\":true}", "[]" })
        {
            _server.On(Path, Reply.Json(body));
            await Assert.ThrowsAsync<LumoAuthValidationException>(() => lumo.Agents.ReportToolCallsAsync(one));
        }
    }
}

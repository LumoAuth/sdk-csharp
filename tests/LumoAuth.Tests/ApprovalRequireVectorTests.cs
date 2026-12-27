using System.Text.Json;
using LumoAuth.Errors;
using LumoAuth.Models;
using LumoAuth.Tests.Support;
using Xunit;
using static LumoAuth.Tests.Support.FakeServer;

namespace LumoAuth.Tests;

/// <summary>
/// <c>vectors/approval-require.json</c>: <c>RequireAsync</c> returns only an approved result,
/// <c>RequestAndWaitAsync</c> returns the outcome as a value, and no yes/no helper reads an error or an
/// unexpected answer as permission.
/// </summary>
public class ApprovalRequireVectorTests
{
    private const string CreatePath = "/orgs/acme/api/v1/agents/me/approvals";

    private static readonly WaitOptions Fast = new(TimeSpan.FromMilliseconds(1), TimeSpan.FromSeconds(30));
    private static readonly ApprovalRequest Request = new() { TaskId = "wire-1", Reason = "Wire $4,500", OnBehalfOf = "ada@acme.com", Impact = ApprovalImpact.High };

    private static JsonElement Vector() => ContractFiles.Load("vectors/approval-require.json");

    private static Type ErrorType(string name) => name switch
    {
        "LumoAuthApprovalDeniedError" => typeof(LumoAuthApprovalDeniedException),
        "LumoAuthApprovalTimeoutError" => typeof(LumoAuthApprovalTimeoutException),
        "LumoAuthApprovalNotDeliveredError" => typeof(LumoAuthApprovalNotDeliveredException),
        "LumoAuthValidationError" => typeof(LumoAuthValidationException),
        "LumoAuthPermissionDeniedError" => typeof(LumoAuthPermissionDeniedException),
        "LumoAuthNetworkError" => typeof(LumoAuthNetworkException),
        "LumoAuthApiError" => typeof(LumoAuthApiException),
        _ => throw new InvalidOperationException("unknown error name in the vector: " + name),
    };

    /// <summary>A confirmed redemption of the one use of an approval.</summary>
    private const string Redeemed = "{\"redeemed\":true,\"use\":1,\"max_uses\":1,\"uses_remaining\":0,\"expires_at\":\"2026-12-24T15:20:00+00:00\"}";

    /// <summary>A server that plays one case, and a client with a clock that the test controls.</summary>
    private static (FakeServer Server, LumoAuthClient Lumo, WaitOptions Wait) Play(JsonElement testCase)
    {
        var server = new FakeServer();
        var create = testCase.GetProperty("create");
        server.On(CreatePath, Reply.Json(create.GetProperty("status").GetInt32(), create.GetProperty("body").GetRawText()));
        var polls = testCase.GetProperty("polls").EnumerateArray().ToArray();
        var token = create.GetProperty("body").TryGetProperty("approval_token", out var t) ? t.GetString() : null;
        if (token is not null)
        {
            var next = 0;
            server.On($"{CreatePath}/{token}/status", _ =>
            {
                var poll = polls[Math.Min(next++, polls.Length - 1)];
                if (poll.TryGetProperty("transport_error", out var broken) && broken.GetBoolean())
                {
                    throw new HttpRequestException("connection refused");
                }
                return Reply.Json(poll.GetProperty("status").GetInt32(), poll.GetProperty("body").GetRawText());
            });
            // RequireAsync redeems one use after the approval.
            server.On($"{CreatePath}/{token}/redeem", Reply.Json(Redeemed));
        }
        var lumo = server.NewClient();
        lumo.Approvals.TimeProvider = new ManualTimeProvider();
        var waitEnds = testCase.TryGetProperty("wait_ends", out var ends) && ends.GetBoolean();
        // With the test clock each poll takes exactly one interval, so a wait of two intervals ends after two polls.
        var wait = waitEnds ? new WaitOptions(TimeSpan.FromSeconds(1), TimeSpan.FromSeconds(2)) : Fast;
        return (server, lumo, wait);
    }

    [SkippableFact]
    public async Task RequireReturnsOnlyAnApprovedResult()
    {
        Skip.IfNot(ContractFiles.Dir() is not null, "the sdk-contract checkout is not next to this repository");
        foreach (var testCase in Vector().GetProperty("cases").EnumerateArray())
        {
            var name = testCase.GetProperty("name").GetString()!;
            var (server, lumo, wait) = Play(testCase);
            var expected = testCase.GetProperty("require");
            if (expected.TryGetProperty("returns", out var returns))
            {
                var result = await lumo.Approvals.RequireAsync(Request, wait);
                Assert.True(result.IsApproved, name);
                Assert.Equal(returns.GetProperty("status").GetString(), result.Status);
                Assert.Equal(returns.GetProperty("token").GetString(), result.Token);
                Assert.Equal(returns.GetProperty("task_id").GetString(), result.TaskId);
                Assert.Equal("7", result.ApprovedBy!.UserId);
                Assert.Equal(ApprovalImpact.High, result.Impact);
                Assert.NotNull(result.RespondedAt);
                // The result carries the redemption, and the redeem call was made once, as the last request.
                Assert.Equal(1, result.Redemption!.Use);
                Assert.Equal(0, result.UsesRemaining);
                Assert.Single(server.Requests, r => r.Path.EndsWith("/redeem", StringComparison.Ordinal));
                Assert.EndsWith("/redeem", server.Last.Path);
                continue;
            }
            var error = await Record.ExceptionAsync(() => lumo.Approvals.RequireAsync(Request, wait));
            Assert.True(error is not null, name + ": RequireAsync returned a result");
            Assert.True(ErrorType(expected.GetProperty("raises").GetString()!).IsInstanceOfType(error), $"{name}: got {error!.GetType().Name}");
            if (expected.TryGetProperty("reason", out var reason))
            {
                Assert.Equal(reason.GetString(), ((LumoAuthApprovalNotDeliveredException)error!).Reason);
            }
            if (testCase.GetProperty("polls").GetArrayLength() == 0)
            {
                Assert.True(server.Requests.All(r => r.Path == CreatePath), name + ": the call polled");
            }
        }
    }

    [SkippableFact]
    public async Task RequestAndWaitReturnsTheOutcomeAsAValue()
    {
        Skip.IfNot(ContractFiles.Dir() is not null, "the sdk-contract checkout is not next to this repository");
        foreach (var testCase in Vector().GetProperty("cases").EnumerateArray())
        {
            var name = testCase.GetProperty("name").GetString()!;
            var (server, lumo, wait) = Play(testCase);
            var expected = testCase.GetProperty("requestAndWait");
            if (expected.TryGetProperty("returns", out var returns))
            {
                var result = await lumo.Approvals.RequestAndWaitAsync(Request, wait);
                Assert.Equal(returns.GetProperty("status").GetString(), result.Status);
                Assert.Equal(returns.GetProperty("approved").GetBoolean(), result.IsApproved);
                continue;
            }
            var error = await Record.ExceptionAsync(() => lumo.Approvals.RequestAndWaitAsync(Request, wait));
            Assert.True(error is not null, name + ": RequestAndWaitAsync returned a result");
            Assert.True(ErrorType(expected.GetProperty("raises").GetString()!).IsInstanceOfType(error), $"{name}: got {error!.GetType().Name}");
            if (expected.TryGetProperty("reason", out var reason))
            {
                Assert.Equal(reason.GetString(), ((LumoAuthApprovalNotDeliveredException)error!).Reason);
            }
            if (testCase.GetProperty("polls").GetArrayLength() == 0)
            {
                Assert.True(server.Requests.All(r => r.Path == CreatePath), name + ": the call polled");
            }
        }
    }

    [Fact]
    public async Task TheMessageOfAnUnknownStatusNamesTheStatus()
    {
        var server = new FakeServer();
        server.On(CreatePath, Reply.Json(201, new { approval_token = "apt_1", status = "pending" }));
        var lumo = server.NewClient();

        server.On(CreatePath + "/apt_1/status", Reply.Json(new { status = "cancelled" }));
        var cancelled = await Assert.ThrowsAsync<LumoAuthApprovalDeniedException>(() => lumo.Approvals.RequireAsync(Request, Fast));
        Assert.Contains("\"cancelled\"", cancelled.Message);
        Assert.Equal("cancelled", cancelled.Approval.Status);
        Assert.False(cancelled.Approval.IsApproved);

        server.On(CreatePath + "/apt_1/status", Reply.Json(new { approved = true }));
        var missing = await Assert.ThrowsAsync<LumoAuthApprovalDeniedException>(() => lumo.Approvals.RequireAsync(Request, Fast));
        Assert.Contains("no status", missing.Message);

        // A status that is not a string is not an approval either, whatever its value.
        foreach (var status in new[] { "true", "1", "[\"approved\"]", "{\"approved\":true}", "null" })
        {
            server.On(CreatePath + "/apt_1/status", Reply.Json(200, "{\"status\":" + status + ",\"approval_token\":\"apt_1\"}"));
            await Assert.ThrowsAsync<LumoAuthApprovalDeniedException>(() => lumo.Approvals.RequireAsync(Request, Fast));
            await Assert.ThrowsAsync<LumoAuthValidationException>(() => lumo.Approvals.RequestAndWaitAsync(Request, Fast));
        }

        // The message never carries the approval token.
        Assert.DoesNotContain("apt_1", cancelled.Message + missing.Message + cancelled + missing);
    }

    [Fact]
    public async Task ACancelledCallThrowsAndNeverReturnsAResult()
    {
        var server = new FakeServer();
        server.On(CreatePath, Reply.Json(201, new { approval_token = "apt_1", status = "pending" }));
        using var cancel = new CancellationTokenSource();
        server.On(CreatePath + "/apt_1/status", _ =>
        {
            // The caller gives up while the answer is already approved: the call must still not return.
            cancel.Cancel();
            return Reply.Json(new { status = "approved", approval_token = "apt_1" });
        });
        var lumo = server.NewClient();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => lumo.Approvals.RequireAsync(Request, Fast, cancel.Token));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => lumo.Approvals.RequestAndWaitAsync(Request, Fast, cancel.Token));

        using var before = new CancellationTokenSource();
        before.Cancel();
        server.Reset();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => lumo.Approvals.RequireAsync(Request, Fast, before.Token));

        // Cancelled during the sleep between two polls.
        server.On(CreatePath + "/apt_1/status", Reply.Json(new { status = "pending" }));
        using var during = new CancellationTokenSource(TimeSpan.FromMilliseconds(50));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => lumo.Approvals.RequireAsync(Request, new WaitOptions(TimeSpan.FromSeconds(20), TimeSpan.FromSeconds(60)), during.Token));
    }

    [Fact]
    public async Task TheCreateStepValidatesBeforeAnyRequest()
    {
        var server = new FakeServer();
        var lumo = server.NewClient();
        var invalid = new[]
        {
            Request with { TaskId = "" },
            Request with { TaskId = "  " },
            Request with { Reason = "" },
            Request with { Impact = (ApprovalImpact)9 },
        };
        foreach (var request in invalid)
        {
            await Assert.ThrowsAsync<LumoAuthValidationException>(() => lumo.Approvals.RequireAsync(request, Fast));
            await Assert.ThrowsAsync<LumoAuthValidationException>(() => lumo.Approvals.RequestAndWaitAsync(request, Fast));
            await Assert.ThrowsAsync<LumoAuthValidationException>(() => lumo.Approvals.CreateAsync(request));
        }
        Assert.Empty(server.Requests);
    }

    private static ApprovalRequest RequestOf(JsonElement input) => new()
    {
        TaskId = input.GetProperty("task_id").GetString()!,
        Reason = input.GetProperty("reason").GetString()!,
        Impact = input.TryGetProperty("impact", out var impact) ? ApprovalImpactConverter.Parse(impact.GetString()) ?? ApprovalImpact.Medium : ApprovalImpact.Medium,
        OnBehalfOf = input.TryGetProperty("on_behalf_of", out var user) ? user.GetString() : null,
        ExpiresIn = input.TryGetProperty("expires_in", out var expires) ? expires.GetInt32() : null,
        AuthorizationDetails = input.TryGetProperty("authorization_details", out var details)
            ? details.ValueKind == JsonValueKind.String ? details.GetString() : details
            : null,
    };

    [SkippableFact]
    public async Task TheCreateStepSendsOnlyWhatTheCallerGave()
    {
        Skip.IfNot(ContractFiles.Dir() is not null, "sdk-contract not found");
        var ran = 0;
        foreach (var testCase in Vector().GetProperty("create_cases").EnumerateArray())
        {
            var name = testCase.GetProperty("name").GetString()!;
            var server = new FakeServer();
            var answer = testCase.TryGetProperty("answer", out var given) ? given.GetRawText() : "{\"approval_token\":\"tok_1\",\"status\":\"pending\"}";
            server.On(CreatePath, Reply.Json(testCase.TryGetProperty("answer_status", out var status) ? status.GetInt32() : 201, answer));
            using var lumo = server.NewClient();
            var request = RequestOf(testCase.GetProperty("input"));
            var hasResult = testCase.TryGetProperty("result", out var outcome);
            if (hasResult && outcome.ValueKind == JsonValueKind.String && outcome.GetString()!.StartsWith("raise", StringComparison.Ordinal))
            {
                await Assert.ThrowsAsync<LumoAuthValidationException>(() => lumo.Approvals.CreateAsync(request));
                await Assert.ThrowsAsync<LumoAuthValidationException>(() => lumo.Approvals.RequireAsync(request, Fast));
                await Assert.ThrowsAsync<LumoAuthValidationException>(() => lumo.Approvals.RequestAndWaitAsync(request, Fast));
                Assert.Empty(server.Requests);
                ran++;
                continue;
            }
            var result = await lumo.Approvals.CreateAsync(request);
            var sent = server.Only.Json();
            if (testCase.TryGetProperty("body", out var body))
            {
                Assert.True(System.Text.Json.Nodes.JsonNode.DeepEquals(System.Text.Json.Nodes.JsonNode.Parse(body.GetRawText()), System.Text.Json.Nodes.JsonNode.Parse(server.Only.Body)), name + ": " + server.Only.Body);
            }
            if (!testCase.GetProperty("input").TryGetProperty("on_behalf_of", out _))
            {
                // LumoAuth then asks the agent's owner.
                Assert.False(sent.TryGetProperty("on_behalf_of", out _), name);
            }
            if (hasResult && outcome.ValueKind == JsonValueKind.Object)
            {
                var expected = outcome;
                Assert.Equal(expected.GetProperty("token").GetString(), result.Token);
                Assert.Equal(expected.GetProperty("delivery").EnumerateArray().Select(d => d.GetString()), result.Delivery);
                Assert.Equal(expected.GetProperty("approval_url").GetString(), result.ApprovalUrl);
                Assert.Equal(expected.GetProperty("max_uses").GetInt32(), result.MaxUses);
            }
            ran++;
        }
        Assert.True(ran >= 4);

        // The facts go out as the caller wrote them: an amount stays a string, in an object of the program too.
        var facts = new FakeServer();
        facts.On(CreatePath, Reply.Json(201, "{\"approval_token\":\"tok_2\",\"status\":\"pending\",\"delivery\":\"push\",\"max_uses\":\"1\",\"authorization_details\":{\"type\":\"refunds\",\"amount\":\"50.00\"}}"));
        using var client = facts.NewClient();
        var created = await client.Approvals.CreateAsync(new ApprovalRequest
        {
            TaskId = "refund-1", Reason = "Refund", ExpiresIn = 300,
            AuthorizationDetails = new { type = "refunds", actions = new[] { "create" }, amount = "50.00", currency = "USD" },
        });
        Assert.Equal("{\"type\":\"refunds\",\"actions\":[\"create\"],\"amount\":\"50.00\",\"currency\":\"USD\"}", facts.Only.Json().GetProperty("authorization_details").GetRawText());
        Assert.Equal(300, facts.Only.Json().GetProperty("expires_in").GetInt32());
        Assert.Equal("50.00", created.AuthorizationDetails!.Value.GetProperty("amount").GetString());
        // Members of an unexpected type read as absent, never as an error of the create call.
        Assert.Empty(created.Delivery);
        Assert.Null(created.MaxUses);
        foreach (var notAnObject in new object[] { "refunds", 7, new[] { new { type = "refunds" } } })
        {
            await Assert.ThrowsAsync<LumoAuthValidationException>(() => client.Approvals.CreateAsync(new ApprovalRequest { TaskId = "t", Reason = "r", AuthorizationDetails = notAnObject }));
        }
        foreach (var empty in new[] { "", "  " })
        {
            await Assert.ThrowsAsync<LumoAuthValidationException>(() => client.Approvals.CreateAsync(new ApprovalRequest { TaskId = "t", Reason = "r", OnBehalfOf = empty }));
        }
        Assert.Single(facts.Requests);

        // The status result shows the uses.
        facts.On(CreatePath + "/tok_2/status", Reply.Json("{\"status\":\"approved\",\"max_uses\":3,\"uses_remaining\":2,\"redeemable_until\":\"2026-12-24T15:20:00+00:00\"}"));
        var state = await client.Approvals.StatusAsync("tok_2");
        Assert.Equal(3, state.MaxUses);
        Assert.Equal(2, state.UsesRemaining);
        Assert.Equal(DateTimeOffset.Parse("2026-12-24T15:20:00+00:00", System.Globalization.CultureInfo.InvariantCulture), state.RedeemableUntil);
    }

    [SkippableFact]
    public async Task RedeemReturnsOnlyForAConfirmedRedemption()
    {
        Skip.IfNot(ContractFiles.Dir() is not null, "sdk-contract not found");
        var ran = 0;
        foreach (var testCase in Vector().GetProperty("redeem_cases").EnumerateArray())
        {
            var name = testCase.GetProperty("name").GetString()!;
            var token = testCase.GetProperty("token").GetString()!;
            var input = testCase.GetProperty("input");
            if (input.TryGetProperty("amount", out var amount) && amount.ValueKind == JsonValueKind.Number)
            {
                // ApprovalRedeemRequest.Amount is a string: a number cannot be passed.
                Assert.Equal(typeof(string), typeof(ApprovalRedeemRequest).GetProperty(nameof(ApprovalRedeemRequest.Amount))!.PropertyType);
                ran++;
                continue;
            }
            string? Text(string member) => input.TryGetProperty(member, out var value) ? value.GetString() : null;
            var request = new ApprovalRedeemRequest { CallSha256 = Text("call_sha256"), Amount = Text("amount"), Currency = Text("currency") };
            var server = new FakeServer();
            var path = $"{CreatePath}/{token}/redeem";
            if (testCase.TryGetProperty("transport_error", out var broken) && broken.GetBoolean())
            {
                server.On(path, _ => throw new HttpRequestException("connection reset"));
            }
            else if (testCase.TryGetProperty("answer_text", out var text))
            {
                server.On(path, Reply.Json(testCase.GetProperty("answer_status").GetInt32(), text.GetString()!));
            }
            else if (testCase.TryGetProperty("answer", out var answer))
            {
                server.On(path, Reply.Json(testCase.GetProperty("answer_status").GetInt32(), answer.GetRawText()));
            }
            using var agent = server.NewClient();
            var expected = testCase.GetProperty("result");

            if (expected.ValueKind == JsonValueKind.Object)
            {
                var redemption = await agent.Approvals.RedeemAsync(token, request);
                var sent = server.Only;
                Assert.Equal(testCase.GetProperty("request").GetProperty("method").GetString(), sent.Method);
                Assert.EndsWith(testCase.GetProperty("request").GetProperty("path_suffix").GetString()!, sent.Path);
                Assert.True(System.Text.Json.Nodes.JsonNode.DeepEquals(System.Text.Json.Nodes.JsonNode.Parse(testCase.GetProperty("request").GetProperty("body").GetRawText()), System.Text.Json.Nodes.JsonNode.Parse(sent.Body)), name + ": " + sent.Body);
                Assert.Equal(expected.GetProperty("use").GetInt32(), redemption.Use);
                if (expected.TryGetProperty("max_uses", out var maxUses))
                {
                    Assert.Equal(maxUses.GetInt32(), redemption.MaxUses);
                    Assert.Equal(expected.GetProperty("uses_remaining").GetInt32(), redemption.UsesRemaining);
                    Assert.Equal(DateTimeOffset.Parse(expected.GetProperty("expires_at").GetString()!, System.Globalization.CultureInfo.InvariantCulture), redemption.ExpiresAt);
                    Assert.Equal("50.00", redemption.Amount);
                    Assert.Equal("USD", redemption.Currency);
                    Assert.Equal("refund-order-8841", redemption.TaskId);
                }
            }
            else
            {
                var outcome = expected.GetString()!;
                var thrown = await Assert.ThrowsAnyAsync<Exception>(() => agent.Approvals.RedeemAsync(token, request));
                Assert.True(thrown is LumoAuthException, name + ": " + thrown.GetType().Name);
                if (outcome.Contains("before any request", StringComparison.Ordinal))
                {
                    Assert.IsType<LumoAuthValidationException>(thrown);
                    Assert.Empty(server.Requests);
                }
                else
                {
                    // One request, also after an error: a second call would spend a second use.
                    Assert.Single(server.Requests);
                }
                if (outcome.Contains("error code ", StringComparison.Ordinal))
                {
                    var api = Assert.IsAssignableFrom<LumoAuthApiException>(thrown);
                    Assert.Equal(outcome[(outcome.IndexOf("error code ", StringComparison.Ordinal) + 11)..], api.Code);
                    Assert.Equal(testCase.GetProperty("answer_status").GetInt32(), api.StatusCode);
                }
                if (outcome.Contains("LumoAuthRateLimitError", StringComparison.Ordinal))
                {
                    Assert.IsAssignableFrom<LumoAuthRateLimitException>(thrown);
                }
                if (outcome.Contains("LumoAuthNetworkError", StringComparison.Ordinal))
                {
                    Assert.IsType<LumoAuthNetworkException>(thrown);
                }
                if (outcome.StartsWith("raise LumoAuthApprovalDeniedError", StringComparison.Ordinal))
                {
                    Assert.IsType<LumoAuthApprovalDeniedException>(thrown);
                }
                if (outcome.StartsWith("raise (", StringComparison.Ordinal))
                {
                    Assert.True(thrown is LumoAuthApprovalDeniedException or LumoAuthValidationException, name);
                }
                if (name == "could not record")
                {
                    Assert.IsAssignableFrom<LumoAuthApiException>(thrown);
                }
            }
            ran++;
        }
        Assert.True(ran >= 16);

        // Only 200 is a redemption: another 2xx status with the same body is refused.
        var other = new FakeServer();
        other.On(CreatePath + "/tok_1/redeem", Reply.Json(202, "{\"redeemed\":true,\"use\":1}"));
        using var lumo = other.NewClient();
        await Assert.ThrowsAsync<LumoAuthApprovalDeniedException>(() => lumo.Approvals.RedeemAsync("tok_1"));
        other.On(CreatePath + "/tok_1/redeem", Reply.Empty(204));
        await Assert.ThrowsAsync<LumoAuthApprovalDeniedException>(() => lumo.Approvals.RedeemAsync("tok_1"));
        await Assert.ThrowsAsync<LumoAuthValidationException>(() => lumo.Approvals.RedeemAsync("  "));

        // An agent redeems with its own token.
        other.On(CreatePath + "/tok_1/redeem", Reply.Json("{\"redeemed\":true,\"use\":2}"));
        using var agentClient = other.NewAgent();
        Assert.Equal(2, (await agentClient.Approvals.RedeemAsync("tok_1")).Use);
        Assert.Equal("Bearer agent-token", other.Last.Header("Authorization"));
    }

    private static bool SameJson(JsonElement expected, string actual)
        => System.Text.Json.Nodes.JsonNode.DeepEquals(System.Text.Json.Nodes.JsonNode.Parse(expected.GetRawText()), System.Text.Json.Nodes.JsonNode.Parse(actual));

    /// <summary>
    /// <c>call_cases</c>: the call digest in the create body, the one redemption inside <c>RequireAsync</c>, the switch
    /// that turns it off, and the two typed errors.
    /// </summary>
    [SkippableFact]
    public async Task RequireBindsTheApprovalToTheCallAndRedeemsOneUse()
    {
        Skip.IfNot(ContractFiles.Dir() is not null, "sdk-contract not found");
        var ran = 0;
        foreach (var testCase in Vector().GetProperty("call_cases").EnumerateArray())
        {
            var name = testCase.GetProperty("name").GetString()!;
            var server = new FakeServer();
            if (testCase.TryGetProperty("create_answer", out var createAnswer))
            {
                var reply = Reply.Json(createAnswer.GetProperty("status").GetInt32(), createAnswer.GetProperty("body").GetRawText());
                foreach (var header in createAnswer.GetProperty("headers").EnumerateObject())
                {
                    reply = reply.Header(header.Name, header.Value.GetString()!);
                }
                server.On(CreatePath, reply);
            }
            else
            {
                server.On(CreatePath, Reply.Json(201, "{\"approval_token\":\"tok_1\",\"status\":\"pending\",\"approval_url\":\"https://app.lumoauth.dev/account/agent-actions/tok_1\"}"));
            }
            server.On(CreatePath + "/tok_1/status", Reply.Json("{\"status\":\"approved\",\"approval_token\":\"tok_1\",\"max_uses\":1,\"uses_remaining\":1}"));
            server.On(CreatePath + "/tok_1/redeem", testCase.TryGetProperty("redeem_answer", out var redeemAnswer)
                ? Reply.Json(redeemAnswer.GetProperty("status").GetInt32(), redeemAnswer.GetProperty("body").GetRawText())
                : Reply.Json(Redeemed));
            using var lumo = server.NewClient();
            lumo.Approvals.TimeProvider = new ManualTimeProvider();

            var request = new ApprovalRequest { TaskId = "t", Reason = "r" };
            var wait = Fast;
            if (testCase.TryGetProperty("input", out var input))
            {
                request = RequestOf(input);
                if (input.TryGetProperty("call", out var call))
                {
                    var callName = call.TryGetProperty("name_length", out var length) ? new string('a', length.GetInt32()) : call.GetProperty("name").GetString()!;
                    request = request with { Call = new ActionCall(callName, call.GetProperty("arguments")) };
                }
                if (input.TryGetProperty("redeem", out var redeem) && !redeem.GetBoolean())
                {
                    wait = Fast with { Redeem = false };
                }
            }
            if (testCase.TryGetProperty("digest", out var digest))
            {
                Assert.Equal(digest.GetString(), request.Call!.Digest());
            }

            if (testCase.TryGetProperty("raises", out var raises))
            {
                var error = await Record.ExceptionAsync(() => lumo.Approvals.RequireAsync(request, wait));
                Assert.True(error is not null, name + ": RequireAsync returned a result");
                var expectedType = raises.GetString() switch
                {
                    "LumoAuthTooManyPendingApprovalsError" => typeof(LumoAuthTooManyPendingApprovalsException),
                    "LumoAuthLimitExceededError" => typeof(LumoAuthLimitExceededException),
                    var other => ErrorType(other!),
                };
                Assert.True(expectedType.IsInstanceOfType(error), $"{name}: got {error!.GetType().Name}");
                if (testCase.TryGetProperty("requests", out var requests))
                {
                    Assert.Equal(requests.GetInt32(), server.Requests.Count);
                }
                if (testCase.TryGetProperty("code", out var code))
                {
                    Assert.Equal(code.GetString(), ((LumoAuthApiException)error!).Code);
                    // The refused redemption was sent once, and nothing was asked again.
                    Assert.Single(server.Requests, r => r.Path.EndsWith("/redeem", StringComparison.Ordinal));
                    Assert.Single(server.Requests, r => r.Path == CreatePath);
                }
                if (testCase.TryGetProperty("retry_after", out var retryAfter))
                {
                    var limited = Assert.IsAssignableFrom<LumoAuthRateLimitException>(error);
                    Assert.Equal(TimeSpan.FromSeconds(retryAfter.GetInt32()), limited.RetryAfter);
                    // The message is LumoAuth's description.
                    Assert.Equal(createAnswer.GetProperty("body").GetProperty("error_description").GetString(), error!.Message);
                }
                if (error is LumoAuthLimitExceededException limit)
                {
                    Assert.Equal(testCase.GetProperty("limit_id").GetString(), limit.LimitId);
                    Assert.Equal("day", limit.Limit!.Value.GetProperty("window").GetString());
                    Assert.Equal("limit_exceeded", limit.Code);
                }
                if (error is LumoAuthTooManyPendingApprovalsException pending)
                {
                    Assert.Equal("agent", pending.Scope);
                    Assert.Equal(10, pending.MaxPending);
                    Assert.Equal(10, pending.Pending);
                }
                // The same request through RequestAndWaitAsync fails in the same way when the create step fails.
                if (testCase.TryGetProperty("requests", out _))
                {
                    await Assert.ThrowsAsync(expectedType, () => lumo.Approvals.RequestAndWaitAsync(request, wait));
                }
                ran++;
                continue;
            }

            var result = await lumo.Approvals.RequireAsync(request, wait);
            Assert.True(result.IsApproved, name);
            var created = server.Requests.Single(r => r.Path == CreatePath).Json();
            if (testCase.TryGetProperty("create_body_authorization_details", out var details))
            {
                if (details.ValueKind == JsonValueKind.Null)
                {
                    Assert.False(created.TryGetProperty("authorization_details", out _), name);
                }
                else
                {
                    Assert.True(SameJson(details, created.GetProperty("authorization_details").GetRawText()), name + ": " + created.GetRawText());
                }
            }
            var redeems = server.Requests.Where(r => r.Path.EndsWith("/redeem", StringComparison.Ordinal)).ToArray();
            if (testCase.TryGetProperty("redeem_requests", out var none))
            {
                Assert.Equal(none.GetInt32(), redeems.Length);
                Assert.Null(result.Redemption);
            }
            else
            {
                Assert.True(SameJson(testCase.GetProperty("redeem_body"), redeems.Single().Body), name + ": " + redeems.Single().Body);
                Assert.Equal(1, result.Redemption!.Use);
                Assert.Equal(1, result.Redemption.MaxUses);
                Assert.Equal(0, result.Redemption.UsesRemaining);
                Assert.NotNull(result.Redemption.ExpiresAt);
            }
            // The arguments of the call never leave the process.
            Assert.DoesNotContain(server.Requests, r => r.Body.Contains("cfo@example.com", StringComparison.Ordinal));

            // RequestAndWaitAsync sends the same create body and never redeems.
            server.Reset();
            server.On(CreatePath, Reply.Json(201, "{\"approval_token\":\"tok_1\",\"status\":\"pending\"}"));
            server.On(CreatePath + "/tok_1/status", Reply.Json("{\"status\":\"approved\",\"approval_token\":\"tok_1\"}"));
            var outcome = await lumo.Approvals.RequestAndWaitAsync(request, wait);
            Assert.True(outcome.IsApproved);
            Assert.Null(outcome.Redemption);
            Assert.DoesNotContain(server.Requests, r => r.Path.EndsWith("/redeem", StringComparison.Ordinal));
            if (details.ValueKind == JsonValueKind.Object)
            {
                Assert.True(SameJson(details, server.Requests[0].Json().GetProperty("authorization_details").GetRawText()), name);
            }
            ran++;
        }
        Assert.True(ran >= 10);
    }

    [Theory]
    [InlineData(null, 125)]
    [InlineData(300, 305)]
    [InlineData(30, 65)] // LumoAuth raises a value below 60 to 60
    public async Task TheDefaultWaitOutlastsTheRequest(int? expiresIn, int seconds)
    {
        var server = new FakeServer();
        server.On(CreatePath, Reply.Json(201, "{\"approval_token\":\"tok_1\",\"status\":\"pending\"}"));
        server.On(CreatePath + "/tok_1/status", Reply.Json("{\"status\":\"pending\",\"approval_token\":\"tok_1\"}"));
        using var lumo = server.NewClient();
        var clock = new ManualTimeProvider();
        lumo.Approvals.TimeProvider = clock;
        var start = clock.GetUtcNow();
        var result = await lumo.Approvals.RequestAndWaitAsync(
            new ApprovalRequest { TaskId = "t", Reason = "r", ExpiresIn = expiresIn }, new WaitOptions { PollInterval = TimeSpan.FromSeconds(1) });
        Assert.True(result.IsPending);
        Assert.Equal(seconds, (clock.GetUtcNow() - start).TotalSeconds);
    }

    [Fact]
    public async Task TheCallerSeesTheCreatedRequestBeforeTheWaitAndItsObjectIsNotChanged()
    {
        var server = new FakeServer();
        server.On(CreatePath, Reply.Json(201, "{\"approval_token\":\"tok_1\",\"status\":\"pending\",\"approval_url\":\"https://app.lumoauth.dev/account/agent-actions/tok_1\",\"delivery\":[\"inbox\"]}"));
        server.On(CreatePath + "/tok_1/status", Reply.Json("{\"status\":\"approved\",\"approval_token\":\"tok_1\"}"));
        server.On(CreatePath + "/tok_1/redeem", Reply.Json(Redeemed));
        using var lumo = server.NewClient();
        lumo.Approvals.TimeProvider = new ManualTimeProvider();
        var facts = new Dictionary<string, object> { ["type"] = "refunds", ["amount"] = "50.00", ["currency"] = "USD" };
        var request = new ApprovalRequest { TaskId = "t", Reason = "r", AuthorizationDetails = facts, Call = new ActionCall("create_refund", new { order_id = "order_8841" }) };
        var shown = new List<string?>();
        var requestsAtCallback = -1;
        var result = await lumo.Approvals.RequireAsync(request, new WaitOptions
        {
            OnCreated = created => { shown.Add(created.ApprovalUrl); requestsAtCallback = server.Requests.Count; },
        });
        Assert.Equal(new[] { "https://app.lumoauth.dev/account/agent-actions/tok_1" }, shown);
        Assert.Equal(1, requestsAtCallback); // after the create call and before the first poll
        Assert.Equal(3, facts.Count);        // the SDK sent a copy with the digest
        Assert.Equal(CallDigest.Of("create_refund", new { order_id = "order_8841" }), server.Requests[0].Json().GetProperty("authorization_details").GetProperty("call_sha256").GetString());
        Assert.NotNull(result.Redemption);
        // The status answer did not repeat the facts, and the redemption has none in this answer: the member stays empty.
        Assert.Null(result.AuthorizationDetails);
        // A debug form of the call shows no argument.
        Assert.DoesNotContain("order_8841", request.ToString());

        // The callback is not called when the request reached no one.
        server.On(CreatePath, Reply.Json(202, "{\"status\":\"email_fallback_sent\"}"));
        shown.Clear();
        await Assert.ThrowsAsync<LumoAuthApprovalNotDeliveredException>(() => lumo.Approvals.RequireAsync(request, new WaitOptions { OnCreated = created => shown.Add(created.ApprovalUrl) }));
        Assert.Empty(shown);

        // A digest that is not a digest, or not the digest of the call, is refused before any request.
        server.Reset();
        await Assert.ThrowsAsync<LumoAuthValidationException>(() => lumo.Approvals.RedeemAsync("tok_1", new ApprovalRedeemRequest { CallSha256 = "ABC" }));
        await Assert.ThrowsAsync<LumoAuthValidationException>(() => lumo.Approvals.RedeemAsync("tok_1", new ApprovalRedeemRequest { CallSha256 = new string('0', 64), Call = new ActionCall("x") }));
        Assert.Empty(server.Requests);
    }

    /// <summary>The yes/no helpers of the SDK, each against one path of the fake server.</summary>
    private static IEnumerable<(string Name, string Path, Func<FakeServer, Task<bool>> Ask)> Helpers()
    {
        yield return ("Agents.IsAllowedAsync", "/orgs/acme/api/v1/agents/ask", s => s.NewClient().Agents.IsAllowedAsync("document:read"));
        yield return ("LumoAgent.IsAllowedAsync", "/orgs/acme/api/v1/agents/ask", s => s.NewAgent().IsAllowedAsync("document:read"));
        yield return ("Permissions.CheckAsync", "/api/v1/authz/check", s => s.NewClient().Permissions.CheckAsync("document.edit"));
        yield return ("Permissions.CheckAnyAsync", "/api/v1/authz/check-any", s => s.NewClient().Permissions.CheckAnyAsync(new[] { "a", "b" }));
        yield return ("Permissions.CheckAllAsync", "/api/v1/authz/check-all", s => s.NewClient().Permissions.CheckAllAsync(new[] { "a", "b" }));
        yield return ("Zanzibar.CheckAsync", "/api/v1/authz/zanzibar/check", s => s.NewClient().Zanzibar.CheckAsync("document:1", "viewer", "user:u1"));
        yield return ("Abac.IsAllowedAsync", "/orgs/acme/api/v1/abac/check", s => s.NewClient().Abac.IsAllowedAsync(new AbacCheck("document", "read", "7")));
    }

    [SkippableFact]
    public async Task AYesNoHelperIsTrueOnlyForTheJsonBooleanTrue()
    {
        Skip.IfNot(ContractFiles.Dir() is not null, "the sdk-contract checkout is not next to this repository");
        var cases = Vector().GetProperty("allowed_answers").GetProperty("cases").EnumerateArray().ToArray();
        Assert.True(cases.Length >= 9);
        foreach (var (name, path, ask) in Helpers())
        {
            foreach (var answer in cases)
            {
                var server = new FakeServer();
                var label = $"{name} with {answer.GetRawText()}";
                if (answer.TryGetProperty("transport_error", out var broken) && broken.GetBoolean())
                {
                    server.On(path, _ => throw new HttpRequestException("connection refused"));
                }
                else
                {
                    server.On(path, Reply.Json(answer.GetProperty("status").GetInt32(), answer.GetProperty("body").GetRawText()));
                }
                var helper = answer.GetProperty("helper");
                if (helper.ValueKind == JsonValueKind.String)
                {
                    Assert.Equal("raise", helper.GetString());
                    var error = await Record.ExceptionAsync(() => ask(server));
                    Assert.True(error is LumoAuthException, label + ": the helper did not throw");
                    continue;
                }
                Assert.True(helper.GetBoolean() == await ask(server), label);
            }
        }
    }

    [Fact]
    public async Task ADecisionObjectReadsAnotherTypeAsNotAllowed()
    {
        var server = new FakeServer();
        server.On("/orgs/acme/api/v1/agents/ask", Reply.Json(200, "{\"allowed\":\"true\",\"reason\":\"r\"}"));
        var decision = await server.NewClient().Agents.AskAsync("document:read");
        Assert.False(decision.Allowed);
        Assert.Equal("r", decision.Reason);

        server.On("/orgs/acme/api/v1/agents/me/mcp/authorize", Reply.Json(200, "{\"allowed\":1}"));
        Assert.False((await server.NewClient().Agents.AuthorizeMcpToolAsync("mcp_0123456789abcdef01234567", "search")).Allowed);

        server.On("/orgs/acme/api/v1/mcp/servers/mcp_0123456789abcdef01234567/authorize", Reply.Json(200, "{\"allowed\":{\"value\":true}}"));

        // An answer that is not a JSON object cannot be read: the detailed call throws, and it never returns a decision.
        server.On("/orgs/acme/api/v1/agents/ask", Reply.Json(200, "[]"));
        await Assert.ThrowsAsync<LumoAuthValidationException>(() => server.NewClient().Agents.AskAsync("document:read"));

        // An argument error is still an error of the helper, not a "no".
        await Assert.ThrowsAsync<LumoAuthValidationException>(() => server.NewClient().Agents.IsAllowedAsync(" "));
        await Assert.ThrowsAsync<LumoAuthValidationException>(() => server.NewClient().Permissions.CheckAsync(" "));
    }
}

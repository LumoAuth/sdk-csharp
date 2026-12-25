using System.Text.Json;
using LumoAuth.Errors;
using LumoAuth.Jose;
using LumoAuth.Models;
using LumoAuth.Tests.Support;
using Xunit;
using static LumoAuth.Tests.Support.FakeServer;

namespace LumoAuth.Tests;

/// <summary>The redemption of a just-in-time grant, from <c>vectors/jit-redeem.json</c>.</summary>
public class JitRedeemVectorTests
{
    private const string RedeemPath = "/orgs/acme/api/v1/jit/redeem";
    private const string Confirmed = "{\"redeemed\":true,\"grant_id\":\"9e0c27d4a1b35f6c8d7e2f4a6b8c0d1e\",\"use\":1,\"max_uses\":1,\"uses_remaining\":0}";

    private static JsonElement Vector() => ContractFiles.Load("vectors/jit-redeem.json");

    private static JitRedeemRequest RequestOf(JsonElement input)
    {
        string? Text(string member) => input.TryGetProperty(member, out var value) ? value.GetString() : null;
        return new JitRedeemRequest
        {
            Token = Text("token"),
            GrantId = Text("grant_id"),
            CallSha256 = Text("call_sha256"),
            Amount = Text("amount"),
            Currency = Text("currency"),
        };
    }

    private static Type ErrorType(string name)
        => typeof(LumoAuthException).Assembly.GetType("LumoAuth.Errors." + name[..^"Error".Length] + "Exception", throwOnError: true)!;

    [SkippableFact]
    public async Task EveryRequestCaseSendsExactlyWhatTheCallerGave()
    {
        Skip.IfNot(ContractFiles.Dir() is not null, "sdk-contract not found");
        Assert.Equal("jit.redeem", Vector().GetProperty("route").GetString());
        var ran = 0;
        foreach (var testCase in Vector().GetProperty("request_cases").EnumerateArray())
        {
            var name = testCase.GetProperty("name").GetString()!;
            var input = testCase.GetProperty("input");
            if (input.TryGetProperty("amount", out var amount) && amount.ValueKind == JsonValueKind.Number)
            {
                // The amount is a string in C#: a number does not compile.
                Assert.Equal(typeof(string), typeof(JitRedeemRequest).GetProperty(nameof(JitRedeemRequest.Amount))!.PropertyType);
                ran++;
                continue;
            }
            var server = new FakeServer();
            server.On(RedeemPath, Reply.Json(Confirmed));
            using var agent = server.NewAgent();
            var request = RequestOf(input);
            if (testCase.TryGetProperty("raises", out _))
            {
                await Assert.ThrowsAsync<LumoAuthValidationException>(() => agent.Jit.RedeemAsync(request));
                Assert.DoesNotContain(server.Requests, r => r.Path == RedeemPath);
                ran++;
                continue;
            }
            var redemption = await agent.Jit.RedeemAsync(request);
            Assert.Equal(1, redemption.Use);
            var sent = server.Requests.Single(r => r.Path == RedeemPath);
            Assert.Equal("POST", sent.Method);
            Assert.True(System.Text.Json.Nodes.JsonNode.DeepEquals(
                System.Text.Json.Nodes.JsonNode.Parse(testCase.GetProperty("body").GetRawText()), System.Text.Json.Nodes.JsonNode.Parse(sent.Body)), name + ": " + sent.Body);
            if (input.TryGetProperty("token", out var token))
            {
                // The JIT token is the credential, and the agent's own credential does not go with it.
                Assert.Equal("Bearer " + token.GetString(), sent.Header("Authorization"));
                Assert.Equal(testCase.GetProperty("authorization").GetString(), sent.Header("Authorization"));
                Assert.Single(server.Requests);
            }
            else
            {
                Assert.Equal("Bearer agent-token", sent.Header("Authorization"));
            }
            Assert.Null(sent.Header("DPoP"));
            Assert.Null(sent.Header("X-API-Key"));
            ran++;
        }
        Assert.True(ran >= 5);
    }

    [SkippableFact]
    public async Task OnlyAConfirmedAnswerReturnsAndNoAnswerIsAskedForTwice()
    {
        Skip.IfNot(ContractFiles.Dir() is not null, "sdk-contract not found");
        var ran = 0;
        foreach (var testCase in Vector().GetProperty("answer_cases").EnumerateArray())
        {
            var server = new FakeServer();
            var broken = testCase.TryGetProperty("transport_error", out var transport) && transport.GetBoolean();
            var name = broken ? "transport error" : testCase.GetProperty("status").GetInt32() + " " + testCase.GetProperty("body").GetRawText();
            if (broken)
            {
                server.On(RedeemPath, _ => throw new HttpRequestException("connection reset"));
            }
            else
            {
                var reply = Reply.Json(testCase.GetProperty("status").GetInt32(), testCase.GetProperty("body").GetRawText());
                if (testCase.TryGetProperty("headers", out var headers))
                {
                    foreach (var header in headers.EnumerateObject())
                    {
                        reply = reply.Header(header.Name, header.Value.GetString()!);
                    }
                }
                server.On(RedeemPath, reply);
            }
            using var lumo = server.NewClient();
            var request = JitRedeemRequest.WithToken("JIT_TOKEN_VALUE");
            if (testCase.TryGetProperty("returns", out var returns))
            {
                var redemption = await lumo.Jit.RedeemAsync(request);
                Assert.Equal(returns.GetProperty("use").GetInt32(), redemption.Use);
                Assert.Equal(returns.GetProperty("max_uses").GetInt32(), redemption.MaxUses);
                Assert.Equal(returns.GetProperty("uses_remaining").GetInt32(), redemption.UsesRemaining);
                Assert.Equal("9e0c27d4a1b35f6c8d7e2f4a6b8c0d1e", redemption.GrantId);
                Assert.Equal("agt_0123456789abcdef", redemption.AgentId);
                Assert.Equal("refund-8841", redemption.TaskId);
                Assert.Equal(new DateTimeOffset(2026, 12, 24, 10, 10, 0, TimeSpan.Zero), redemption.ExpiresAt);
                ran++;
                continue;
            }
            var error = await Record.ExceptionAsync(() => lumo.Jit.RedeemAsync(request));
            Assert.True(error is not null, name + ": RedeemAsync returned");
            Assert.True(ErrorType(testCase.GetProperty("raises").GetString()!).IsInstanceOfType(error), $"{name}: got {error!.GetType().Name}");
            if (testCase.TryGetProperty("code", out var code))
            {
                Assert.Equal(code.GetString(), ((LumoAuthException)error!).Code);
            }
            if (testCase.TryGetProperty("retry_after", out var retryAfter))
            {
                var limit = Assert.IsType<LumoAuthLimitExceededException>(error);
                Assert.Equal(TimeSpan.FromSeconds(retryAfter.GetInt32()), limit.RetryAfter);
                Assert.Equal("lim_1", limit.LimitId);
                Assert.Equal(testCase.GetProperty("body").GetProperty("error_description").GetString(), limit.Message);
            }
            if (error is LumoAuthRateLimitException && !testCase.TryGetProperty("retry_after", out _))
            {
                Assert.IsType<LumoAuthRateLimitException>(error);
            }
            // One request, also after a 429 and after a transport error.
            Assert.Single(server.Requests);
            // No error holds the JIT token.
            Assert.DoesNotContain("JIT_TOKEN_VALUE", error!.ToString());
            ran++;
        }
        Assert.True(ran >= 14);
    }

    [Fact]
    public async Task ACallGivesTheDigestAndTheTokenNeverShowsInADebugForm()
    {
        var server = new FakeServer();
        server.On(RedeemPath, Reply.Json(Confirmed));
        using var lumo = server.NewClient();
        var request = JitRedeemRequest.WithToken("JIT_TOKEN_VALUE") with { Call = new ActionCall("create_refund", new { order_id = "order_8841" }) };
        await lumo.Jit.RedeemAsync(request);
        Assert.Equal("{\"call_sha256\":\"dfca3c0df37704b7d0c07c7c0e3b39c9cd65ffff7128ac12014f90b1e7c03a54\"}", server.Only.Body);
        Assert.Equal("Bearer JIT_TOKEN_VALUE", server.Only.Header("Authorization"));
        Assert.Null(server.Only.Header("X-API-Key"));
        Assert.DoesNotContain("JIT_TOKEN_VALUE", request.ToString());
        Assert.DoesNotContain("order_8841", request.ToString());

        // A digest and a call that do not agree, an amount without a currency and a currency in lower case: no request.
        server.Reset();
        var refused = new[]
        {
            request with { CallSha256 = new string('0', 64) },
            JitRedeemRequest.ForGrant("g1") with { Amount = "50.00" },
            JitRedeemRequest.ForGrant("g1") with { Amount = "50.00", Currency = "usd" },
            new JitRedeemRequest(),
        };
        foreach (var bad in refused)
        {
            await Assert.ThrowsAsync<LumoAuthValidationException>(() => lumo.Jit.RedeemAsync(bad));
        }
        Assert.Empty(server.Requests);
    }

    [Fact]
    public async Task AnAgentWithDpopSendsNoProofWithTheJitToken()
    {
        var server = new FakeServer();
        server.On(RedeemPath, Reply.Json(Confirmed));
        using var dpop = DpopProofSigner.Generate();
        using var agent = server.NewAgent(configure: o => o.Dpop = dpop);
        await agent.Jit.RedeemAsync(JitRedeemRequest.WithToken("JIT_TOKEN_VALUE"));
        // No token request for the agent, no client credential and no proof: the JIT token is the one credential.
        Assert.Equal("Bearer JIT_TOKEN_VALUE", server.Only.Header("Authorization"));
        Assert.Null(server.Only.Header("DPoP"));
    }
}

using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using LumoAuth.Errors;
using LumoAuth.Models;
using LumoAuth.Tests.Support;
using Xunit;
using static LumoAuth.Tests.Support.FakeServer;

namespace LumoAuth.Tests;

/// <summary>
/// The digest of one exact call (<c>vectors/call-digest.json</c>) and the length rules of a tool name
/// (<c>vectors/tool-names.json</c>).
/// </summary>
public class CallDigestVectorTests
{
    [SkippableFact]
    public void EveryCaseOfTheVectorGivesTheCanonicalTextAndTheDigest()
    {
        Skip.IfNot(ContractFiles.Dir() is not null, "sdk-contract not found");
        var cases = ContractFiles.Load("vectors/call-digest.json").GetProperty("cases").EnumerateArray().ToArray();
        Assert.Equal(27, cases.Length);
        foreach (var testCase in cases)
        {
            var what = testCase.GetProperty("description").GetString()!;
            var name = testCase.GetProperty("name").GetString()!;
            var text = testCase.GetProperty("arguments_json").GetString();
            object? arguments = text is null ? null : JsonDocument.Parse(text).RootElement.Clone();
            Assert.True(testCase.GetProperty("canonical").GetString() == CallDigest.Canonical(name, arguments), what);
            Assert.True(testCase.GetProperty("call_sha256").GetString() == CallDigest.Of(name, arguments), what);
            Assert.Equal(CallDigest.Of(name, arguments), new ActionCall(name, arguments).Digest());
        }
    }

    [Fact]
    public void TheArgumentsMayBeAnyObjectThatBecomesAJsonObject()
    {
        const string expected = "dfca3c0df37704b7d0c07c7c0e3b39c9cd65ffff7128ac12014f90b1e7c03a54";
        Assert.Equal(expected, CallDigest.Of("create_refund", new { order_id = "order_8841" }));
        Assert.Equal(expected, CallDigest.Of("create_refund", new Dictionary<string, object?> { ["order_id"] = "order_8841" }));
        Assert.Equal(expected, CallDigest.Of("create_refund", System.Text.Json.Nodes.JsonNode.Parse("{\"order_id\":\"order_8841\"}")));
        // The order of the members does not change the digest, and no arguments are the empty object.
        Assert.Equal(CallDigest.Of("t", new Dictionary<string, object?> { ["a"] = 1, ["b"] = "x" }), CallDigest.Of("t", new Dictionary<string, object?> { ["b"] = "x", ["a"] = 1.0 }));
        Assert.Equal(CallDigest.Of("ping"), CallDigest.Of("ping", new { }));
        // The digest is the SHA-256 of the canonical text.
        var canonical = CallDigest.Canonical("create_refund", new { order_id = "order_8841" });
        Assert.Equal("{\"arguments\":{\"order_id\":\"order_8841\"},\"name\":\"create_refund\"}", canonical);
        Assert.Equal(expected, Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(canonical))).ToLowerInvariant());
        Assert.True(CallDigest.IsDigest(expected));
        Assert.False(CallDigest.IsDigest(expected.ToUpperInvariant()));
        Assert.False(CallDigest.IsDigest(expected[1..]));
        Assert.False(CallDigest.IsDigest(null));
    }

    [Fact]
    public void WhatCannotBeDigestedIsRefusedWithoutItsValue()
    {
        var refused = new (string What, Action Call)[]
        {
            ("arguments that are a list", () => CallDigest.Of("t", new[] { "secret-argument" })),
            ("arguments that are a string", () => CallDigest.Of("t", "secret-argument")),
            ("a number that is not finite", () => CallDigest.Of("t", new Dictionary<string, object?> { ["secret-argument"] = double.NaN })),
            ("a lone surrogate", () => CallDigest.Of("t", JsonDocument.Parse("{\"x\":\"secret-argument \\ud83d\"}").RootElement)),
            ("a lone surrogate in a member name", () => CallDigest.Of("t", JsonDocument.Parse("{\"secret-argument \\ude00\":1}").RootElement)),
            ("no name", () => CallDigest.Of(null!, new { x = "secret-argument" })),
        };
        foreach (var (what, call) in refused)
        {
            var error = Record.Exception(call);
            Assert.True(error is LumoAuthValidationException, what + ": " + error?.GetType().Name);
            Assert.DoesNotContain("secret-argument", error!.ToString());
        }
    }

    [Fact]
    public void TheReceiptDigestUsesTheSameCanonicalRoutine()
    {
        // A receipt digests the arguments alone, and a call digest the name with the arguments: the same text rules.
        var arguments = new Dictionary<string, object?> { ["b"] = 1.0, ["a"] = "\u00e4\n", ["n"] = 1e21 };
        var receipt = ToolCallReceipt.CanonicalJson(arguments);
        Assert.Equal("{\"a\":\"\u00e4\\n\",\"b\":1,\"n\":1e+21}", receipt);
        Assert.Equal("{\"arguments\":" + receipt + ",\"name\":\"t\"}", CallDigest.Canonical("t", arguments));
    }

    [SkippableFact]
    public async Task TheMcpToolCheckCountsBytesAndCutsNoName()
    {
        Skip.IfNot(ContractFiles.Dir() is not null, "sdk-contract not found");
        var server = new FakeServer();
        server.On("/orgs/acme/api/v1/mcp/servers/mcp_1/tools/authorize", Reply.Json(new { allowed = true }));
        server.On("/orgs/acme/api/v1/agents/agt_1/mcp/servers/mcp_1/tools/authorize", Reply.Json(new { allowed = true }));
        using var lumo = server.NewClient();
        var cases = ContractFiles.Load("vectors/tool-names.json").GetProperty("authorization_cases").EnumerateArray().ToArray();
        Assert.Equal(16, cases.Length);
        // The cases with a control character are in the vector: a line feed, a tab, a carriage return, DEL and U+0085.
        Assert.Equal(5, cases.Count(c => c.GetProperty("tool").GetString()!.Any(char.IsControl)));
        Assert.All(cases.Where(c => c.GetProperty("tool").GetString()!.Any(char.IsControl)), c => Assert.False(c.GetProperty("valid").GetBoolean()));
        foreach (var testCase in cases)
        {
            var tool = testCase.GetProperty("tool").GetString()!;
            server.Reset();
            server.On("/orgs/acme/api/v1/mcp/servers/mcp_1/tools/authorize", Reply.Json(new { allowed = true }));
            if (testCase.GetProperty("valid").GetBoolean())
            {
                Assert.True((await lumo.Mcp.AuthorizeToolAsync("mcp_1", McpSubjectType.Agent, "agt_1", tool)).Allowed);
                // The name is sent as the caller wrote it.
                Assert.Equal(tool, server.Only.Json().GetProperty("tool").GetString());
                continue;
            }
            await Assert.ThrowsAsync<LumoAuthValidationException>(() => lumo.Mcp.AuthorizeToolAsync("mcp_1", McpSubjectType.Agent, "agt_1", tool));
            Assert.Empty(server.Requests);
        }
        // The server ID follows the same rule.
        server.Reset();
        await Assert.ThrowsAsync<LumoAuthValidationException>(() => lumo.Mcp.AuthorizeToolAsync(new string('\u00e4', 41), McpSubjectType.Agent, "agt_1", "search"));
        var control = await Assert.ThrowsAsync<LumoAuthValidationException>(() => lumo.Mcp.AuthorizeToolAsync("mcp_1\n", McpSubjectType.Agent, "agt_1", "search"));
        Assert.DoesNotContain("\n", control.Message, StringComparison.Ordinal);
        Assert.Empty(server.Requests);
    }

    [Fact]
    public void TheNameOfACallHasUpTo128CharactersAndAReceiptToolUpTo200()
    {
        // Characters, not UTF-16 units: an emoji is one character.
        Assert.Equal(64, new ActionCall(string.Concat(Enumerable.Repeat("\ud83d\ude00", 128))).Digest().Length);
        var request = new ApprovalRequest { TaskId = "t", Reason = "r", Call = new ActionCall(new string('a', 129)) };
        Assert.Throws<LumoAuthValidationException>(() => request.ToBody());
        Assert.Throws<LumoAuthValidationException>(() => (request with { Call = new ActionCall("") }).ToBody());

        ToolCallReceipt.ForCall(string.Concat(Enumerable.Repeat("\ud83d\ude00", 200)), ToolCallDecision.Allowed).ToBody();
        Assert.Throws<LumoAuthValidationException>(() => ToolCallReceipt.ForCall(new string('a', 201), ToolCallDecision.Allowed).ToBody());
    }
}

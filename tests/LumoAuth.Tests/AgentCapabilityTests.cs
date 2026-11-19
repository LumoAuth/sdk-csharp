using LumoAuth.Tests.Support;
using Xunit;

namespace LumoAuth.Tests;

/// <summary>
/// Capability matching must answer exactly as the server does. The contract cases
/// (<c>sdk-contract/vectors/agent-capabilities.json</c>) are checked against the server's own
/// matcher by the contract repo, and against this SDK here. The inline cases run even without
/// the contract checkout.
/// </summary>
public class AgentCapabilityTests
{
    [SkippableFact]
    public void ContractVector()
    {
        Skip.If(ContractFiles.Dir() is null, "sdk-contract not found (set LUMO_SDK_CONTRACT)");
        var vector = ContractFiles.Load("vectors/agent-capabilities.json");
        Assert.NotEqual(0, vector.GetProperty("normalize").GetArrayLength());
        foreach (var c in vector.GetProperty("normalize").EnumerateArray())
        {
            var input = c.GetProperty("input").GetString();
            Assert.True(c.GetProperty("expected").GetString() == AgentCapability.Normalize(input), $"Normalize({input})");
        }
        foreach (var c in vector.GetProperty("covers").EnumerateArray())
        {
            var capability = c.GetProperty("capability").GetString();
            var action = c.GetProperty("action").GetString();
            Assert.True(c.GetProperty("expected").GetBoolean() == AgentCapability.Covers(capability, action), $"Covers({capability}, {action})");
        }
        foreach (var c in vector.GetProperty("any_covers").EnumerateArray())
        {
            var list = c.GetProperty("capabilities").EnumerateArray().Select(e => e.GetString()).ToList();
            var action = c.GetProperty("action").GetString();
            Assert.True(c.GetProperty("expected").GetBoolean() == AgentCapability.AnyCovers(list, action), $"AnyCovers([{string.Join(",", list)}], {action})");
        }
    }

    [Fact]
    public void InlineRules()
    {
        Assert.Equal("web:search", AgentCapability.Normalize(" Web.Search "));
        Assert.Equal("pull-requests:comment", AgentCapability.Normalize("Pull-Requests.Comment")); // '-' is part of a name
        Assert.Equal("Ünits:read", AgentCapability.Normalize("Ünits.Read")); // ASCII only, as PHP strtolower
        Assert.Equal(string.Empty, AgentCapability.Normalize(null));
        Assert.True(AgentCapability.Covers("web:search", "web.search"));
        Assert.True(AgentCapability.Covers("invoices:*", "invoices:read:draft"));
        Assert.True(AgentCapability.Covers("invoices.*", "invoices:read"));
        Assert.False(AgentCapability.Covers("invoices:*", "invoices"));
        Assert.False(AgentCapability.Covers("invoices:read", "invoices-read"));
        Assert.False(AgentCapability.Covers("*:read", "invoices:read"));
        Assert.False(AgentCapability.Covers("*", ""));
        Assert.True(AgentCapability.AnyCovers(new[] { null, "users:view" }, "users.view"));
        Assert.False(AgentCapability.AnyCovers(Array.Empty<string>(), "users:view"));
        Assert.False(AgentCapability.AnyCovers(null, "users:view"));
    }
}

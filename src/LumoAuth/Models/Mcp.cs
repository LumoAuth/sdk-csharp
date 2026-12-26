using System.Text.Json;
using System.Text.Json.Serialization;

namespace LumoAuth.Models;

/// <summary>The subject kinds that <c>Mcp.AuthorizeToolAsync</c> accepts.</summary>
public static class McpSubjectType
{
    /// <summary>A user. The subject ID is the user UUID, the <c>sub</c> of the MCP token.</summary>
    public const string User = "user";

    /// <summary>An agent. The subject ID is the agent ID (<c>agt_…</c>) or the MCP token's <c>sub</c> as is (<c>agent_agt_…</c>).</summary>
    public const string Agent = "agent";
}

/// <summary>The caller that an MCP tool decision is about.</summary>
public sealed record McpSubject
{
    /// <summary><c>user</c> or <c>agent</c>.</summary>
    [JsonPropertyName("type")] public string? Type { get; init; }
    [JsonPropertyName("id")] public string? Id { get; init; }
}

/// <summary>The tool that an MCP tool decision is about: type <c>mcp_tool</c>, ID <c>{serverId}/{tool}</c>.</summary>
public sealed record McpToolResource
{
    [JsonPropertyName("type")] public string? Type { get; init; }
    [JsonPropertyName("id")] public string? Id { get; init; }
}

/// <summary>
/// The answer to <c>Mcp.AuthorizeToolAsync</c>. A deny is a normal result with
/// <see cref="Allowed"/> set to false, not an exception.
/// </summary>
public sealed record McpToolDecision : IRawPayload<McpToolDecision>
{
    [JsonPropertyName("allowed"), JsonConverter(typeof(StrictTrueConverter))] public bool Allowed { get; init; }
    [JsonPropertyName("subject")] public McpSubject? Subject { get; init; }
    [JsonPropertyName("resource")] public McpToolResource? Resource { get; init; }
    [JsonIgnore] public JsonElement Raw { get; init; }

    public McpToolDecision WithRaw(JsonElement raw) => this with { Raw = raw };

    private bool PrintMembers(System.Text.StringBuilder builder) => ModelHelpers.PrintWithoutJson(this, builder);
}

/// <summary>
/// The answer to <c>Agents.AuthorizeMcpToolAsync</c>, where an agent asks about itself. A deny is
/// a normal result with <see cref="Allowed"/> set to false, not an exception.
/// </summary>
public sealed record AgentMcpToolDecision : IRawPayload<AgentMcpToolDecision>
{
    [JsonPropertyName("allowed"), JsonConverter(typeof(StrictTrueConverter))] public bool Allowed { get; init; }
    [JsonPropertyName("agent_id")] public string? AgentId { get; init; }
    [JsonPropertyName("resource")] public McpToolResource? Resource { get; init; }
    [JsonIgnore] public JsonElement Raw { get; init; }

    public AgentMcpToolDecision WithRaw(JsonElement raw) => this with { Raw = raw };

    private bool PrintMembers(System.Text.StringBuilder builder) => ModelHelpers.PrintWithoutJson(this, builder);
}

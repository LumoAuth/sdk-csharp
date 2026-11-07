using System.Text.Json;
using System.Text.Json.Serialization;
using LumoAuth.Errors;

namespace LumoAuth.Models;

/// <summary>The decision returned by the Ask API.</summary>
public sealed record AgentAskResult : IRawPayload<AgentAskResult>
{
    [JsonPropertyName("allowed")] public bool Allowed { get; init; }
    [JsonPropertyName("action")] public string? Action { get; init; }
    [JsonPropertyName("reason")] public string? Reason { get; init; }
    [JsonPropertyName("audit_id")] public string? AuditId { get; init; }
    [JsonPropertyName("context")] public IReadOnlyDictionary<string, JsonElement> Context { get; init; } = new Dictionary<string, JsonElement>();
    [JsonIgnore] public JsonElement Raw { get; init; }

    public AgentAskResult WithRaw(JsonElement raw) => this with { Raw = raw };
}

/// <summary>The budget policy attached to an agent.</summary>
public sealed record AgentBudget : IRawPayload<AgentBudget>
{
    /// <summary>The empty policy: no cap, never exhausted.</summary>
    public static readonly AgentBudget None = new();

    [JsonPropertyName("max_tokens_per_day")] public int MaxTokensPerDay { get; init; }
    [JsonPropertyName("tokens_used_today")] public int TokensUsedToday { get; init; }

    /// <summary>
    /// The server's own verdict (<c>exhausted</c>): true when any limit (calls, tokens or cost, per
    /// hour, day or month) is reached; null when the server did not report it.
    /// </summary>
    [JsonPropertyName("exhausted")] public bool? ReportedExhausted { get; init; }

    [JsonIgnore] public JsonElement Raw { get; init; }

    public AgentBudget WithRaw(JsonElement raw) => this with { Raw = raw };

    /// <summary>
    /// Whether the agent's budget is spent, so the next metered call would get 429. Uses the server's
    /// verdict when reported (any limit, any window); otherwise compares the daily token cap with
    /// today's usage, and a policy without a daily cap is never exhausted.
    /// </summary>
    public bool Exhausted => ReportedExhausted ?? (MaxTokensPerDay > 0 && TokensUsedToday >= MaxTokensPerDay);
}

/// <summary>
/// The answer to a usage report (<c>POST /agents/me/usage</c>): what LumoAuth recorded, and the
/// agent's budget after it (the same shape as UserInfo's <c>budget_policy</c>;
/// <see cref="AgentBudget.Exhausted"/> means that the next metered call gets 429).
/// </summary>
public sealed record UsageReportResult : IRawPayload<UsageReportResult>
{
    [JsonPropertyName("recorded")] public RecordedUsage Recorded { get; init; } = new();
    [JsonPropertyName("budget")] public AgentBudget Budget { get; init; } = AgentBudget.None;
    [JsonIgnore] public JsonElement Raw { get; init; }

    public UsageReportResult WithRaw(JsonElement raw) => this with { Raw = raw };
}

/// <summary>The tokens and cost that LumoAuth added to the agent's budget windows.</summary>
public sealed record RecordedUsage
{
    [JsonPropertyName("tokens")] public long Tokens { get; init; }
    [JsonPropertyName("cost_usd")] public double CostUsd { get; init; }
}

/// <summary>The agent's own identity, capabilities, and workspace.</summary>
public sealed record AgentIdentity : IRawPayload<AgentIdentity>
{
    [JsonPropertyName("identity")] public IReadOnlyDictionary<string, JsonElement> Identity { get; init; } = new Dictionary<string, JsonElement>();
    [JsonPropertyName("capabilities")] public IReadOnlyList<string> Capabilities { get; init; } = Array.Empty<string>();
    [JsonPropertyName("workspace")] public IReadOnlyDictionary<string, JsonElement> Workspace { get; init; } = new Dictionary<string, JsonElement>();
    [JsonIgnore] public JsonElement Raw { get; init; }

    public AgentIdentity WithRaw(JsonElement raw) => this with { Raw = raw };

    /// <summary>The agent's identity ID, when the server sent one.</summary>
    public string? Id => Identity.TryGetValue("id", out var id) && id.ValueKind != JsonValueKind.Null ? id.ToString() : null;
}

/// <summary>The response to registering an agent.</summary>
public sealed record AgentRegistration : IRawPayload<AgentRegistration>
{
    [JsonPropertyName("agent_id")] public string? AgentId { get; init; }
    [JsonPropertyName("client_id")] public string? ClientId { get; init; }
    [JsonPropertyName("name")] public string? Name { get; init; }
    [JsonPropertyName("status")] public string? Status { get; init; }
    [JsonPropertyName("workload_identity")] public string? WorkloadIdentity { get; init; }
    [JsonIgnore] public JsonElement Raw { get; init; }

    public AgentRegistration WithRaw(JsonElement raw) => this with { Raw = raw };
}

/// <summary>
/// An agent registration.
/// <code>
/// new RegisterAgentRequest
/// {
///     Name = "Document Analyser",
///     ClientId = clientId,
///     Description = "Summarises documents",
///     Capabilities = ["read:documents", "tool:search_web"],
///     JwksUri = "https://agent.example.com/.well-known/jwks.json",
/// }
/// </code>
/// </summary>
public sealed record RegisterAgentRequest
{
    /// <summary>The human-readable agent name. Required.</summary>
    public required string Name { get; init; }

    /// <summary>The OAuth client identifying the agent. Required unless registered through a <see cref="LumoAgent"/>, which supplies its own.</summary>
    public string? ClientId { get; init; }

    /// <summary>What the agent is for.</summary>
    public string? Description { get; init; }

    /// <summary>The slugs the agent declares.</summary>
    public IReadOnlyList<string> Capabilities { get; init; } = Array.Empty<string>();

    /// <summary>The agent's public JWKS; required for AAuth and proof-of-possession flows.</summary>
    public string? JwksUri { get; init; }

    /// <summary>The wire body, validating the required fields.</summary>
    public Dictionary<string, object?> ToBody()
    {
        if (string.IsNullOrWhiteSpace(Name))
        {
            throw new LumoAuthValidationException("name is required to register an agent");
        }
        if (string.IsNullOrWhiteSpace(ClientId))
        {
            throw new LumoAuthValidationException("clientId is required to register an agent");
        }
        var body = new Dictionary<string, object?>(StringComparer.Ordinal)
        {
            ["name"] = Name,
            ["client_id"] = ClientId,
        };
        if (!string.IsNullOrWhiteSpace(Description))
        {
            body["description"] = Description;
        }
        if (Capabilities.Count > 0)
        {
            body["capabilities"] = Capabilities;
        }
        if (!string.IsNullOrWhiteSpace(JwksUri))
        {
            body["jwks_uri"] = JwksUri;
        }
        return body;
    }
}

/// <summary>A token bound to one secured MCP server (its <c>aud</c> is the server's resource URL).</summary>
public sealed record McpToken(string AccessToken, string? TokenType, int ExpiresIn, string? Scope)
{
    public IReadOnlyList<string> Scopes => ModelHelpers.SplitScopes(Scope);
}

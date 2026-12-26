using System.Text.Json;
using System.Text.Json.Serialization;
using LumoAuth.Errors;

namespace LumoAuth.Models;

/// <summary>The decision returned by the Ask API.</summary>
public sealed record AgentAskResult : IRawPayload<AgentAskResult>
{
    /// <summary><see cref="DecidedBy"/>: the agent's capabilities decided.</summary>
    public const string DecidedByCapability = "capability";

    /// <summary><see cref="DecidedBy"/>: LumoAuth's policy decision point decided.</summary>
    public const string DecidedByPdp = "pdp";

    /// <summary><see cref="DecidedBy"/>: an explicit ABAC deny decided.</summary>
    public const string DecidedByDenyOverride = "deny_override";

    [JsonPropertyName("allowed"), JsonConverter(typeof(StrictTrueConverter))] public bool Allowed { get; init; }
    [JsonPropertyName("action")] public string? Action { get; init; }
    [JsonPropertyName("reason")] public string? Reason { get; init; }
    [JsonPropertyName("audit_id")] public string? AuditId { get; init; }

    /// <summary>
    /// The ID of the action record that LumoAuth wrote for this decision (<c>act_</c> and 24 hex characters), or null
    /// when the answer has none. Pass it as <see cref="ToolCallReceipt.ActionId"/>, so that the receipt of the call
    /// and the decision are one record.
    /// </summary>
    [JsonPropertyName("action_id")] public string? ActionId { get; init; }

    /// <summary>
    /// What made the decision: <see cref="DecidedByCapability"/> (the agent's capabilities), <see cref="DecidedByPdp"/>
    /// (LumoAuth's policy decision point: a policy or relationship allowed what the capabilities do not cover,
    /// and every decision for a user) or <see cref="DecidedByDenyOverride"/> (an explicit ABAC deny); null when
    /// the server did not say.
    /// </summary>
    [JsonPropertyName("decided_by")] public string? DecidedBy { get; init; }
    [JsonPropertyName("context")] public IReadOnlyDictionary<string, JsonElement> Context { get; init; } = new Dictionary<string, JsonElement>();
    [JsonIgnore] public JsonElement Raw { get; init; }

    public AgentAskResult WithRaw(JsonElement raw) => this with { Raw = raw };

    private bool PrintMembers(System.Text.StringBuilder builder) => ModelHelpers.PrintWithoutJson(this, builder);
}

/// <summary>
/// The budget of an agent, as UserInfo (<c>budget_policy</c>) and the usage report return it: the limits that
/// are set, the usage in the current UTC hour, day and month, and the server's verdict.
/// </summary>
/// <remarks>
/// A limit that is not set is null (no limit). The usage counters are 0 when the server did not send them.
/// Tokens and cost count only reported usage (<c>agent.ReportUsageAsync</c>). Every member is read leniently:
/// a number may also come as a numeric string, a value of another type reads as unset, so one odd stored
/// value never makes UserInfo unreadable. <see cref="Raw"/> holds the whole object, also for a budget inside UserInfo.
/// </remarks>
[JsonConverter(typeof(AgentBudgetConverter))]
public sealed record AgentBudget : IRawPayload<AgentBudget>
{
    /// <summary>The empty policy: no limit, never exhausted.</summary>
    public static readonly AgentBudget None = new();

    /// <summary><c>max_tokens_per_day</c>; 0 when none. A value beyond the <see cref="int"/> range reads as <see cref="int.MaxValue"/> (the exact value is in <see cref="Raw"/>).</summary>
    public int MaxTokensPerDay { get; init; }

    /// <summary><c>tokens_used_today</c>; beyond the <see cref="int"/> range it reads as <see cref="int.MaxValue"/>.</summary>
    public int TokensUsedToday { get; init; }

    /// <summary><c>max_api_calls_per_hour</c>.</summary>
    public long? MaxApiCallsPerHour { get; init; }

    /// <summary><c>max_api_calls_per_day</c>.</summary>
    public long? MaxApiCallsPerDay { get; init; }

    /// <summary><c>max_tokens_per_hour</c>.</summary>
    public long? MaxTokensPerHour { get; init; }

    /// <summary><c>max_cost_per_day_usd</c>.</summary>
    public double? MaxCostPerDayUsd { get; init; }

    /// <summary><c>max_cost_per_month_usd</c>.</summary>
    public double? MaxCostPerMonthUsd { get; init; }

    /// <summary><c>hard_limit</c>: a daily cost limit in USD, like <see cref="MaxCostPerDayUsd"/>; the lower of the two applies.</summary>
    public double? HardLimitUsd { get; init; }

    /// <summary><c>api_calls_this_hour</c>.</summary>
    public long ApiCallsThisHour { get; init; }

    /// <summary><c>api_calls_today</c>.</summary>
    public long ApiCallsToday { get; init; }

    /// <summary><c>tokens_used_this_hour</c>.</summary>
    public long TokensUsedThisHour { get; init; }

    /// <summary><c>cost_today_usd</c>.</summary>
    public double CostTodayUsd { get; init; }

    /// <summary><c>cost_this_month_usd</c>.</summary>
    public double CostThisMonthUsd { get; init; }

    /// <summary><c>max_steps</c>: a setting that LumoAuth stores but does not enforce, for your agent to apply; null when unset or not a whole number.</summary>
    public int? MaxSteps { get; init; }

    /// <summary><c>timeout_seconds</c>: like <see cref="MaxSteps"/>.</summary>
    public int? TimeoutSeconds { get; init; }

    /// <summary>
    /// The server's own verdict (<c>exhausted</c>): true when any limit (calls, tokens or cost, per
    /// hour, day or month) is reached; null when the server did not report it.
    /// </summary>
    public bool? ReportedExhausted { get; init; }

    public JsonElement Raw { get; init; }

    public AgentBudget WithRaw(JsonElement raw) => this with { Raw = raw };

    /// <summary>
    /// Whether the agent's budget is spent, so the next metered call would get 429. Uses the server's verdict
    /// when reported (any limit, any window). Otherwise it compares every limit that is set with the usage of
    /// its window, as the server does; a policy without limits is never exhausted.
    /// </summary>
    public bool Exhausted => ReportedExhausted ?? (
        Reached(MaxApiCallsPerHour, ApiCallsThisHour)
        || Reached(MaxApiCallsPerDay, ApiCallsToday)
        || Reached(MaxTokensPerHour, TokensUsedThisHour)
        || (MaxTokensPerDay > 0 && TokensUsedToday >= MaxTokensPerDay)
        || Reached(MaxCostPerDayUsd, CostTodayUsd)
        || Reached(MaxCostPerMonthUsd, CostThisMonthUsd)
        || Reached(HardLimitUsd, CostTodayUsd));

    private static bool Reached(double? limit, double used) => limit is > 0 && used >= limit.Value;

    private bool PrintMembers(System.Text.StringBuilder builder) => ModelHelpers.PrintWithoutJson(this, builder);
}

/// <summary>Reads and writes <see cref="AgentBudget"/> from the whole JSON object, leniently (see its remarks).</summary>
public sealed class AgentBudgetConverter : JsonConverter<AgentBudget>
{
    public override AgentBudget? Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        using var document = JsonDocument.ParseValue(ref reader);
        var raw = document.RootElement.Clone();
        if (raw.ValueKind != JsonValueKind.Object)
        {
            return raw.ValueKind == JsonValueKind.Null ? null : AgentBudget.None;
        }
        return new AgentBudget
        {
            MaxTokensPerDay = ClampToInt(Count(raw, "max_tokens_per_day")),
            TokensUsedToday = ClampToInt(Count(raw, "tokens_used_today")),
            MaxApiCallsPerHour = Positive(Count(raw, "max_api_calls_per_hour")),
            MaxApiCallsPerDay = Positive(Count(raw, "max_api_calls_per_day")),
            MaxTokensPerHour = Positive(Count(raw, "max_tokens_per_hour")),
            MaxCostPerDayUsd = Positive(Amount(raw, "max_cost_per_day_usd")),
            MaxCostPerMonthUsd = Positive(Amount(raw, "max_cost_per_month_usd")),
            HardLimitUsd = Positive(Amount(raw, "hard_limit")),
            ApiCallsThisHour = Count(raw, "api_calls_this_hour") ?? 0,
            ApiCallsToday = Count(raw, "api_calls_today") ?? 0,
            TokensUsedThisHour = Count(raw, "tokens_used_this_hour") ?? 0,
            CostTodayUsd = Amount(raw, "cost_today_usd") ?? 0,
            CostThisMonthUsd = Amount(raw, "cost_this_month_usd") ?? 0,
            MaxSteps = WholeSetting(raw, "max_steps"),
            TimeoutSeconds = WholeSetting(raw, "timeout_seconds"),
            ReportedExhausted = raw.TryGetProperty("exhausted", out var exhausted) && exhausted.ValueKind is JsonValueKind.True or JsonValueKind.False
                ? exhausted.GetBoolean()
                : null,
            Raw = raw,
        };
    }

    public override void Write(Utf8JsonWriter writer, AgentBudget value, JsonSerializerOptions options)
    {
        if (value.Raw.ValueKind == JsonValueKind.Object)
        {
            value.Raw.WriteTo(writer);
            return;
        }
        writer.WriteStartObject();
        void Number(string name, double? number)
        {
            if (number is { } n)
            {
                writer.WriteNumber(name, n);
            }
        }
        if (value.MaxTokensPerDay > 0)
        {
            writer.WriteNumber("max_tokens_per_day", value.MaxTokensPerDay);
        }
        Number("max_api_calls_per_hour", value.MaxApiCallsPerHour);
        Number("max_api_calls_per_day", value.MaxApiCallsPerDay);
        Number("max_tokens_per_hour", value.MaxTokensPerHour);
        Number("max_cost_per_day_usd", value.MaxCostPerDayUsd);
        Number("max_cost_per_month_usd", value.MaxCostPerMonthUsd);
        Number("hard_limit", value.HardLimitUsd);
        Number("max_steps", value.MaxSteps);
        Number("timeout_seconds", value.TimeoutSeconds);
        writer.WriteNumber("api_calls_this_hour", value.ApiCallsThisHour);
        writer.WriteNumber("api_calls_today", value.ApiCallsToday);
        writer.WriteNumber("tokens_used_this_hour", value.TokensUsedThisHour);
        writer.WriteNumber("tokens_used_today", value.TokensUsedToday);
        writer.WriteNumber("cost_today_usd", value.CostTodayUsd);
        writer.WriteNumber("cost_this_month_usd", value.CostThisMonthUsd);
        if (value.ReportedExhausted is { } exhausted)
        {
            writer.WriteBoolean("exhausted", exhausted);
        }
        writer.WriteEndObject();
    }

    private static decimal? Number(JsonElement raw, string name)
    {
        if (!raw.TryGetProperty(name, out var value))
        {
            return null;
        }
        if (value.ValueKind == JsonValueKind.Number)
        {
            if (value.TryGetDecimal(out var d))
            {
                return d;
            }
            return value.TryGetDouble(out var big) && big > 0 ? decimal.MaxValue : null;
        }
        if (value.ValueKind == JsonValueKind.String
            && decimal.TryParse(value.GetString()?.Trim(), System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out var parsed))
        {
            return parsed;
        }
        return null;
    }

    private static long? Count(JsonElement raw, string name)
    {
        // The server reports counts and count limits as whole numbers; a fraction is rounded up, as it does.
        return Number(raw, name) is { } n && n >= 0 ? (n >= long.MaxValue ? long.MaxValue : (long)Math.Ceiling(n)) : null;
    }

    private static double? Amount(JsonElement raw, string name) => Number(raw, name) is { } n && n >= 0 ? (double)n : null;

    private static int? WholeSetting(JsonElement raw, string name)
    {
        return Number(raw, name) is { } n && n >= 1 && n <= int.MaxValue ? (int)Math.Truncate(n) : null;
    }

    private static long? Positive(long? value) => value is > 0 ? value : null;

    private static double? Positive(double? value) => value is > 0 ? value : null;

    private static int ClampToInt(long? value) => value is { } v ? (int)Math.Min(v, int.MaxValue) : 0;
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

    private bool PrintMembers(System.Text.StringBuilder builder) => ModelHelpers.PrintWithoutJson(this, builder);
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

    private bool PrintMembers(System.Text.StringBuilder builder) => ModelHelpers.PrintWithoutJson(this, builder);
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

    private bool PrintMembers(System.Text.StringBuilder builder) => ModelHelpers.PrintWithoutJson(this, builder);
}

/// <summary>
/// An agent registration.
/// <code>
/// new RegisterAgentRequest
/// {
///     Name = "Document Analyser",
///     ClientId = clientId,
///     Description = "Summarises documents",
///     Capabilities = ["documents:read", "web:search"],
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

    private bool PrintMembers(System.Text.StringBuilder builder)
    {
        builder.Append("AccessToken = ").Append(ModelHelpers.Presence(AccessToken)).Append(", TokenType = ").Append(TokenType)
            .Append(", ExpiresIn = ").Append(ExpiresIn).Append(", Scope = ").Append(Scope);
        return true;
    }
}

/// <summary>
/// Per-call options of the agent calls that LumoAuth audits (<c>AskAsync</c>, <c>IsAllowedAsync</c>,
/// <c>AuthorizeMcpToolAsync</c>).
/// </summary>
public sealed record AgentCallOptions
{
    /// <summary>
    /// The W3C <c>traceparent</c> header of the caller's current span, for example
    /// <c>00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01</c>. LumoAuth writes its trace ID into the audit entries
    /// of the call, so they line up with the agent's own trace. A value that is not valid is ignored: the SDK then
    /// takes the client's <c>TraceparentProvider</c>, <c>System.Diagnostics.Activity.Current</c> or a new trace. You
    /// need this option only for a trace that is not the current <c>Activity</c>. See <see cref="TraceContext"/>.
    /// </summary>
    public string? Traceparent { get; init; }

    /// <summary>The header value of the call as given. The transport validates it and never sends a value that is not valid.</summary>
    internal string? TraceparentHeader() => Traceparent;
}

/// <summary>The answer of <c>ListConnectionsAsync</c>: the calling agent and the token vault connections that it may use.</summary>
public sealed record AgentConnections : IRawPayload<AgentConnections>
{
    [JsonPropertyName("agent")] public AgentSummary Agent { get; init; } = new();
    [JsonPropertyName("connections")] public IReadOnlyList<AgentConnection> Connections { get; init; } = Array.Empty<AgentConnection>();
    [JsonIgnore] public JsonElement Raw { get; init; }

    public AgentConnections WithRaw(JsonElement raw) => this with { Raw = raw };

    private bool PrintMembers(System.Text.StringBuilder builder) => ModelHelpers.PrintWithoutJson(this, builder);
}

/// <summary>The calling agent, as the token vault names it.</summary>
public sealed record AgentSummary
{
    [JsonPropertyName("agent_id")] public string? AgentId { get; init; }
    [JsonPropertyName("name")] public string? Name { get; init; }
    [JsonPropertyName("status")] public string? Status { get; init; }
}

/// <summary>One token vault connection that the agent may use. No secret is part of it.</summary>
public sealed record AgentConnection
{
    /// <summary>The ID to pass to <c>GetConnectionTokenAsync</c> (<c>conn_…</c>).</summary>
    [JsonPropertyName("connection_id")] public string ConnectionId { get; init; } = "";
    [JsonPropertyName("name")] public string? Name { get; init; }
    [JsonPropertyName("provider")] public string? Provider { get; init; }
    [JsonPropertyName("provider_label")] public string? ProviderLabel { get; init; }
    [JsonPropertyName("grant_mode")] public string? GrantMode { get; init; }
    [JsonPropertyName("scopes")] public IReadOnlyList<string> Scopes { get; init; } = Array.Empty<string>();

    /// <summary>True when each user links an account; pass the user to <c>GetConnectionTokenAsync</c>.</summary>
    [JsonPropertyName("user_delegated")] public bool UserDelegated { get; init; }

    /// <summary>For a machine connection: the status of its credential (<c>not_established</c> when none exists yet); null otherwise.</summary>
    [JsonPropertyName("machine_grant_status")] public string? MachineGrantStatus { get; init; }

    /// <summary>For a user-delegated connection: how many users linked an account; null otherwise.</summary>
    [JsonPropertyName("linked_users")] public int? LinkedUsers { get; init; }
}

/// <summary>
/// A live access token of an outside provider from the token vault. Use it at once and do not store it; the vault
/// refreshes it. It never appears in <see cref="object.ToString"/>.
/// </summary>
public sealed record ConnectionToken : IRawPayload<ConnectionToken>
{
    [JsonPropertyName("access_token")] public string AccessToken { get; init; } = "";
    [JsonPropertyName("token_type")] public string? TokenType { get; init; }

    /// <summary>When the provider token expires; null when it does not.</summary>
    [JsonPropertyName("expires_at")] public DateTimeOffset? ExpiresAt { get; init; }
    [JsonPropertyName("scopes")] public IReadOnlyList<string> Scopes { get; init; } = Array.Empty<string>();
    [JsonIgnore] public JsonElement Raw { get; init; }

    public ConnectionToken WithRaw(JsonElement raw) => this with { Raw = raw };

    private bool PrintMembers(System.Text.StringBuilder builder)
    {
        builder.Append("AccessToken = ").Append(ModelHelpers.Presence(AccessToken)).Append(", TokenType = ").Append(TokenType)
            .Append(", ExpiresAt = ").Append(ExpiresAt).Append(", Scopes = [").Append(string.Join(", ", Scopes ?? Array.Empty<string>())).Append(']');
        return true;
    }
}

/// <summary>
/// A workload attestation: the agent's runtime presents a cloud-issued OIDC token (GitHub Actions, GCP, AWS,
/// Kubernetes, Azure, SPIFFE, …) and gets a short-lived access token for the agent, with no client secret.
/// </summary>
/// <param name="AgentId">the agent (<c>agt_…</c>). Required.</param>
/// <param name="AttestationToken">the workload's OIDC token. Required.</param>
public sealed record WorkloadAttestationRequest(string AgentId, string AttestationToken)
{
    /// <summary>A request for the agent that <c>LUMOAUTH_AGENT_ID</c> names.</summary>
    public static WorkloadAttestationRequest ForConfiguredAgent(string attestationToken) => new("", attestationToken);

    /// <summary>Fewer scope values than the agent's capabilities; each must be covered by a capability (else 400 <c>invalid_scope</c>). Empty: every capability.</summary>
    public IReadOnlyList<string> Scopes { get; init; } = Array.Empty<string>();

    private bool PrintMembers(System.Text.StringBuilder builder)
    {
        builder.Append("AgentId = ").Append(AgentId).Append(", AttestationToken = ").Append(ModelHelpers.Presence(AttestationToken))
            .Append(", Scopes = [").Append(string.Join(", ", Scopes ?? Array.Empty<string>())).Append(']');
        return true;
    }
}

/// <summary>The answer to a workload attestation: a 15-minute agent access token and the verified workload identity.</summary>
public sealed record WorkloadAttestation : IRawPayload<WorkloadAttestation>
{
    [JsonPropertyName("access_token")] public string AccessToken { get; init; } = "";

    /// <summary><c>DPoP</c> when the token is bound to the key of the proof, otherwise <c>Bearer</c>.</summary>
    [JsonPropertyName("token_type")] public string? TokenType { get; init; }
    [JsonPropertyName("expires_in")] public int ExpiresIn { get; init; }

    /// <summary>The issued scope values, space-separated.</summary>
    [JsonPropertyName("scope")] public string? Scope { get; init; }

    /// <summary>The verified workload identity (<c>provider</c>, <c>subject</c>, <c>issuer</c>, <c>audience_generic</c>).</summary>
    [JsonPropertyName("identity")] public IReadOnlyDictionary<string, JsonElement> Identity { get; init; } = new Dictionary<string, JsonElement>();
    [JsonIgnore] public JsonElement Raw { get; init; }

    public WorkloadAttestation WithRaw(JsonElement raw) => this with { Raw = raw };

    public IReadOnlyList<string> Scopes => ModelHelpers.SplitScopes(Scope);

    private bool PrintMembers(System.Text.StringBuilder builder)
    {
        builder.Append("AccessToken = ").Append(ModelHelpers.Presence(AccessToken)).Append(", TokenType = ").Append(TokenType)
            .Append(", ExpiresIn = ").Append(ExpiresIn).Append(", Scope = ").Append(Scope);
        return true;
    }
}

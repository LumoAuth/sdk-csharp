using System.Text.Json;
using System.Text.Json.Serialization;
using LumoAuth.Errors;

namespace LumoAuth.Models;

/// <summary>An ephemeral task.</summary>
public sealed record CreateTaskRequest
{
    public static readonly CreateTaskRequest Empty = new();

    /// <summary>A human-readable label ("Analyse Q4 report").</summary>
    public string? Name { get; init; }

    /// <summary>A category ("research", "analysis").</summary>
    public string? Type { get; init; }

    /// <summary>The user's email when the agent acts for someone.</summary>
    public string? OnBehalfOf { get; init; }

    public static CreateTaskRequest Named(string name) => new() { Name = name };

    public CreateTaskRequest OfType(string type) => this with { Type = type };

    public CreateTaskRequest OnBehalfOfUser(string user) => this with { OnBehalfOf = user };

    public Dictionary<string, object?> ToBody()
    {
        var body = new Dictionary<string, object?>(StringComparer.Ordinal);
        if (!string.IsNullOrWhiteSpace(Name))
        {
            body["name"] = Name;
        }
        if (!string.IsNullOrWhiteSpace(Type))
        {
            body["type"] = Type;
        }
        if (!string.IsNullOrWhiteSpace(OnBehalfOf))
        {
            body["on_behalf_of"] = OnBehalfOf;
        }
        return body;
    }
}

/// <summary>How a JIT task ended.</summary>
public enum TaskResult
{
    Completed,
    Failed,
    Cancelled,
}

/// <summary>How a task ended, for the audit record.</summary>
/// <param name="Result">defaults to <see cref="TaskResult.Completed"/></param>
/// <param name="Notes">attached to the audit record</param>
public sealed record EvaluateTaskRequest(TaskResult Result = TaskResult.Completed, string? Notes = null)
{
    public static EvaluateTaskRequest Completed() => new();

    public Dictionary<string, object?> ToBody()
    {
        var body = new Dictionary<string, object?>(StringComparer.Ordinal) { ["result"] = Result.ToWire() };
        if (!string.IsNullOrWhiteSpace(Notes))
        {
            body["notes"] = Notes;
        }
        return body;
    }
}

/// <summary>An ephemeral JIT task: an isolated agent sub-identity that permissions attach to.</summary>
public sealed record JitTask : IRawPayload<JitTask>
{
    [JsonPropertyName("task_id")] public string TaskId { get; init; } = "";
    [JsonPropertyName("caep_session_id")] public string? CaepSessionId { get; init; }
    [JsonPropertyName("expires_at")] public DateTimeOffset? ExpiresAt { get; init; }
    [JsonIgnore] public JsonElement Raw { get; init; }

    public JitTask WithRaw(JsonElement raw) => this with { Raw = raw };
}

/// <summary>
/// An RFC 9396 Just-in-Time permission request.
/// <code>
/// new PermissionRequest(taskId, new { type = "file_access", actions = new[] { "read" }, identifier = "report.pdf" })
/// {
///     Justification = "The user asked for a Q4 summary",
///     Ttl = 300,
/// }
/// </code>
/// </summary>
/// <param name="TaskId">the task the permission attaches to. Required.</param>
/// <param name="AuthorizationDetails">the RFC 9396 structured object (any JSON-serializable object). Required.</param>
public sealed record PermissionRequest(string TaskId, object AuthorizationDetails)
{
    /// <summary>The longest lifetime the server will grant a JIT token, in seconds (15 min).</summary>
    public const int MaxTtl = 900;

    /// <summary>The requested lifetime when a call does not specify one, in seconds.</summary>
    public const int DefaultTtl = 300;

    /// <summary>The human-readable reason shown to an approver.</summary>
    public string? Justification { get; init; }

    /// <summary>The requested token lifetime in seconds, capped at <see cref="MaxTtl"/>; 0 means <see cref="DefaultTtl"/>.</summary>
    public int Ttl { get; init; }

    /// <summary>The effective TTL: the default when unset, capped at the server maximum.</summary>
    public int EffectiveTtl => Math.Min(Ttl <= 0 ? DefaultTtl : Ttl, MaxTtl);

    public Dictionary<string, object?> ToBody()
    {
        if (string.IsNullOrWhiteSpace(TaskId))
        {
            throw new LumoAuthValidationException("taskId is required - create a task first");
        }
        if (AuthorizationDetails is null || Internal.Json.ToElement(AuthorizationDetails) is { ValueKind: JsonValueKind.Object } o && !o.EnumerateObject().Any())
        {
            throw new LumoAuthValidationException("authorizationDetails is required (RFC 9396)");
        }
        var body = new Dictionary<string, object?>(StringComparer.Ordinal)
        {
            ["task_id"] = TaskId,
            ["authorization_details"] = AuthorizationDetails,
            ["requested_ttl"] = EffectiveTtl,
        };
        if (!string.IsNullOrWhiteSpace(Justification))
        {
            body["justification"] = Justification;
        }
        return body;
    }
}

/// <summary>The state of a Just-in-Time permission request.</summary>
public sealed record JitRequest : IRawPayload<JitRequest>
{
    public const string StatusApproved = "approved";
    public const string StatusPending = "pending";
    public const string StatusDenied = "denied";

    [JsonPropertyName("request_id")] public string RequestId { get; init; } = "";

    /// <summary><see cref="StatusApproved"/>, <see cref="StatusPending"/>, <see cref="StatusDenied"/>, or a newer server value.</summary>
    [JsonPropertyName("status")] public string? Status { get; init; }

    [JsonPropertyName("risk_level")] public string? RiskLevel { get; init; }
    [JsonPropertyName("task_id")] public string? TaskId { get; init; }
    [JsonPropertyName("token_url")] public string? TokenUrl { get; init; }
    [JsonPropertyName("status_url")] public string? StatusUrl { get; init; }
    [JsonPropertyName("expires_at")] public DateTimeOffset? ExpiresAt { get; init; }
    [JsonPropertyName("granted_ttl")] public int GrantedTtl { get; init; }
    [JsonPropertyName("authorization_details")] public IReadOnlyDictionary<string, JsonElement> AuthorizationDetails { get; init; } = new Dictionary<string, JsonElement>();
    [JsonIgnore] public JsonElement Raw { get; init; }

    public JitRequest WithRaw(JsonElement raw) => this with { Raw = raw };

    public bool IsApproved => Status == StatusApproved;
    public bool IsPending => Status == StatusPending;
    public bool IsDenied => Status == StatusDenied;
}

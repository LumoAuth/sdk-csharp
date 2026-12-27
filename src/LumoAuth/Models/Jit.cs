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

    /// <summary>
    /// The ID of an open task of the same agent, when the new task is one step of it. LumoAuth then links the two
    /// tasks, and the audit log shows the step under its parent.
    /// </summary>
    public string? ParentTaskId { get; init; }

    public static CreateTaskRequest Named(string name) => new() { Name = name };

    /// <summary>The same request as a step of an open task.</summary>
    public CreateTaskRequest ChildOf(string parentTaskId) => this with { ParentTaskId = parentTaskId };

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
        if (!string.IsNullOrWhiteSpace(ParentTaskId))
        {
            body["parent_task_id"] = ParentTaskId;
        }
        Internal.SafeValues.RefuseBlank(OnBehalfOf, nameof(OnBehalfOf));
        if (OnBehalfOf is not null)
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

/// <summary>The body of the evaluation of a JIT task. LumoAuth does not read its members and records no outcome.</summary>
/// <param name="Result">has no effect; defaults to <see cref="TaskResult.Completed"/></param>
/// <param name="Notes">has no effect</param>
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

    /// <summary>The task that this task is a step of, or null.</summary>
    [JsonPropertyName("parent_task_id")] public string? ParentTaskId { get; init; }
    [JsonIgnore] public JsonElement Raw { get; init; }

    public JitTask WithRaw(JsonElement raw) => this with { Raw = raw };

    private bool PrintMembers(System.Text.StringBuilder builder) => ModelHelpers.PrintWithoutJson(this, builder);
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

    private bool PrintMembers(System.Text.StringBuilder builder) => ModelHelpers.PrintWithoutJson(this, builder);
}

/// <summary>
/// What one use of a JIT grant is redeemed for (<c>Jit.RedeemAsync</c>). There are two forms: the JIT token as the
/// credential (<see cref="WithToken"/>), or the agent's own credential with the ID of the grant (<see cref="ForGrant"/>).
/// The SDK sends only the members that you set.
/// </summary>
public sealed record JitRedeemRequest
{
    /// <summary>The JIT token, as the credential of the request. The client's own credential is not sent with it.</summary>
    public string? Token { get; init; }

    /// <summary>The ID of the grant. Required without <see cref="Token"/>.</summary>
    public string? GrantId { get; init; }

    /// <summary>The digest of the call that is about to run: 64 lower-case hex characters (<see cref="CallDigest"/>).</summary>
    public string? CallSha256 { get; init; }

    /// <summary>The call that is about to run, in place of <see cref="CallSha256"/>: the SDK computes the digest. The arguments are never sent.</summary>
    public ActionCall? Call { get; init; }

    /// <summary>The amount of this use as a decimal string, for example <c>"50.00"</c>. It is text because a binary number can change the amount.</summary>
    public string? Amount { get; init; }

    /// <summary>The ISO 4217 code of the currency in capital letters, for example <c>USD</c>. Required with <see cref="Amount"/>.</summary>
    public string? Currency { get; init; }

    /// <summary>A redemption with the JIT token as the credential. The code that received the token calls it.</summary>
    public static JitRedeemRequest WithToken(string jitToken) => new() { Token = jitToken };

    /// <summary>A redemption by the agent itself, with its own credential and the ID of the grant.</summary>
    public static JitRedeemRequest ForGrant(string grantId) => new() { GrantId = grantId };

    internal Dictionary<string, object?> ToBody()
    {
        Internal.SafeValues.RefuseBlank(Token, nameof(Token));
        if (Token is null && string.IsNullOrWhiteSpace(GrantId))
        {
            throw new LumoAuthValidationException("a redemption needs the JIT token (JitRedeemRequest.WithToken) or the ID of the grant (JitRedeemRequest.ForGrant)");
        }
        var body = new Dictionary<string, object?>(StringComparer.Ordinal);
        if (!string.IsNullOrWhiteSpace(GrantId))
        {
            body["grant_id"] = GrantId;
        }
        if (ActionCall.DigestToSend(CallSha256, Call) is { } digest)
        {
            body["call_sha256"] = digest;
        }
        if (!string.IsNullOrEmpty(Amount))
        {
            if (string.IsNullOrEmpty(Currency))
            {
                throw new LumoAuthValidationException("Currency is required with Amount");
            }
            body["amount"] = Amount;
        }
        if (!string.IsNullOrEmpty(Currency))
        {
            if (Currency.Length != 3 || !Currency.All(c => c is >= 'A' and <= 'Z'))
            {
                throw new LumoAuthValidationException("Currency is an ISO 4217 code of three capital letters, for example USD");
            }
            body["currency"] = Currency;
        }
        return body;
    }

    // The token is a credential: a debug form shows only that it is there.
    private bool PrintMembers(System.Text.StringBuilder builder)
    {
        builder.Append("Token = ").Append(ModelHelpers.Presence(Token)).Append(", GrantId = ").Append(GrantId)
            .Append(", CallSha256 = ").Append(CallSha256).Append(", Call = ").Append(Call)
            .Append(", Amount = ").Append(Amount).Append(", Currency = ").Append(Currency);
        return true;
    }
}

/// <summary>One redeemed use of a JIT grant. It exists only when LumoAuth confirmed the redemption.</summary>
public sealed record JitRedemption
{
    public string? GrantId { get; init; }

    public string? AgentId { get; init; }

    public string? TaskId { get; init; }

    /// <summary>The facts of the grant as LumoAuth stored them.</summary>
    public JsonElement? AuthorizationDetails { get; init; }

    public string? CallSha256 { get; init; }

    /// <summary>The amount of this use, as LumoAuth answered it.</summary>
    public string? Amount { get; init; }

    public string? Currency { get; init; }

    /// <summary>The number of this use: 1 for the first.</summary>
    public int? Use { get; init; }

    public int? MaxUses { get; init; }

    public int? UsesRemaining { get; init; }

    /// <summary>The time until which the grant can be redeemed.</summary>
    public DateTimeOffset? ExpiresAt { get; init; }

    /// <summary>LumoAuth's full answer.</summary>
    public JsonElement Raw { get; init; }

    private bool PrintMembers(System.Text.StringBuilder builder) => ModelHelpers.PrintWithoutJson(this, builder);
}

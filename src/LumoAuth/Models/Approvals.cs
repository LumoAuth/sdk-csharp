using System.Text.Json;
using System.Text.Json.Serialization;
using LumoAuth.Errors;

namespace LumoAuth.Models;

/// <summary>The severity tier of an approval request; it drives the visual treatment on the approver's phone.</summary>
[JsonConverter(typeof(ApprovalImpactConverter))]
public enum ApprovalImpact
{
    Low,
    Medium,
    High,
    Critical,
}

/// <summary>Reads and writes <see cref="ApprovalImpact"/> in its lowercase wire form; unknown values read as the default (Medium) rather than failing.</summary>
public sealed class ApprovalImpactConverter : JsonConverter<ApprovalImpact>
{
    public override ApprovalImpact Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        var value = reader.TokenType == JsonTokenType.String ? reader.GetString() : null;
        return Parse(value) ?? ApprovalImpact.Medium;
    }

    public override void Write(Utf8JsonWriter writer, ApprovalImpact value, JsonSerializerOptions options)
    {
        writer.WriteStringValue(value.ToWire());
    }

    /// <summary>Parses a wire value; unknown values (including null) become null.</summary>
    public static ApprovalImpact? Parse(string? value)
    {
        return value?.ToLowerInvariant() switch
        {
            "low" => ApprovalImpact.Low,
            "medium" => ApprovalImpact.Medium,
            "high" => ApprovalImpact.High,
            "critical" => ApprovalImpact.Critical,
            _ => null,
        };
    }
}

/// <summary>
/// A push-approval request.
/// <code>
/// new ApprovalRequest
/// {
///     TaskId = "wire-001",
///     Reason = "Wire $4,500 to vendor INV-7741",
///     OnBehalfOf = "ada@acme.com",
///     Impact = ApprovalImpact.High,
///     Meta = new { amount = 4500, vendor = "INV-7741" },
/// }
/// </code>
/// </summary>
public sealed record ApprovalRequest
{
    /// <summary>The task the agent is operating against. Required.</summary>
    public required string TaskId { get; init; }

    /// <summary>The description shown on the approver's phone. Required.</summary>
    public required string Reason { get; init; }

    /// <summary>The user the agent is acting for (email or user ID). Required.</summary>
    public required string OnBehalfOf { get; init; }

    /// <summary>The severity tier; defaults to <see cref="ApprovalImpact.Medium"/>.</summary>
    public ApprovalImpact Impact { get; init; } = ApprovalImpact.Medium;

    /// <summary>Structured fields (vendor, amount, ...) shown to the user; any JSON-serializable object.</summary>
    public object? Meta { get; init; }

    public Dictionary<string, object?> ToBody()
    {
        if (string.IsNullOrWhiteSpace(TaskId))
        {
            throw new LumoAuthValidationException("taskId is required");
        }
        if (string.IsNullOrWhiteSpace(Reason))
        {
            throw new LumoAuthValidationException("reason is required");
        }
        if (string.IsNullOrWhiteSpace(OnBehalfOf))
        {
            throw new LumoAuthValidationException("onBehalfOf is required");
        }
        var body = new Dictionary<string, object?>(StringComparer.Ordinal)
        {
            ["task_id"] = TaskId,
            ["reason"] = Reason,
            ["impact"] = Impact.ToWire(),
            ["on_behalf_of"] = OnBehalfOf,
        };
        if (Meta is not null)
        {
            body["meta"] = Meta;
        }
        return body;
    }
}

/// <summary>
/// The human who responded to an approval request. The status endpoint sends
/// <c>{"user_id": "…"}</c> once the request is approved; it does not echo the email address.
/// </summary>
public sealed record Approver
{
    [JsonPropertyName("user_id")] public string? UserId { get; init; }
    /// <summary>Not sent by current servers (they return only <c>user_id</c>); kept for older replies.</summary>
    [JsonPropertyName("email")] public string? Email { get; init; }
}

/// <summary>The state of a push-approval request.</summary>
public sealed record ApprovalResult
{
    public const string StatusPending = "pending";
    public const string StatusApproved = "approved";
    public const string StatusDenied = "denied";
    public const string StatusExpired = "expired";

    /// <summary>
    /// The create call reached no push device. The server answered 202 and sent the user an email
    /// notice without an approval link. There is no <see cref="Token"/> and nothing to poll.
    /// </summary>
    public const string StatusEmailFallbackSent = "email_fallback_sent";

    /// <summary>
    /// <see cref="StatusPending"/>, <see cref="StatusApproved"/>, <see cref="StatusDenied"/>,
    /// <see cref="StatusExpired"/>, or (from the create call only) <see cref="StatusEmailFallbackSent"/>.
    /// </summary>
    [JsonPropertyName("status")] public string? Status { get; init; }

    /// <summary>The server's human-readable note, sent with <see cref="StatusEmailFallbackSent"/>.</summary>
    [JsonPropertyName("message")] public string? Message { get; init; }

    /// <summary>The approval token; present it as the credential for the side-effecting call the approval authorises.</summary>
    [JsonPropertyName("approval_token")] public string? Token { get; init; }

    [JsonPropertyName("task_id")] public string? TaskId { get; init; }
    [JsonPropertyName("impact")] public ApprovalImpact? Impact { get; init; }
    [JsonPropertyName("reason")] public string? Reason { get; init; }
    [JsonPropertyName("expires_at")] public DateTimeOffset? ExpiresAt { get; init; }
    [JsonPropertyName("responded_at")] public DateTimeOffset? RespondedAt { get; init; }
    [JsonPropertyName("approved_by")] public Approver? ApprovedBy { get; init; }

    /// <summary>A pending placeholder for a token, used before the first status poll.</summary>
    public static ApprovalResult Pending(string token) => new() { Status = StatusPending, Token = token };

    public bool IsApproved => Status == StatusApproved;
    public bool IsPending => Status == StatusPending;
    public bool IsDenied => Status == StatusDenied;

    /// <summary>True when the prompt reached no device and an email notice went out instead; never an approval.</summary>
    public bool IsEmailFallbackSent => Status == StatusEmailFallbackSent;

    private bool PrintMembers(System.Text.StringBuilder builder)
    {
        builder.Append("Status = ").Append(Status).Append(", Message = ").Append(Message)
            .Append(", Token = ").Append(ModelHelpers.Presence(Token)).Append(", TaskId = ").Append(TaskId)
            .Append(", Impact = ").Append(Impact).Append(", Reason = ").Append(Reason)
            .Append(", ExpiresAt = ").Append(ExpiresAt).Append(", RespondedAt = ").Append(RespondedAt)
            .Append(", ApprovedBy = ").Append(ApprovedBy);
        return true;
    }
}

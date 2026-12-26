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
/// An approval request. Without <see cref="OnBehalfOf"/> LumoAuth asks the agent's owner.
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

    /// <summary>
    /// The user who is asked (email address or user ID). Leave it out or set null, and LumoAuth asks the agent's
    /// owner. An empty value is refused.
    /// </summary>
    public string? OnBehalfOf { get; init; }

    /// <summary>
    /// The action as facts that the person approves: one object such as
    /// <c>new { type = "refunds", actions = new[] { "create" }, identifier = "order_8841", amount = "50.00", currency = "USD" }</c>
    /// (an anonymous object, a dictionary or a <see cref="JsonElement"/>). The SDK sends it unchanged, so write an
    /// amount as a string. LumoAuth checks the members and answers 400 <c>invalid_authorization_details</c> with the
    /// name of a wrong one.
    /// </summary>
    public object? AuthorizationDetails { get; init; }

    /// <summary>How long the person has to answer, in whole seconds. Without it LumoAuth uses its default.</summary>
    public int? ExpiresIn { get; init; }

    /// <summary>The severity tier; defaults to <see cref="ApprovalImpact.Medium"/>.</summary>
    public ApprovalImpact Impact { get; init; } = ApprovalImpact.Medium;

    /// <summary>Structured fields (vendor, amount, ...) shown to the user; any JSON-serializable object.</summary>
    public object? Meta { get; init; }

    /// <summary>
    /// The exact call that the approval is for: the name of the tool or the action, and its arguments. The SDK computes
    /// the call digest (<see cref="CallDigest"/>) and sends it as <c>authorization_details.call_sha256</c>, so the
    /// approval can be redeemed for this call only. Without <see cref="AuthorizationDetails"/> the SDK sends
    /// <c>{"type": name, "call_sha256": digest}</c>. The arguments themselves are never sent.
    /// </summary>
    public ActionCall? Call { get; init; }

    /// <summary>The call digest of <see cref="Call"/>, or null without a call.</summary>
    /// <exception cref="LumoAuthValidationException">The name is empty or longer than 128 characters, or the arguments cannot be digested.</exception>
    private string? CallDigestOrNull()
    {
        if (Call is null)
        {
            return null;
        }
        var length = Call.Name?.EnumerateRunes().Count() ?? 0;
        if (length is < 1 or > ActionCall.MaxNameLength)
        {
            throw new LumoAuthValidationException("the name of Call has 1 to 128 characters");
        }
        return CallDigest.Of(Call.Name!, Call.Arguments);
    }

    /// <summary>The <c>authorization_details</c> member as it is sent: the caller's object, with the call digest when <see cref="Call"/> is set.</summary>
    private JsonElement? DetailsToSend()
    {
        var digest = CallDigestOrNull();
        if (AuthorizationDetails is null)
        {
            return digest is null ? null : JsonSerializer.SerializeToElement(new Dictionary<string, string> { ["type"] = Call!.Name, ["call_sha256"] = digest });
        }
        JsonElement details;
        try
        {
            details = AuthorizationDetails is JsonElement given ? given : JsonSerializer.SerializeToElement(AuthorizationDetails, AuthorizationDetails.GetType());
        }
        catch (Exception e) when (e is JsonException or NotSupportedException or InvalidOperationException)
        {
            throw new LumoAuthValidationException("AuthorizationDetails cannot be written as JSON: pass one object with the facts of the action");
        }
        if (details.ValueKind != JsonValueKind.Object)
        {
            throw new LumoAuthValidationException("AuthorizationDetails is one object with the facts of the action, for example new { type = \"refunds\", amount = \"50.00\", currency = \"USD\" }");
        }
        if (digest is null)
        {
            return details;
        }
        if (details.TryGetProperty("call_sha256", out var own))
        {
            if (own.ValueKind != JsonValueKind.String || own.GetString() != digest)
            {
                throw new LumoAuthValidationException(
                    "AuthorizationDetails holds a call_sha256 that is not the digest of Call. Leave call_sha256 out, and the SDK writes it");
            }
            return details;
        }
        // A copy with the digest: the caller's object is not changed, and its other members keep their spelling.
        var copy = System.Text.Json.Nodes.JsonNode.Parse(details.GetRawText())!.AsObject();
        copy["call_sha256"] = digest;
        return JsonSerializer.SerializeToElement(copy);
    }

    /// <summary>
    /// What <c>RequireAsync</c> redeems one use for: the call digest when the request is bound to a call, otherwise
    /// the amount and the currency of the facts when the caller wrote them as text.
    /// </summary>
    internal ApprovalRedeemRequest RedemptionOfOneUse()
    {
        var details = DetailsToSend();
        string? Text(string member) => details is { } facts && facts.TryGetProperty(member, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;
        return Text("call_sha256") is { } digest
            ? new ApprovalRedeemRequest { CallSha256 = digest }
            : new ApprovalRedeemRequest { Amount = Text("amount"), Currency = Text("currency") };
    }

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
        if (OnBehalfOf is not null && string.IsNullOrWhiteSpace(OnBehalfOf))
        {
            throw new LumoAuthValidationException("OnBehalfOf is empty: name a user, or leave it out to ask the agent's owner");
        }
        if (!Enum.IsDefined(Impact))
        {
            throw new LumoAuthValidationException("impact must be Low, Medium, High or Critical");
        }
        var body = new Dictionary<string, object?>(StringComparer.Ordinal)
        {
            ["task_id"] = TaskId,
            ["reason"] = Reason,
            ["impact"] = Impact.ToWire(),
        };
        if (OnBehalfOf is not null)
        {
            // Without this member LumoAuth asks the agent's owner.
            body["on_behalf_of"] = OnBehalfOf;
        }
        if (ExpiresIn is { } expiresIn)
        {
            body["expires_in"] = expiresIn;
        }
        if (DetailsToSend() is { } details)
        {
            body["authorization_details"] = details;
        }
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
    /// <summary>The ID of the user as text. A server that sends a number, such as <c>7</c>, reads as <c>"7"</c>.</summary>
    [JsonPropertyName("user_id"), JsonConverter(typeof(IdAsStringConverter))] public string? UserId { get; init; }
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
    /// Null when the answer had no status, or a status that is not a string. Only the exact text
    /// <see cref="StatusApproved"/> is an approval: check <see cref="IsApproved"/>.
    /// </summary>
    [JsonPropertyName("status"), JsonConverter(typeof(StringOrNullConverter))] public string? Status { get; init; }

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

    /// <summary>How the request reached the person, from the create call: for example <c>inbox</c> and <c>push</c>. Empty when LumoAuth names none.</summary>
    [JsonPropertyName("delivery"), JsonConverter(typeof(StringListOrEmptyConverter))] public IReadOnlyList<string> Delivery { get; init; } = Array.Empty<string>();

    /// <summary>The page where the person answers, from the create call. Show it when the person has no device for a push.</summary>
    [JsonPropertyName("approval_url"), JsonConverter(typeof(StringOrNullConverter))] public string? ApprovalUrl { get; init; }

    /// <summary>How many times the approval can be redeemed (<c>Approvals.RedeemAsync</c>).</summary>
    [JsonPropertyName("max_uses"), JsonConverter(typeof(WholeNumberOrNullConverter))] public int? MaxUses { get; init; }

    /// <summary>How many redemptions are left, from a status call.</summary>
    [JsonPropertyName("uses_remaining"), JsonConverter(typeof(WholeNumberOrNullConverter))] public int? UsesRemaining { get; init; }

    /// <summary>The time until which an approved request can be redeemed, from a status call.</summary>
    [JsonPropertyName("redeemable_until"), JsonConverter(typeof(LenientDateTimeOffsetConverter))] public DateTimeOffset? RedeemableUntil { get; init; }

    /// <summary>The facts of the action as LumoAuth stored them, when the request stated any.</summary>
    [JsonPropertyName("authorization_details")] public JsonElement? AuthorizationDetails { get; init; }

    /// <summary>
    /// The use that <c>Approvals.RequireAsync</c> redeemed before it returned. Null on every other result, and when
    /// the redemption was switched off with <see cref="WaitOptions.Redeem"/>.
    /// </summary>
    [JsonIgnore] public ApprovalRedemption? Redemption { get; init; }

    /// <summary>A pending placeholder for a token, used before the first status poll.</summary>
    public static ApprovalResult Pending(string token) => new() { Status = StatusPending, Token = token };

    /// <summary>True only for the exact status <c>approved</c>. Every other status, and a missing status, is false.</summary>
    public bool IsApproved => Status == StatusApproved;
    public bool IsPending => Status == StatusPending;
    public bool IsDenied => Status == StatusDenied;

    /// <summary>True when the request expired at LumoAuth before a person answered.</summary>
    public bool IsExpired => Status == StatusExpired;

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

/// <summary>
/// One exact call: the name of a tool or an action, and its arguments as one JSON object (an anonymous object, a
/// dictionary or a <see cref="JsonElement"/>; null for a call without arguments). LumoAuth gets only the digest of
/// the call (<see cref="CallDigest"/>), never the arguments.
/// <code>
/// new ActionCall("create_refund", new { order_id = "order_8841", amount = "50.00", currency = "USD" })
/// </code>
/// </summary>
public sealed record ActionCall(string Name, object? Arguments = null)
{
    /// <summary>The longest name of a call in an approval request, in characters.</summary>
    public const int MaxNameLength = 128;

    /// <summary>The call digest: 64 lower-case hex characters.</summary>
    /// <exception cref="LumoAuthValidationException">The arguments are not a JSON object, or they cannot be digested.</exception>
    public string Digest() => CallDigest.Of(Name, Arguments);

    /// <summary>The digest that a redemption sends: the caller's digest, or the digest of the caller's call. Null when neither is given.</summary>
    /// <exception cref="LumoAuthValidationException">The digest is not 64 lower-case hex characters, or it is not the digest of the call.</exception>
    internal static string? DigestToSend(string? digest, ActionCall? call)
    {
        var computed = call?.Digest();
        if (string.IsNullOrEmpty(digest))
        {
            return computed;
        }
        if (!CallDigest.IsDigest(digest))
        {
            throw new LumoAuthValidationException("CallSha256 is 64 lower-case hex characters: compute it with CallDigest.Of(name, arguments)");
        }
        if (computed is not null && computed != digest)
        {
            throw new LumoAuthValidationException("CallSha256 is not the digest of Call. Pass one of the two");
        }
        return digest;
    }

    // The arguments of a call can hold personal data. A debug form shows only that they are there.
    private bool PrintMembers(System.Text.StringBuilder builder)
    {
        builder.Append("Name = ").Append(Name).Append(", Arguments = ").Append(Arguments is null ? "absent" : "present");
        return true;
    }
}

/// <summary>What one use of an approval is redeemed for. Every member is optional: the SDK sends only what you set.</summary>
public sealed record ApprovalRedeemRequest
{
    /// <summary>The digest of the call that is about to run, when the approval names one (<c>call_sha256</c>).</summary>
    public string? CallSha256 { get; init; }

    /// <summary>The amount of this use as text, for example <c>"20.00"</c>. It is text because a number has more than one spelling.</summary>
    public string? Amount { get; init; }

    /// <summary>The currency of <see cref="Amount"/>, for example <c>USD</c>.</summary>
    public string? Currency { get; init; }

    /// <summary>The call that is about to run, in place of <see cref="CallSha256"/>: the SDK computes the digest. The arguments are never sent.</summary>
    public ActionCall? Call { get; init; }

    internal Dictionary<string, object?> ToBody()
    {
        var body = new Dictionary<string, object?>(StringComparer.Ordinal);
        if (ActionCall.DigestToSend(CallSha256, Call) is { } digest)
        {
            body["call_sha256"] = digest;
        }
        if (!string.IsNullOrEmpty(Amount))
        {
            body["amount"] = Amount;
        }
        if (!string.IsNullOrEmpty(Currency))
        {
            body["currency"] = Currency;
        }
        return body;
    }
}

/// <summary>One redeemed use of an approval. It exists only when LumoAuth confirmed the redemption.</summary>
public sealed record ApprovalRedemption
{
    /// <summary>The number of this use: 1 for the first.</summary>
    public int? Use { get; init; }

    public int? MaxUses { get; init; }

    public int? UsesRemaining { get; init; }

    /// <summary>The time until which the approval can be redeemed.</summary>
    public DateTimeOffset? ExpiresAt { get; init; }

    /// <summary>The facts of the action as LumoAuth stored them.</summary>
    public JsonElement? AuthorizationDetails { get; init; }

    public string? CallSha256 { get; init; }

    /// <summary>The amount of this use, as LumoAuth answered it.</summary>
    public string? Amount { get; init; }

    public string? Currency { get; init; }

    public string? TaskId { get; init; }

    public string? AgentId { get; init; }

    /// <summary>LumoAuth's full answer.</summary>
    public JsonElement Raw { get; init; }

    private bool PrintMembers(System.Text.StringBuilder builder) => ModelHelpers.PrintWithoutJson(this, builder);
}

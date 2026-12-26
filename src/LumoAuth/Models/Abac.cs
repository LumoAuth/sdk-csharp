using System.Text.Json;
using System.Text.Json.Serialization;
using LumoAuth.Errors;

namespace LumoAuth.Models;

/// <summary>
/// One ABAC evaluation.
/// <code>
/// new AbacCheck("document", "read", "doc-123") { Context = new { environment = new { ip = "10.0.0.1" } } }
/// </code>
/// </summary>
/// <param name="ResourceType">the kind of thing being accessed ("document"). Required.</param>
/// <param name="Action">the operation ("read", "delete"). Required.</param>
/// <param name="ResourceId">the specific instance, when there is one.</param>
public sealed record AbacCheck(string ResourceType, string Action, string? ResourceId = null)
{
    /// <summary>
    /// Environment attributes for the evaluation (any JSON-serializable object). The SDK sends them as
    /// the request's <c>environment</c>. LumoAuth sets <c>ip</c>, <c>userAgent</c>, <c>requestMethod</c>
    /// and <c>requestPath</c> itself; values that you send under those names are kept under <c>pep</c>.
    /// </summary>
    public object? Context { get; init; }

    /// <summary>The wire body for a single check, validating the required fields.</summary>
    public Dictionary<string, object?> ToBody()
    {
        var body = ToCheckEntry();
        if (Context is not null)
        {
            body["environment"] = Context;
        }
        return body;
    }

    /// <summary>One entry of a bulk check: resource type, action and optional resource ID, without the environment.</summary>
    internal Dictionary<string, object?> ToCheckEntry()
    {
        if (string.IsNullOrWhiteSpace(ResourceType))
        {
            throw new LumoAuthValidationException("resourceType is required for an ABAC check");
        }
        if (string.IsNullOrWhiteSpace(Action))
        {
            throw new LumoAuthValidationException("action is required for an ABAC check");
        }
        var body = new Dictionary<string, object?>(StringComparer.Ordinal)
        {
            ["resourceType"] = ResourceType,
            ["action"] = Action,
        };
        if (!string.IsNullOrWhiteSpace(ResourceId))
        {
            body["resourceId"] = ResourceId;
        }
        return body;
    }
}

/// <summary>A policy that contributed to an ABAC decision. <see cref="Effect"/> is "allow" or "deny".</summary>
/// <remarks>
/// Callers without the <c>policies.view</c> permission receive only <see cref="Id"/> and <see cref="Name"/>,
/// so <see cref="Effect"/> and <see cref="Priority"/> are null for them. The full policy is in the decision's
/// <see cref="AbacDecision.Raw"/>.
/// </remarks>
public sealed record AbacMatchedPolicy
{
    /// <summary>The policy's ID as text. The server sends a number, such as <c>81</c>, which reads as <c>"81"</c>.</summary>
    [JsonPropertyName("id"), JsonConverter(typeof(IdAsStringConverter))] public string? Id { get; init; }
    [JsonPropertyName("name")] public string? Name { get; init; }
    [JsonPropertyName("effect")] public string? Effect { get; init; }
    [JsonPropertyName("priority")] public int? Priority { get; init; }
}

/// <summary>The outcome of evaluating ABAC policies for one resource/action pair.</summary>
public sealed record AbacDecision : IRawPayload<AbacDecision>
{
    [JsonPropertyName("allowed"), JsonConverter(typeof(StrictTrueConverter))] public bool Allowed { get; init; }
    [JsonPropertyName("reason")] public string? Reason { get; init; }
    [JsonPropertyName("matchedPolicies")] public IReadOnlyList<AbacMatchedPolicy> MatchedPolicies { get; init; } = Array.Empty<AbacMatchedPolicy>();
    [JsonPropertyName("resourceType")] public string? ResourceType { get; init; }
    [JsonPropertyName("action")] public string? Action { get; init; }
    [JsonPropertyName("resourceId")] public string? ResourceId { get; init; }
    [JsonPropertyName("user_id")] public string? UserId { get; init; }
    /// <summary>The position of this result in a bulk request; null for a single check.</summary>
    [JsonPropertyName("index")] public int? Index { get; init; }
    /// <summary>Set on a bulk result whose entry the server could not evaluate (for example, a missing field).</summary>
    [JsonPropertyName("error")] public string? Error { get; init; }
    [JsonIgnore] public JsonElement Raw { get; init; }

    public AbacDecision WithRaw(JsonElement raw) => this with { Raw = raw };

    private bool PrintMembers(System.Text.StringBuilder builder) => ModelHelpers.PrintWithoutJson(this, builder);
}

/// <summary>An attribute the organization has defined, or a built-in one that LumoAuth provides.</summary>
public sealed record AbacAttributeDefinition
{
    /// <summary>The definition's ID as text. The server sends a number, such as <c>7</c>, which reads as <c>"7"</c>.</summary>
    [JsonPropertyName("id"), JsonConverter(typeof(IdAsStringConverter))] public string? Id { get; init; }
    [JsonPropertyName("name")] public string? Name { get; init; }
    [JsonPropertyName("slug")] public string? Slug { get; init; }
    [JsonPropertyName("description")] public string? Description { get; init; }
    /// <summary>user | resource | environment</summary>
    [JsonPropertyName("attributeType")] public string? AttributeType { get; init; }
    /// <summary>string | number | boolean | array | date</summary>
    [JsonPropertyName("dataType")] public string? DataType { get; init; }
    [JsonPropertyName("validationRules")] public IReadOnlyDictionary<string, JsonElement> ValidationRules { get; init; } = new Dictionary<string, JsonElement>();
    /// <summary>The value that the attribute has when none is stored (<see cref="JsonValueKind.Undefined"/> or <c>Null</c> when there is none).</summary>
    [JsonPropertyName("defaultValue")] public JsonElement DefaultValue { get; init; }
    [JsonPropertyName("isRequired")] public bool IsRequired { get; init; }
    [JsonPropertyName("isSystem")] public bool IsSystem { get; init; }
    /// <summary>True for a definition that LumoAuth provides to every organization: it can be read, but not changed or deleted.</summary>
    [JsonPropertyName("builtIn")] public bool BuiltIn { get; init; }
    [JsonPropertyName("createdAt")] public DateTimeOffset? CreatedAt { get; init; }
    [JsonPropertyName("updatedAt")] public DateTimeOffset? UpdatedAt { get; init; }

    /// <summary>Always false: LumoAuth does not send an <c>isActive</c> member for attribute definitions.</summary>
    [Obsolete("LumoAuth does not send isActive for attribute definitions, so this is always false. Every listed definition can be used.")]
    [JsonPropertyName("isActive")] public bool IsActive { get; init; }
}

/// <summary>ABAC attribute kinds accepted when listing definitions.</summary>
public enum AttributeType
{
    User,
    Resource,
    Environment,
}

/// <summary>Wire spellings of request-side enums.</summary>
public static class EnumWire
{
    public static string ToWire(this AttributeType type) => type switch
    {
        AttributeType.User => "user",
        AttributeType.Resource => "resource",
        AttributeType.Environment => "environment",
        _ => throw new ArgumentOutOfRangeException(nameof(type)),
    };

    public static string ToWire(this TaskResult result) => result switch
    {
        TaskResult.Completed => "completed",
        TaskResult.Failed => "failed",
        TaskResult.Cancelled => "cancelled",
        _ => throw new ArgumentOutOfRangeException(nameof(result)),
    };

    public static string ToWire(this ApprovalImpact impact) => impact switch
    {
        ApprovalImpact.Low => "low",
        ApprovalImpact.Medium => "medium",
        ApprovalImpact.High => "high",
        ApprovalImpact.Critical => "critical",
        _ => throw new ArgumentOutOfRangeException(nameof(impact)),
    };
}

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
    /// <summary>Resource and environment attributes for the evaluation (any JSON-serializable object).</summary>
    public object? Context { get; init; }

    /// <summary>The wire body, validating the required fields.</summary>
    public Dictionary<string, object?> ToBody()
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
            ["resource_type"] = ResourceType,
            ["action"] = Action,
        };
        if (!string.IsNullOrWhiteSpace(ResourceId))
        {
            body["resource_id"] = ResourceId;
        }
        if (Context is not null)
        {
            body["context"] = Context;
        }
        return body;
    }
}

/// <summary>A policy that contributed to an ABAC decision. <see cref="Effect"/> is "allow" or "deny".</summary>
public sealed record AbacMatchedPolicy
{
    [JsonPropertyName("id")] public string? Id { get; init; }
    [JsonPropertyName("name")] public string? Name { get; init; }
    [JsonPropertyName("effect")] public string? Effect { get; init; }
    [JsonPropertyName("priority")] public int Priority { get; init; }
}

/// <summary>The outcome of evaluating ABAC policies for one resource/action pair.</summary>
public sealed record AbacDecision : IRawPayload<AbacDecision>
{
    [JsonPropertyName("allowed")] public bool Allowed { get; init; }
    [JsonPropertyName("reason")] public string? Reason { get; init; }
    [JsonPropertyName("matchedPolicies")] public IReadOnlyList<AbacMatchedPolicy> MatchedPolicies { get; init; } = Array.Empty<AbacMatchedPolicy>();
    [JsonIgnore] public JsonElement Raw { get; init; }

    public AbacDecision WithRaw(JsonElement raw) => this with { Raw = raw };
}

/// <summary>An attribute the organization has defined.</summary>
public sealed record AbacAttributeDefinition
{
    [JsonPropertyName("id")] public string? Id { get; init; }
    [JsonPropertyName("name")] public string? Name { get; init; }
    [JsonPropertyName("slug")] public string? Slug { get; init; }
    [JsonPropertyName("description")] public string? Description { get; init; }
    /// <summary>user | resource | environment</summary>
    [JsonPropertyName("attributeType")] public string? AttributeType { get; init; }
    /// <summary>string | number | boolean | array | date</summary>
    [JsonPropertyName("dataType")] public string? DataType { get; init; }
    [JsonPropertyName("validationRules")] public IReadOnlyDictionary<string, JsonElement> ValidationRules { get; init; } = new Dictionary<string, JsonElement>();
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

using System.Text.Json;
using System.Text.Json.Serialization;
using LumoAuth.Errors;
using LumoAuth.Internal;

namespace LumoAuth.Models;

/// <summary>
/// Optional arguments shared by every RBAC check.
/// <code>
/// await lumo.Permissions.CheckAsync("document.edit", CheckOptions.ForUser("0192f3a4-…"));
/// await lumo.Permissions.CheckAsync("document.edit", CheckOptions.WithContext(new { ip = clientIp }));
/// </code>
/// </summary>
/// <remarks>
/// An ID that is given and empty is an error: the SDK throws before any request.
/// Without <see cref="UserId"/> or <see cref="AgentId"/>, the check runs for the caller: the owner of
/// the API key, or the subject of the access token. With one of them, the SDK sends
/// <c>"subject": {"type": "user"|"agent", "id": …}</c>. Asking about a subject other than yourself
/// needs the <c>authz:check</c> scope (an API key can hold it);
/// otherwise the server answers 403 <c>INSUFFICIENT_PERMISSIONS</c>. An id that the organization does
/// not have is answered with 404 <c>SUBJECT_NOT_FOUND</c>.
/// </remarks>
public sealed record CheckOptions
{
    /// <summary>No subject override and no context: the check runs for the authenticated principal.</summary>
    public static readonly CheckOptions None = new();

    /// <summary>Attributes for ABAC evaluation alongside the RBAC decision (any JSON-serializable object).</summary>
    public object? Context { get; init; }

    /// <summary>
    /// Check for another user. The value is the LumoAuth user id (a UUID, the <c>sub</c> of the user's
    /// tokens), not an email address and not your application's own user id.
    /// </summary>
    public string? UserId { get; init; }

    /// <summary>Check for an agent instead of a user. The value is the agent id (<c>agt_…</c>).</summary>
    public string? AgentId { get; init; }

    /// <summary>A check for one user.</summary>
    /// <exception cref="LumoAuthValidationException">The ID is null, empty or white space. The check does not run for the caller instead.</exception>
    public static CheckOptions ForUser(string userId) => new() { UserId = SafeValues.Required(userId, nameof(userId)) };

    /// <summary>A check for one agent.</summary>
    /// <exception cref="LumoAuthValidationException">The ID is null, empty or white space. The check does not run for the caller instead.</exception>
    public static CheckOptions ForAgent(string agentId) => new() { AgentId = SafeValues.Required(agentId, nameof(agentId)) };

    public static CheckOptions WithContext(object context) => new() { Context = context };
}

/// <summary>The result of a single permission check.</summary>
public sealed record PermissionCheck
{
    [JsonPropertyName("allowed"), JsonConverter(typeof(StrictTrueConverter))] public bool Allowed { get; init; }
    [JsonPropertyName("permission")] public string? Permission { get; init; }
    [JsonPropertyName("user_id")] public string? UserId { get; init; }
    /// <summary>"user" or "agent": the kind of subject that the decision is for.</summary>
    [JsonPropertyName("subject_type")] public string? SubjectType { get; init; }
    /// <summary>The id of the subject that the decision is for (user UUID or agent id).</summary>
    [JsonPropertyName("subject_id")] public string? SubjectId { get; init; }
    [JsonPropertyName("context")] public IReadOnlyDictionary<string, JsonElement> Context { get; init; } = new Dictionary<string, JsonElement>();
}

/// <summary>The result of a bulk permission check: one decision per requested slug.</summary>
public sealed record PermissionBulkCheck
{
    [JsonPropertyName("results")] public IReadOnlyDictionary<string, bool> Results { get; init; } = new Dictionary<string, bool>();
    [JsonPropertyName("user_id")] public string? UserId { get; init; }
    /// <summary>"user" or "agent": the kind of subject that the decision is for.</summary>
    [JsonPropertyName("subject_type")] public string? SubjectType { get; init; }
    /// <summary>The id of the subject that the decision is for (user UUID or agent id).</summary>
    [JsonPropertyName("subject_id")] public string? SubjectId { get; init; }
    [JsonPropertyName("context")] public IReadOnlyDictionary<string, JsonElement> Context { get; init; } = new Dictionary<string, JsonElement>();

    /// <summary>The decision for one slug; false when the server did not return it.</summary>
    public bool Allowed(string permission) => Results.TryGetValue(permission, out var allowed) && allowed;
}

/// <summary>The result of a check-any / check-all call.</summary>
public sealed record PermissionMultiCheck
{
    [JsonPropertyName("allowed"), JsonConverter(typeof(StrictTrueConverter))] public bool Allowed { get; init; }
    [JsonPropertyName("permissions")] public IReadOnlyList<string> Permissions { get; init; } = Array.Empty<string>();
    [JsonPropertyName("user_id")] public string? UserId { get; init; }
    /// <summary>"user" or "agent": the kind of subject that the decision is for.</summary>
    [JsonPropertyName("subject_type")] public string? SubjectType { get; init; }
    /// <summary>The id of the subject that the decision is for (user UUID or agent id).</summary>
    [JsonPropertyName("subject_id")] public string? SubjectId { get; init; }
    [JsonPropertyName("context")] public IReadOnlyDictionary<string, JsonElement> Context { get; init; } = new Dictionary<string, JsonElement>();
}

/// <summary>One permission granted to a principal.</summary>
public sealed record Permission
{
    [JsonPropertyName("slug")] public string? Slug { get; init; }
    [JsonPropertyName("description")] public string? Description { get; init; }
    [JsonPropertyName("source")] public string? Source { get; init; }
}

/// <summary>The full set of permissions granted to a principal.</summary>
public sealed record PermissionList
{
    [JsonPropertyName("user_id")] public string? UserId { get; init; }
    [JsonPropertyName("permissions")] public IReadOnlyList<Permission> Permissions { get; init; } = Array.Empty<Permission>();
    [JsonPropertyName("count")] public int Count { get; init; }

    /// <summary>Just the slugs.</summary>
    public IReadOnlyList<string> Slugs => Permissions.Select(p => p.Slug).Where(s => !string.IsNullOrEmpty(s)).Select(s => s!).ToArray();
}

/// <summary>The result of a relationship check.</summary>
public sealed record ZanzibarCheck
{
    [JsonPropertyName("allowed"), JsonConverter(typeof(StrictTrueConverter))] public bool Allowed { get; init; }
    [JsonPropertyName("object")] public string? Object { get; init; }
    [JsonPropertyName("relation")] public string? Relation { get; init; }
    [JsonPropertyName("subject")] public string? Subject { get; init; }
}

/// <summary>
/// A node in a Zanzibar expansion tree. Leaves carry <see cref="Subjects"/>; union/intersection
/// nodes carry <see cref="Children"/> of the same shape.
/// </summary>
public sealed record ZanzibarUsersetNode
{
    /// <summary>"union", "intersection" or "leaf".</summary>
    [JsonPropertyName("type")] public string? Type { get; init; }
    [JsonPropertyName("object")] public string? Object { get; init; }
    [JsonPropertyName("relation")] public string? Relation { get; init; }
    [JsonPropertyName("children")] public IReadOnlyList<ZanzibarUsersetNode> Children { get; init; } = Array.Empty<ZanzibarUsersetNode>();
    [JsonPropertyName("subjects")] public IReadOnlyList<string> Subjects { get; init; } = Array.Empty<string>();

    /// <summary>Every subject in the tree, depth-first, without duplicates.</summary>
    public IReadOnlyList<string> AllSubjects()
    {
        var output = new List<string>();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        Collect(this, output, seen);
        return output;

        static void Collect(ZanzibarUsersetNode node, List<string> output, HashSet<string> seen)
        {
            foreach (var subject in node.Subjects)
            {
                if (seen.Add(subject))
                {
                    output.Add(subject);
                }
            }
            foreach (var child in node.Children)
            {
                Collect(child, output, seen);
            }
        }
    }
}

using System.Text.Json;
using LumoAuth.Errors;
using LumoAuth.Internal;
using LumoAuth.Models;

namespace LumoAuth.Resources;

/// <summary>
/// Google-Zanzibar-style relationship-based access control: does a subject have a relation to an
/// object?
/// <para>Objects and subjects are <c>namespace:id</c> tuples ("document:readme", "user:alice"),
/// and subjects may name a relation ("group:eng#member").</para>
/// <code>
/// bool ok = await lumo.Zanzibar.CheckAsync("document:readme", "viewer", "user:bob");
/// bool ok = await lumo.Zanzibar.IsEditorAsync("document:readme", "user:bob");
/// </code>
/// </summary>
public sealed class ZanzibarResource
{
    public const string RelationViewer = "viewer";
    public const string RelationEditor = "editor";
    public const string RelationOwner = "owner";
    public const string RelationMember = "member";
    public const string RelationAdmin = "admin";

    private readonly HttpTransport _http;

    public ZanzibarResource(HttpTransport http)
    {
        _http = http;
    }

    /// <summary>Whether the relationship holds, directly or by inheritance.</summary>
    public async Task<bool> CheckAsync(string @object, string relation, string subject, CancellationToken cancellationToken = default)
    {
        return (await CheckDetailedAsync(@object, relation, subject, cancellationToken).ConfigureAwait(false)).Allowed;
    }

    public async Task<ZanzibarCheck> CheckDetailedAsync(string @object, string relation, string subject, CancellationToken cancellationToken = default)
    {
        ValidateObjectRelation(@object, relation);
        if (subject is null || !subject.Contains(':', StringComparison.Ordinal))
        {
            throw new LumoAuthValidationException("subject must be in \"namespace:id\" or \"namespace:id#relation\" format");
        }
        var body = new Dictionary<string, object?>(StringComparer.Ordinal)
        {
            ["object"] = @object,
            ["relation"] = relation,
            ["subject"] = subject,
        };
        return await _http.CallAsync<ZanzibarCheck>(Routes.ZanzibarCheck, null, ApiRequest.Json(body), cancellationToken).ConfigureAwait(false)
               ?? throw new LumoAuthValidationException("the relationship check returned no body");
    }

    /// <summary>
    /// The full userset tree for <c>object#relation</c>: every subject that satisfies the relation,
    /// including those reached through namespace rewrites.
    /// <para>Expansion always reveals other subjects, so the server requires the oracle privilege
    /// (the <c>authz.check</c> permission or the <c>authz:check</c> scope); a token that can only
    /// check itself gets a 403.</para>
    /// </summary>
    public async Task<ZanzibarUsersetNode> ExpandAsync(string @object, string relation, CancellationToken cancellationToken = default)
    {
        ValidateObjectRelation(@object, relation);
        var body = new Dictionary<string, object?>(StringComparer.Ordinal) { ["object"] = @object, ["relation"] = relation };
        var node = await _http.CallElementAsync(Routes.ZanzibarExpand, null, ApiRequest.Json(body), cancellationToken).ConfigureAwait(false);
        var tree = Json.GetProperty(node, "tree");
        if (tree is null || tree.Value.ValueKind == JsonValueKind.Null)
        {
            throw new LumoAuthValidationException("unexpected response from LumoAuth API: missing \"tree\"");
        }
        return Json.Convert<ZanzibarUsersetNode>(tree, "zanzibar.expand")!;
    }

    public Task<bool> IsViewerAsync(string @object, string subject, CancellationToken cancellationToken = default) => CheckAsync(@object, RelationViewer, subject, cancellationToken);

    public Task<bool> IsEditorAsync(string @object, string subject, CancellationToken cancellationToken = default) => CheckAsync(@object, RelationEditor, subject, cancellationToken);

    public Task<bool> IsOwnerAsync(string @object, string subject, CancellationToken cancellationToken = default) => CheckAsync(@object, RelationOwner, subject, cancellationToken);

    public Task<bool> IsMemberAsync(string @object, string subject, CancellationToken cancellationToken = default) => CheckAsync(@object, RelationMember, subject, cancellationToken);

    public Task<bool> IsAdminAsync(string @object, string subject, CancellationToken cancellationToken = default) => CheckAsync(@object, RelationAdmin, subject, cancellationToken);

    private static void ValidateObjectRelation(string? @object, string? relation)
    {
        if (@object is null || !@object.Contains(':', StringComparison.Ordinal))
        {
            throw new LumoAuthValidationException("object must be in \"namespace:id\" format (e.g. \"document:123\")");
        }
        if (string.IsNullOrWhiteSpace(relation))
        {
            throw new LumoAuthValidationException("relation is required (e.g. \"viewer\", \"editor\", \"owner\")");
        }
    }
}

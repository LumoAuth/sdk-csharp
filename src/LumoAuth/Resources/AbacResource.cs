using System.Text.Json;
using LumoAuth.Errors;
using LumoAuth.Internal;
using LumoAuth.Models;

namespace LumoAuth.Resources;

/// <summary>
/// Attribute-based access control: policy evaluation from user, resource and environment
/// attributes, plus attribute management. ABAC is org-scoped, so the client needs an org ID.
/// <code>
/// AbacDecision decision = await lumo.Abac.CheckAsync(new AbacCheck("document", "read", "doc-123"));
/// </code>
/// </summary>
public sealed class AbacResource
{
    /// <summary>The server's cap on one bulk check.</summary>
    public const int MaxBulkRequests = 100;

    private readonly HttpTransport _http;

    public AbacResource(HttpTransport http)
    {
        _http = http;
    }

    /// <summary>Evaluates the policies for one resource/action pair, returning the full decision.</summary>
    public async Task<AbacDecision> CheckAsync(AbacCheck check, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(check);
        return await _http.CallAsync<AbacDecision>(Routes.AbacCheck, null, ApiRequest.Json(check.ToBody()), cancellationToken).ConfigureAwait(false)
               ?? throw new LumoAuthValidationException("the ABAC check returned no body");
    }

    /// <summary><see cref="CheckAsync(AbacCheck, CancellationToken)"/> for a resource type, action and optional resource ID.</summary>
    public Task<AbacDecision> CheckAsync(string resourceType, string action, string? resourceId = null, object? context = null, CancellationToken cancellationToken = default)
    {
        return CheckAsync(new AbacCheck(resourceType, action, resourceId) { Context = context }, cancellationToken);
    }

    /// <summary><see cref="CheckAsync(AbacCheck, CancellationToken)"/> reduced to a boolean.</summary>
    public async Task<bool> IsAllowedAsync(AbacCheck check, CancellationToken cancellationToken = default)
    {
        return (await CheckAsync(check, cancellationToken).ConfigureAwait(false)).Allowed;
    }

    /// <summary>Evaluates up to <see cref="MaxBulkRequests"/> pairs in one round trip, in request order.</summary>
    public async Task<IReadOnlyList<AbacDecision>> CheckBulkAsync(IEnumerable<AbacCheck> checks, CancellationToken cancellationToken = default)
    {
        var list = checks?.ToArray() ?? Array.Empty<AbacCheck>();
        if (list.Length == 0)
        {
            throw new LumoAuthValidationException("at least one check request is required");
        }
        if (list.Length > MaxBulkRequests)
        {
            throw new LumoAuthValidationException($"a bulk check accepts at most {MaxBulkRequests} requests (got {list.Length})");
        }
        var requests = new List<Dictionary<string, object?>>(list.Length);
        for (var i = 0; i < list.Length; i++)
        {
            try
            {
                requests.Add(list[i].ToBody());
            }
            catch (LumoAuthValidationException e)
            {
                throw new LumoAuthValidationException($"check {i}: {e.Message}", e);
            }
        }
        var node = await _http.CallElementAsync(Routes.AbacCheckBulk, null, ApiRequest.Json(new Dictionary<string, object?> { ["requests"] = requests }), cancellationToken).ConfigureAwait(false);
        var results = Json.GetProperty(node, "results");
        return Json.ToList(results).Select(item => Json.Convert<AbacDecision>(item, "abac.checkBulk")!).ToArray();
    }

    /// <summary>Every ABAC attribute for the authenticated user, built-in and custom.</summary>
    public async Task<IReadOnlyDictionary<string, JsonElement>> MyAttributesAsync(CancellationToken cancellationToken = default)
    {
        var node = await _http.CallElementAsync(Routes.AbacMyAttributes, null, null, cancellationToken).ConfigureAwait(false);
        return Json.ToDictionary(node);
    }

    /// <summary>Sets one attribute value on a user.</summary>
    public async Task SetUserAttributeAsync(string userId, string attributeSlug, object? value, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(userId) || string.IsNullOrWhiteSpace(attributeSlug))
        {
            throw new LumoAuthValidationException("userId and attributeSlug are both required");
        }
        var parameters = new Dictionary<string, string> { ["userId"] = userId, ["attributeSlug"] = attributeSlug };
        await _http.CallElementAsync(Routes.AbacSetUserAttribute, parameters, ApiRequest.Json(ValueBody(value)), cancellationToken).ConfigureAwait(false);
    }

    /// <summary>The ABAC attributes attached to one resource.</summary>
    public async Task<IReadOnlyDictionary<string, JsonElement>> ResourceAttributesAsync(string resourceType, string resourceId, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(resourceType) || string.IsNullOrWhiteSpace(resourceId))
        {
            throw new LumoAuthValidationException("resourceType and resourceId are both required");
        }
        var parameters = new Dictionary<string, string> { ["resourceType"] = resourceType, ["resourceId"] = resourceId };
        var node = await _http.CallElementAsync(Routes.AbacResourceAttributes, parameters, null, cancellationToken).ConfigureAwait(false);
        return Json.ToDictionary(node);
    }

    /// <summary>Sets one attribute value on a resource.</summary>
    public async Task SetResourceAttributeAsync(string resourceType, string resourceId, string attributeSlug, object? value, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(resourceType) || string.IsNullOrWhiteSpace(resourceId) || string.IsNullOrWhiteSpace(attributeSlug))
        {
            throw new LumoAuthValidationException("resourceType, resourceId and attributeSlug are all required");
        }
        var parameters = new Dictionary<string, string>
        {
            ["resourceType"] = resourceType,
            ["resourceId"] = resourceId,
            ["attributeSlug"] = attributeSlug,
        };
        await _http.CallElementAsync(Routes.AbacSetResourceAttribute, parameters, ApiRequest.Json(ValueBody(value)), cancellationToken).ConfigureAwait(false);
    }

    /// <summary>The organization's attribute definitions, optionally of one type.</summary>
    public async Task<IReadOnlyList<AbacAttributeDefinition>> AttributeDefinitionsAsync(AttributeType? type = null, CancellationToken cancellationToken = default)
    {
        var request = ApiRequest.Empty();
        if (type is { } t)
        {
            request.Query("type", t.ToWire());
        }
        // The endpoint returns either a bare array or an envelope with `data`.
        var node = await _http.CallElementAsync(Routes.AbacAttributeDefinitions, null, request, cancellationToken).ConfigureAwait(false);
        if (node is null)
        {
            return Array.Empty<AbacAttributeDefinition>();
        }
        var array = node.Value.ValueKind == JsonValueKind.Array ? node : Json.GetProperty(node, "data");
        if (array is not { ValueKind: JsonValueKind.Array })
        {
            throw new LumoAuthValidationException("could not decode the attribute definitions response");
        }
        return Json.ToList(array).Select(item => Json.Convert<AbacAttributeDefinition>(item, "abac.attributeDefinitions")!).ToArray();
    }

    private static Dictionary<string, object?> ValueBody(object? value) => new(StringComparer.Ordinal) { ["value"] = value };
}

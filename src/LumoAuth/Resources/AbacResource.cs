using System.Text.Json;
using LumoAuth.Errors;
using LumoAuth.Internal;
using LumoAuth.Models;

namespace LumoAuth.Resources;

/// <summary>
/// Attribute-based access control: policy evaluation from user, resource and environment
/// attributes, plus attribute management. ABAC is org-scoped, so the client needs an org ID.
/// A user access token needs the <c>abac:read</c> scope for checks and attribute reads and
/// <c>abac:write</c> for setting attributes. Organization API keys are not accepted on these routes.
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
               ?? throw UnreadableAnswer.Error("the ABAC check returned no body");
    }

    /// <summary><see cref="CheckAsync(AbacCheck, CancellationToken)"/> for a resource type, action and optional resource ID.</summary>
    public Task<AbacDecision> CheckAsync(string resourceType, string action, string? resourceId = null, object? context = null, CancellationToken cancellationToken = default)
    {
        return CheckAsync(new AbacCheck(resourceType, action, resourceId) { Context = context }, cancellationToken);
    }

    /// <summary><see cref="CheckAsync(AbacCheck, CancellationToken)"/> reduced to a boolean.</summary>
    public Task<bool> IsAllowedAsync(AbacCheck check, CancellationToken cancellationToken = default)
    {
        return UnreadableAnswer.IsFalse(CheckAsync(check, cancellationToken), decision => decision.Allowed);
    }

    /// <summary>
    /// Evaluates up to <see cref="MaxBulkRequests"/> pairs in one round trip; results come back in request order.
    /// The server applies one environment to every check in a bulk call, so the checks must carry the same
    /// <see cref="AbacCheck.Context"/> (or none); it is sent once as the request's <c>environment</c>.
    /// Use <see cref="CheckBulkAsync(IEnumerable{AbacCheck}, object?, CancellationToken)"/> to pass it separately.
    /// </summary>
    public Task<IReadOnlyList<AbacDecision>> CheckBulkAsync(IEnumerable<AbacCheck> checks, CancellationToken cancellationToken = default)
    {
        var list = checks?.ToArray() ?? Array.Empty<AbacCheck>();
        var contexts = list.Select(c => c?.Context).Where(c => c is not null).ToArray();
        object? environment = null;
        if (contexts.Length > 0)
        {
            var first = JsonSerializer.Serialize(contexts[0]);
            if (contexts.Length != list.Length || contexts.Any(c => JsonSerializer.Serialize(c) != first))
            {
                throw new LumoAuthValidationException("the server applies one environment to every check in a bulk call; give all checks the same Context, or pass the environment separately");
            }
            environment = contexts[0];
        }
        return CheckBulkAsync(list, environment, cancellationToken);
    }

    /// <summary>
    /// Evaluates up to <see cref="MaxBulkRequests"/> pairs in one round trip under one shared
    /// <paramref name="environment"/>. The per-check <see cref="AbacCheck.Context"/> is not used here.
    /// </summary>
    public async Task<IReadOnlyList<AbacDecision>> CheckBulkAsync(IEnumerable<AbacCheck> checks, object? environment, CancellationToken cancellationToken = default)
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
        var entries = new List<Dictionary<string, object?>>(list.Length);
        for (var i = 0; i < list.Length; i++)
        {
            try
            {
                entries.Add((list[i] ?? throw new LumoAuthValidationException("the check is null")).ToCheckEntry());
            }
            catch (LumoAuthValidationException e)
            {
                throw new LumoAuthValidationException($"check {i}: {e.Message}", e);
            }
        }
        var body = new Dictionary<string, object?>(StringComparer.Ordinal) { ["checks"] = entries };
        if (environment is not null)
        {
            body["environment"] = environment;
        }
        var node = await _http.CallElementAsync(Routes.AbacCheckBulk, null, ApiRequest.Json(body), cancellationToken).ConfigureAwait(false);
        var results = Json.GetProperty(node, "results");
        return Json.ToList(results).Select(item => Json.Convert<AbacDecision>(item, "abac.checkBulk")!).ToArray();
    }

    /// <summary>
    /// Every ABAC attribute of the authenticated user, built-in and custom. The answer is returned as
    /// LumoAuth sends it: <c>user_id</c>, and <c>attributes</c>, an object of attribute values keyed by name
    /// (<c>mine["attributes"].GetProperty("department")</c>).
    /// </summary>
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

    /// <summary>
    /// The ABAC attributes attached to one resource. The answer is returned as LumoAuth sends it:
    /// <c>resourceType</c>, <c>resourceId</c>, and <c>attributes</c>, an object of attribute values keyed by slug.
    /// </summary>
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

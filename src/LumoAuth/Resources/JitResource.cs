using System.Text.Json;
using LumoAuth.Errors;
using LumoAuth.Internal;
using LumoAuth.Models;

namespace LumoAuth.Resources;

/// <summary>
/// The Just-in-Time permission endpoints: ephemeral tasks, RFC 9396 permission requests, and
/// short-lived scoped tokens. For the full lifecycle with automatic cleanup use
/// <see cref="JitContext"/>, which wraps this.
/// </summary>
public sealed class JitResource
{
    private readonly HttpTransport _http;

    public JitResource(HttpTransport http)
    {
        _http = http;
    }

    /// <summary>Opens an ephemeral task whose JIT tokens are revoked together when it completes.</summary>
    public async Task<JitTask> CreateTaskAsync(CreateTaskRequest? request = null, CancellationToken cancellationToken = default)
    {
        var body = (request ?? CreateTaskRequest.Empty).ToBody();
        var task = await _http.CallAsync<JitTask>(Routes.JitCreateTask, null, ApiRequest.Json(body), cancellationToken).ConfigureAwait(false);
        if (task is null || string.IsNullOrEmpty(task.TaskId))
        {
            throw new LumoAuthValidationException("the server did not return a task_id");
        }
        return task;
    }

    /// <summary>Closes a task and revokes every JIT token issued under it.</summary>
    public async Task CompleteTaskAsync(string taskId, CancellationToken cancellationToken = default)
    {
        RequireTaskId(taskId);
        await _http.CallElementAsync(Routes.JitCompleteTask, new Dictionary<string, string> { ["taskId"] = taskId }, null, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Closes a task with an outcome and audit notes.</summary>
    public async Task<IReadOnlyDictionary<string, JsonElement>> EvaluateTaskAsync(string taskId, EvaluateTaskRequest? request = null, CancellationToken cancellationToken = default)
    {
        RequireTaskId(taskId);
        var body = (request ?? EvaluateTaskRequest.Completed()).ToBody();
        var node = await _http.CallElementAsync(Routes.JitEvaluateTask, new Dictionary<string, string> { ["taskId"] = taskId }, ApiRequest.Json(body), cancellationToken).ConfigureAwait(false);
        return Json.ToDictionary(node);
    }

    /// <summary>
    /// Asks for a Just-in-Time permission. Low-risk requests come back approved; higher-risk ones
    /// enter human-in-the-loop review as pending.
    /// </summary>
    public async Task<JitRequest> RequestAsync(PermissionRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        return await _http.CallAsync<JitRequest>(Routes.JitRequest, null, ApiRequest.Json(request.ToBody()), cancellationToken).ConfigureAwait(false)
               ?? throw new LumoAuthValidationException("the JIT request endpoint returned no body");
    }

    /// <summary>The current state of a permission request.</summary>
    public async Task<JitRequest> StatusAsync(string requestId, CancellationToken cancellationToken = default)
    {
        RequireRequestId(requestId);
        return await _http.CallAsync<JitRequest>(Routes.JitRequestStatus, new Dictionary<string, string> { ["requestId"] = requestId }, null, cancellationToken).ConfigureAwait(false)
               ?? throw new LumoAuthValidationException("the JIT status endpoint returned no body");
    }

    /// <summary>Exchanges an approved request for a short-lived, narrowly scoped JIT access token.</summary>
    public async Task<TokenResponse> TokenAsync(string requestId, CancellationToken cancellationToken = default)
    {
        RequireRequestId(requestId);
        var token = await _http.CallAsync<TokenResponse>(Routes.JitToken, new Dictionary<string, string> { ["requestId"] = requestId }, null, cancellationToken).ConfigureAwait(false);
        if (token is null || string.IsNullOrEmpty(token.AccessToken))
        {
            throw new LumoAuthValidationException("the JIT token endpoint returned no access_token");
        }
        return token;
    }

    /// <summary>
    /// The permission requests awaiting human approval. This is a reviewer call: it needs a user
    /// access token with the <c>jit:approve</c> scope, not an agent credential.
    /// </summary>
    public async Task<IReadOnlyList<JitRequest>> PendingAsync(CancellationToken cancellationToken = default)
    {
        // The server replies {pending_requests, count, data, pagination}; `data` is the list. A bare
        // array, `pending_requests` or the older `requests` key are read as fallbacks.
        var node = await _http.CallElementAsync(Routes.JitPending, null, null, cancellationToken).ConfigureAwait(false);
        if (node is null)
        {
            return Array.Empty<JitRequest>();
        }
        var array = node.Value.ValueKind == JsonValueKind.Array ? node : FirstArray(node, "data", "pending_requests", "requests");
        if (array is not { ValueKind: JsonValueKind.Array })
        {
            throw new LumoAuthValidationException("could not decode the pending requests response");
        }
        return Json.ToList(array).Select(item => Json.Convert<JitRequest>(item, "jit.pending")!).ToArray();
    }

    private static JsonElement? FirstArray(JsonElement? node, params string[] keys)
    {
        foreach (var key in keys)
        {
            var value = Json.GetProperty(node, key);
            if (value is { ValueKind: JsonValueKind.Array })
            {
                return value;
            }
        }
        return null;
    }

    private static void RequireTaskId(string? taskId)
    {
        if (string.IsNullOrWhiteSpace(taskId))
        {
            throw new LumoAuthValidationException("a task ID is required");
        }
    }

    private static void RequireRequestId(string? requestId)
    {
        if (string.IsNullOrWhiteSpace(requestId))
        {
            throw new LumoAuthValidationException("a request ID is required");
        }
    }
}

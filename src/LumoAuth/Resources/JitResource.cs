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

    /// <summary>
    /// Runs the risk evaluation of a task now. This is a reviewer call: it needs a user access token with the
    /// <c>jit:approve</c> scope, not an agent credential. LumoAuth suspends the task and revokes its tokens when a risk
    /// rule applies, and answers <c>action</c>: <c>continue</c>, <c>suspended</c> or <c>none</c>. The call does not close
    /// the task (<see cref="CompleteTaskAsync"/> does), and LumoAuth does not read <paramref name="request"/>.
    /// </summary>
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
    /// Redeems one use of a JIT grant. The code that is about to run the action calls it, and runs the action only
    /// when it returns. LumoAuth counts the use, and it compares the call digest, the amount and the currency with
    /// the grant, when the grant states them.
    /// <code>
    /// // The API that received the JIT token: the token is the credential.
    /// await lumo.Jit.RedeemAsync(JitRedeemRequest.WithToken(jitToken) with { Call = new ActionCall("create_refund", arguments) });
    /// // The agent itself: its own credential, and the ID of the grant.
    /// await agent.Jit.RedeemAsync(JitRedeemRequest.ForGrant(grantId) with { Amount = "50.00", Currency = "USD" });
    /// </code>
    /// <para>The method returns only when LumoAuth answered 200 with <c>redeemed</c> as the JSON boolean <c>true</c>.
    /// Every other answer throws, and the action must not run. The SDK sends one request and never repeats it, also
    /// not after a 429 or a network error, because a second request could spend a second use.</para>
    /// <para>With a JIT token the request carries no credential of this client and no DPoP proof. The token goes only
    /// to LumoAuth.</para>
    /// </summary>
    /// <exception cref="LumoAuthValidationException">
    /// No token and no grant ID, a digest that is not 64 lower-case hex characters, an amount without a currency, or
    /// a currency that is not three capital letters. No request is sent.
    /// </exception>
    /// <exception cref="LumoAuthApiException">
    /// LumoAuth refused. <see cref="LumoAuthException.Code"/> is <c>call_required</c>, <c>amount_required</c>,
    /// <c>call_mismatch</c>, <c>amount_mismatch</c>, <c>grant_used</c>, <c>grant_not_active</c>, or
    /// <c>limit_exceeded</c> as a <see cref="LumoAuthLimitExceededException"/>.
    /// </exception>
    /// <exception cref="LumoAuthApprovalDeniedException">A 2xx answer did not confirm the redemption.</exception>
    public async Task<JitRedemption> RedeemAsync(JitRedeemRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        var body = request.ToBody();
        var call = ApiRequest.Json(body);
        if (!string.IsNullOrWhiteSpace(request.Token))
        {
            // The JIT token is the credential. A request with its own Authorization header gets no credential of the
            // client and no DPoP proof, and a route path goes to LumoAuth's own origin only.
            call = call.NoAuth().Header("Authorization", "Bearer " + request.Token.Trim());
        }
        var answer = await RedeemCall.SendAsync(_http, _http.Resolve(Routes.JitRedeem), call, cancellationToken).ConfigureAwait(false);
        return new JitRedemption
        {
            GrantId = RedeemCall.Text(answer, "grant_id"),
            AgentId = RedeemCall.Text(answer, "agent_id"),
            TaskId = RedeemCall.Text(answer, "task_id"),
            AuthorizationDetails = RedeemCall.Object(answer, "authorization_details"),
            CallSha256 = RedeemCall.Text(answer, "call_sha256"),
            Amount = RedeemCall.Text(answer, "amount"),
            Currency = RedeemCall.Text(answer, "currency"),
            Use = RedeemCall.Whole(answer, "use"),
            MaxUses = RedeemCall.Whole(answer, "max_uses"),
            UsesRemaining = RedeemCall.Whole(answer, "uses_remaining"),
            ExpiresAt = RedeemCall.Time(answer, "expires_at"),
            Raw = answer,
        };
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

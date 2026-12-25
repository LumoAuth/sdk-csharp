using System.Text.Json;
using LumoAuth.Errors;
using LumoAuth.Internal;
using LumoAuth.Models;

namespace LumoAuth;

/// <summary>
/// Manages one ephemeral task and the scoped permissions requested under it.
/// <para>The lifecycle is: create a task, request permissions against it, exchange approved
/// requests for short-lived tokens, then complete the task, which revokes every token issued
/// under it. <c>JitContext</c> is <see cref="IAsyncDisposable"/>, so <c>await using</c> makes that
/// cleanup automatic:</para>
/// <code>
/// await using var jit = new JitContext(agent);
/// await jit.CreateTaskAsync(CreateTaskRequest.Named("Analyse Q4 report"));
/// JitRequest result = await jit.RequestPermissionAsync(new { type = "file_access", actions = new[] { "read" }, identifier = "report_q4.pdf" });
/// if (result.IsApproved)
/// {
///     string token = await jit.TokenAsync(result.RequestId);
///     // present the token to the resource
/// }
/// </code>
/// A <c>JitContext</c> tracks one task at a time and is not thread-safe; use one per unit of work.
/// </summary>
public sealed class JitContext : IAsyncDisposable
{
    /// <summary>Tunes a JIT permission request.</summary>
    public sealed record RequestOptions
    {
        public static readonly RequestOptions Defaults = new();

        /// <summary>The human-readable reason shown to an approver.</summary>
        public string? Justification { get; init; }

        /// <summary>The requested token lifetime in seconds, capped at <see cref="PermissionRequest.MaxTtl"/>.</summary>
        public int Ttl { get; init; }

        /// <summary>Whether to poll a pending request until a human decides (default true).</summary>
        public bool WaitForDecision { get; init; } = true;

        /// <summary>The polling parameters while waiting; defaults to <see cref="WaitOptions.JitDefaults"/>.</summary>
        public WaitOptions? Polling { get; init; }

        /// <summary>Overrides the context's current task.</summary>
        public string? TaskId { get; init; }
    }

    private readonly ITokenSource _source;
    private readonly LumoAuthClient _client;
    private volatile string? _delegatedToken;
    private volatile string? _taskId;
    private volatile string? _caepSessionId;
    private volatile string? _parentTaskId;

    /// <summary>One trace for the task: every LumoAuth request of this context carries its trace ID.</summary>
    private readonly object _trace = TraceContext.NewCall();

    /// <summary>A JIT context over an authenticated token source (normally a <see cref="LumoAgent"/>).</summary>
    public JitContext(ITokenSource source) : this(source, null)
    {
    }

    /// <summary>
    /// A JIT context that makes its calls under an on-behalf-of token (from
    /// <see cref="DelegateOnBehalfOfAsync"/> or a <see cref="DelegationChain"/>) instead of the source's own.
    /// </summary>
    public JitContext(ITokenSource source, string? delegatedToken)
    {
        _source = source ?? throw new LumoAuthConfigException("a token source is required (pass a LumoAgent)");
        _delegatedToken = delegatedToken;
        _client = new LumoAuthClient(new LumoAuthOptions
        {
            BaseUrl = source.BaseUrl,
            OrgId = source.OrgId,
            CustomDomain = source.CustomDomain,
            TokenProvider = BearerAsync,
            AgentApiKey = (source as LumoAgent)?.OwnApiKey,
            HttpClient = (source as LumoAgent)?.Client.Transport.HttpClient,
        });
    }

    /// <summary>The clock used for polling delays; tests substitute a fake.</summary>
    public TimeProvider TimeProvider { get; set; } = TimeProvider.System;

    /// <summary>The current task's ID, when a task is open.</summary>
    public string? TaskId => _taskId;

    /// <summary>The CAEP session ID for the current task, when the server issued one.</summary>
    public string? CaepSessionId => _caepSessionId;

    /// <summary>The task that the current task is a step of, as LumoAuth answered it, or null.</summary>
    public string? ParentTaskId => _parentTaskId;

    private async ValueTask<string?> BearerAsync(CancellationToken cancellationToken)
    {
        var delegated = _delegatedToken;
        if (!string.IsNullOrEmpty(delegated))
        {
            return delegated;
        }
        if (_source is LumoAgent { UsesApiKey: true })
        {
            // No token: the transport of this context sends the agent's key to the JIT routes of LumoAuth, and to no other origin.
            return null;
        }
        var token = await _source.GetAccessTokenAsync(cancellationToken).ConfigureAwait(false);
        if (string.IsNullOrEmpty(token))
        {
            throw new LumoAuthConfigException("no access token available - authenticate first");
        }
        return token;
    }

    // ── Delegation ────────────────────────────────────────────────────

    /// <summary>
    /// Exchanges the agent's token and a user's token for a delegated one (RFC 8693) and uses it
    /// for subsequent JIT calls. The delegated token carries an <c>act</c> claim, so the audit trail
    /// names both the user and the agent.
    /// </summary>
    public async Task DelegateOnBehalfOfAsync(string userToken, CancellationToken cancellationToken = default)
    {
        TraceContext.BeginCall(_trace);
        if (string.IsNullOrWhiteSpace(userToken))
        {
            throw new LumoAuthValidationException("a user token is required");
        }
        (_source as LumoAgent)?.RequireOAuthCredential("JitContext.DelegateOnBehalfOfAsync");
        var agentToken = await _source.GetAccessTokenAsync(cancellationToken).ConfigureAwait(false);
        var exchanged = await _client.Auth.TokenExchangeAsync(new TokenExchangeRequest(userToken) { ActorToken = agentToken }, cancellationToken).ConfigureAwait(false);
        _delegatedToken = exchanged.AccessToken;
    }

    // ── Task lifecycle ────────────────────────────────────────────────

    /// <summary>Opens an ephemeral task and makes it the context's current task.</summary>
    public async Task<JitTask> CreateTaskAsync(CreateTaskRequest? request = null, CancellationToken cancellationToken = default)
    {
        TraceContext.BeginCall(_trace);
        var task = await _client.Jit.CreateTaskAsync(request, cancellationToken).ConfigureAwait(false);
        _taskId = task.TaskId;
        _caepSessionId = task.CaepSessionId;
        _parentTaskId = task.ParentTaskId;
        return task;
    }

    /// <summary>
    /// Closes the current task and revokes its JIT tokens. A no-op when no task is open; the task
    /// is cleared either way, so a failed cleanup cannot strand the context on a dead task.
    /// </summary>
    public async Task CompleteTaskAsync(CancellationToken cancellationToken = default)
    {
        var current = _taskId;
        if (current is null)
        {
            return;
        }
        _taskId = null;
        _caepSessionId = null;
        _parentTaskId = null;
        TraceContext.BeginCall(_trace);
        await _client.Jit.CompleteTaskAsync(current, cancellationToken).ConfigureAwait(false);
    }

    /// <summary><see cref="CompleteTaskAsync"/> under the name <c>await using</c> expects.</summary>
    public async ValueTask DisposeAsync()
    {
        await CompleteTaskAsync().ConfigureAwait(false);
    }

    /// <summary>Closes a task (the current one when <paramref name="taskId"/> is null) with an outcome and audit notes.</summary>
    public async Task<IReadOnlyDictionary<string, JsonElement>> EvaluateTaskAsync(EvaluateTaskRequest? request = null, string? taskId = null, CancellationToken cancellationToken = default)
    {
        var target = string.IsNullOrWhiteSpace(taskId) ? _taskId : taskId;
        if (target is null)
        {
            throw new LumoAuthConfigException("no active task - call CreateTaskAsync first");
        }
        TraceContext.BeginCall(_trace);
        return await _client.Jit.EvaluateTaskAsync(target, request, cancellationToken).ConfigureAwait(false);
    }

    // ── Permission requests ───────────────────────────────────────────

    /// <summary>
    /// Asks for a Just-in-Time permission against the current task. Low-risk requests come back
    /// approved. Higher-risk ones enter human-in-the-loop review; by default this polls until the
    /// request resolves or the deadline passes and returns the last state seen, so a still-pending
    /// result means the wait timed out, not a denial. Set <see cref="RequestOptions.WaitForDecision"/>
    /// to false to poll yourself.
    /// </summary>
    public async Task<JitRequest> RequestPermissionAsync(object authorizationDetails, RequestOptions? options = null, CancellationToken cancellationToken = default)
    {
        var opts = options ?? RequestOptions.Defaults;
        var target = string.IsNullOrWhiteSpace(opts.TaskId) ? _taskId : opts.TaskId;
        if (target is null)
        {
            throw new LumoAuthConfigException("no active task - call CreateTaskAsync first");
        }
        TraceContext.BeginCall(_trace);
        var result = await _client.Jit.RequestAsync(new PermissionRequest(target, authorizationDetails)
        {
            Justification = opts.Justification,
            Ttl = opts.Ttl,
        }, cancellationToken).ConfigureAwait(false);
        if (result.IsPending && opts.WaitForDecision)
        {
            return await WaitForApprovalAsync(result, opts.Polling, cancellationToken).ConfigureAwait(false);
        }
        return result;
    }

    private async Task<JitRequest> WaitForApprovalAsync(JitRequest initial, WaitOptions? options, CancellationToken cancellationToken)
    {
        var opts = (options ?? WaitOptions.JitDefaults).OrDefaults(WaitOptions.JitDefaults);
        var deadline = TimeProvider.GetUtcNow() + opts.Timeout;
        var last = initial;
        while (TimeProvider.GetUtcNow() < deadline)
        {
            await Task.Delay(opts.PollInterval, TimeProvider, cancellationToken).ConfigureAwait(false);
            last = await _client.Jit.StatusAsync(initial.RequestId, cancellationToken).ConfigureAwait(false);
            if (!last.IsPending)
            {
                return last;
            }
        }
        return last; // still pending
    }

    /// <summary>The current state of a permission request.</summary>
    public async Task<JitRequest> StatusAsync(string requestId, CancellationToken cancellationToken = default)
    {
        TraceContext.BeginCall(_trace);
        return await _client.Jit.StatusAsync(requestId, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Exchanges an approved request for a short-lived JIT access token.</summary>
    public async Task<string> TokenAsync(string requestId, CancellationToken cancellationToken = default)
    {
        TraceContext.BeginCall(_trace);
        return (await _client.Jit.TokenAsync(requestId, cancellationToken).ConfigureAwait(false)).AccessToken;
    }

    /// <summary>The requests awaiting human approval.</summary>
    public async Task<IReadOnlyList<JitRequest>> PendingRequestsAsync(CancellationToken cancellationToken = default)
    {
        TraceContext.BeginCall(_trace);
        return await _client.Jit.PendingAsync(cancellationToken).ConfigureAwait(false);
    }

    // ── Making calls with JIT tokens ──────────────────────────────────

    /// <summary>Makes a request to any URL using a JIT token. The caller disposes the response.</summary>
    public Task<HttpResponseMessage> CallAsync(string jitToken, string method, string url, object? body = null, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(jitToken))
        {
            throw new LumoAuthValidationException("a JIT token is required");
        }
        return _client.Transport.SendRawAsync(method, url, RequestWith(body, jitToken), cancellationToken);
    }

    /// <summary>
    /// Makes a request and, if the server answers 403 with an
    /// <c>Insufficient-Authorization-Details</c> header, requests exactly the permission that header
    /// names, obtains a JIT token, and retries once.
    /// <para>This is the auto-escalation path: the resource server states what it needs and the
    /// agent asks for that and nothing more. When the escalation is not approved, the original 403
    /// is returned unchanged.</para>
    /// </summary>
    public async Task<HttpResponseMessage> CallWithEscalationAsync(string method, string url, object? body = null, RequestOptions? options = null, CancellationToken cancellationToken = default)
    {
        TraceContext.BeginCall(_trace);
        if (string.IsNullOrEmpty(_delegatedToken))
        {
            // The first attempt carries the agent's own token to the resource server. An API key never goes there.
            (_source as LumoAgent)?.RequireOAuthCredential("JitContext.CallWithEscalationAsync");
        }
        var bearer = await BearerAsync(cancellationToken).ConfigureAwait(false);
        var response = await _client.Transport.SendRawAsync(method, url, RequestWith(body, bearer!), cancellationToken).ConfigureAwait(false);
        if ((int)response.StatusCode != 403)
        {
            return response;
        }
        if (!response.Headers.TryGetValues("Insufficient-Authorization-Details", out var values) || values.FirstOrDefault() is not { } header)
        {
            return response;
        }
        JsonElement required;
        try
        {
            required = DecodeAuthorizationDetails(header);
        }
        catch (LumoAuthValidationException)
        {
            // The server's hint is unusable; hand back the original 403.
            return response;
        }
        var opts = options ?? new RequestOptions { Justification = "Required for user request" };
        var result = await RequestPermissionAsync(required, opts, cancellationToken).ConfigureAwait(false);
        if (!result.IsApproved)
        {
            return response; // escalation refused: the original 403 stands
        }
        response.Dispose();
        var token = await TokenAsync(result.RequestId, cancellationToken).ConfigureAwait(false);
        return await CallAsync(token, method, url, body, cancellationToken).ConfigureAwait(false);
    }

    private static ApiRequest RequestWith(object? body, string bearer)
    {
        // The token is for the server that the caller names. Nothing else of the client goes there.
        var request = body is null ? ApiRequest.Empty() : ApiRequest.Json(body);
        return request.Header("Authorization", "Bearer " + bearer).ForOtherServers();
    }

    /// <summary>Reads the base64-encoded RFC 9396 object a resource server sends in Insufficient-Authorization-Details.</summary>
    internal static JsonElement DecodeAuthorizationDetails(string header)
    {
        byte[] decoded;
        try
        {
            decoded = Convert.FromBase64String(header.Trim());
        }
        catch (FormatException e)
        {
            throw new LumoAuthValidationException($"could not base64-decode Insufficient-Authorization-Details: {e.Message}", e);
        }
        var details = Json.Parse(decoded, "Insufficient-Authorization-Details");
        if (details.ValueKind != JsonValueKind.Object || !details.EnumerateObject().Any())
        {
            throw new LumoAuthValidationException("could not decode Insufficient-Authorization-Details as a JSON object");
        }
        return details;
    }
}

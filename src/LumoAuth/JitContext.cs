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

        /// <summary>
        /// For <see cref="CallWithEscalationAsync"/>: the permissions that the agent may ask for when a resource server
        /// answers that it needs one, as RFC 9396 objects. The request must be no broader than one entry: the same
        /// <c>type</c>, only <c>actions</c>, <c>locations</c> and other list values that the entry lists, and the same value
        /// for every other member. It must state every member that the entry has, and it may have no other member.
        /// Values are compared literally, so <c>*</c> is no wildcard: use <see cref="AllowDetails"/> for a pattern or a
        /// highest amount. A malformed or empty request is refused.
        /// </summary>
        public IReadOnlyList<object>? AllowedDetails { get; init; }

        /// <summary>
        /// For <see cref="CallWithEscalationAsync"/>: decides whether the agent may ask for a permission. It gets the
        /// requested details and the origin of the server, such as <c>https://files.example.com</c>. With
        /// <see cref="AllowedDetails"/> too, both must agree.
        /// </summary>
        public Func<JsonElement, string, bool>? AllowDetails { get; init; }

        /// <summary>
        /// For <see cref="CallWithEscalationAsync"/>: other origins that may get the agent's token, such as
        /// <c>https://files.example.com</c>. Without them, the token goes to LumoAuth only. An entry is an exact origin
        /// without a path: <c>https</c>, or <c>http</c> on this machine. Write the list in your code, and never build it
        /// from the URL of the call.
        /// </summary>
        public IReadOnlyCollection<string>? AllowedOrigins { get; init; }
    }

    private readonly ITokenSource _source;
    private readonly LumoAuthClient _client;
    private volatile string? _delegatedToken;
    private volatile string? _delegatedTokenType;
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
        SafeValues.RefuseBlank(delegatedToken, nameof(delegatedToken));
        _delegatedToken = delegatedToken;
        _client = new LumoAuthClient(new LumoAuthOptions
        {
            BaseUrl = source.BaseUrl,
            OrgId = source.OrgId,
            CustomDomain = source.CustomDomain,
            TokenProvider = BearerAsync,
            AgentApiKey = (source as LumoAgent)?.OwnApiKey,
            IgnoreEnvironmentApiKey = true,
            HttpClient = (source as LumoAgent)?.Client.Transport.HttpClient,
            Dpop = (source as LumoAgent)?.Dpop,
            // A delegated token that the caller passed has no known type, and is sent as a plain bearer token.
            BearerTokenType = () => string.IsNullOrEmpty(_delegatedToken) ? (_source as LumoAgent)?.TokenType ?? "Bearer" : _delegatedTokenType ?? "Bearer",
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
        _delegatedTokenType = exchanged.TokenType;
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

    /// <summary>
    /// Runs the risk evaluation of a task (the current one when <paramref name="taskId"/> is null); see
    /// <c>Jit.EvaluateTaskAsync</c>. LumoAuth accepts it only from a user with the <c>jit:approve</c> scope. The context
    /// of a <see cref="LumoAgent"/> gets a 401: call it on a client that holds the reviewer's token.
    /// </summary>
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

    /// <summary>
    /// The requests awaiting human approval. LumoAuth accepts it only from a user with the <c>jit:approve</c> scope. The
    /// context of a <see cref="LumoAgent"/> gets a 401: call <c>Jit.PendingAsync</c> on a client that holds the
    /// reviewer's token.
    /// </summary>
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
    /// <para>The resource server says what it needs, and you say what the agent may ask for: set
    /// <see cref="RequestOptions.AllowedDetails"/>, <see cref="RequestOptions.AllowDetails"/> or both. A 403 that asks
    /// for a permission throws <see cref="LumoAuthPermissionDeniedException"/> when neither is set or when they do not
    /// permit it, and LumoAuth gets no request. Without the header, or when the approver refuses, the original 403 is
    /// returned unchanged.</para>
    /// <para>The first request carries the agent's token. It goes to LumoAuth, and to the origins in
    /// <see cref="RequestOptions.AllowedOrigins"/>.</para>
    /// <para>The address must be <c>https</c>, or <c>http</c> on this machine. The SDK's own HTTP client follows no
    /// redirect; set <c>AllowAutoRedirect = false</c> on a client that you supply. With a DPoP-bound agent, the request
    /// carries a proof.</para>
    /// </summary>
    /// <exception cref="LumoAuthPermissionDeniedException">The server asks for a permission that the options do not permit.</exception>
    /// <exception cref="LumoAuthValidationException">The address is not <c>https</c> and not on this machine, or its origin is not listed. No request is sent.</exception>
    public async Task<HttpResponseMessage> CallWithEscalationAsync(string method, string url, object? body = null, RequestOptions? options = null, CancellationToken cancellationToken = default)
    {
        TraceContext.BeginCall(_trace);
        if (!Uri.TryCreate(url, UriKind.Absolute, out var target) || !SafeValues.IsSecure(target))
        {
            throw new LumoAuthValidationException("CallWithEscalationAsync needs a full https URL (http only on this machine): the request carries the agent's token");
        }
        SafeValues.RequireTokenDestination(url, _client.Transport.BaseUrl, options?.AllowedOrigins);
        if (string.IsNullOrEmpty(_delegatedToken))
        {
            // The first attempt carries the agent's own token to the resource server. An API key never goes there.
            (_source as LumoAgent)?.RequireOAuthCredential("JitContext.CallWithEscalationAsync");
        }
        var bearer = await BearerAsync(cancellationToken).ConfigureAwait(false);
        var response = await SendToResourceAsync(method, url, body, bearer!, _client.Transport.BearerIsDpopBound, cancellationToken).ConfigureAwait(false);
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
        var opts = options ?? new RequestOptions();
        var origin = SafeValues.Origin(target);
        try
        {
            RequireAllowed(opts, required, origin);
        }
        catch
        {
            response.Dispose();
            throw;
        }
        if (string.IsNullOrWhiteSpace(opts.Justification))
        {
            // The approver sees which server asked, and not only that somebody did.
            opts = opts with { Justification = $"The API at {origin} asks for this permission" };
        }
        var result = await RequestPermissionAsync(required, opts, cancellationToken).ConfigureAwait(false);
        if (!result.IsApproved)
        {
            return response; // escalation refused: the original 403 stands
        }
        response.Dispose();
        var token = await _client.Jit.TokenAsync(result.RequestId, cancellationToken).ConfigureAwait(false);
        var bound = _client.Transport.Dpop is not null && string.Equals(token.TokenType, Jose.DpopProofSigner.Scheme, StringComparison.OrdinalIgnoreCase);
        return await SendToResourceAsync(method, url, body, token.AccessToken, bound, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>The server chose the permission, so the application decides whether the agent may ask for it.</summary>
    private static void RequireAllowed(RequestOptions options, JsonElement required, string origin)
    {
        if (options.AllowedDetails is null && options.AllowDetails is null)
        {
            throw LumoAuthPermissionDeniedException.Local(
                $"{origin} asks for a permission, and this call allows none. Name what the agent may ask for with RequestOptions.AllowedDetails or RequestOptions.AllowDetails");
        }
        var listed = options.AllowedDetails is not { } allowed || allowed.Any(entry => entry is not null && Tokens.AllowedDetails.Permits(entry is JsonElement e ? e : Json.ToElement(entry), required));
        if (!listed || options.AllowDetails is { } decide && !decide(required, origin))
        {
            throw LumoAuthPermissionDeniedException.Local(
                $"{origin} asks for a permission that RequestOptions.{(listed ? "AllowDetails" : "AllowedDetails")} does not allow. No permission was requested");
        }
    }

    /// <summary>Sends to a resource server, with a DPoP proof for a bound token and one more attempt with the server's nonce.</summary>
    private async Task<HttpResponseMessage> SendToResourceAsync(string method, string url, object? body, string token, bool bound, CancellationToken cancellationToken)
    {
        if (!bound || _client.Transport.Dpop is not { } dpop)
        {
            return await _client.Transport.SendRawAsync(method, url, RequestWith(body, token), cancellationToken).ConfigureAwait(false);
        }
        for (var attempt = 0; ; attempt++)
        {
            var request = RequestWith(body, token)
                .Header("Authorization", Jose.DpopProofSigner.Scheme + " " + token)
                .Header("DPoP", dpop.CreateProof(method.ToUpperInvariant(), url, token));
            var response = await _client.Transport.SendRawAsync(method, url, request, cancellationToken).ConfigureAwait(false);
            if (!response.Headers.TryGetValues(Jose.DpopProofSigner.NonceHeader, out var values) || values.FirstOrDefault() is not { Length: > 0 } nonce)
            {
                return response;
            }
            dpop.SetNonce(url, nonce);
            if (attempt > 0 || (int)response.StatusCode != 401
                || !response.Headers.WwwAuthenticate.Any(h => h.ToString().Contains(Jose.DpopProofSigner.UseDpopNonce, StringComparison.OrdinalIgnoreCase)))
            {
                return response;
            }
            response.Dispose();
        }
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

using System.Text.Json;

namespace LumoAuth.Errors;

/// <summary>
/// Thrown when the server answers with a non-2xx status. <see cref="StatusCode"/> is the HTTP
/// status and <see cref="Body"/> the decoded response body (a JSON value when the body parsed as
/// JSON, a string value otherwise, null when empty).
/// <para>The four common statuses have their own subclasses, and so has a spent agent budget;
/// <see cref="Create"/> builds the right one from a response.</para>
/// </summary>
public class LumoAuthApiException : LumoAuthException
{
    public LumoAuthApiException(int statusCode, string? code, string message, JsonElement? body)
        : this(statusCode, code, message, body, null)
    {
    }

    protected LumoAuthApiException(int statusCode, string? code, string message, JsonElement? body, Exception? innerException)
        : base(string.IsNullOrEmpty(code) ? ErrorCodes.ForStatus(statusCode) : code, message, innerException)
    {
        StatusCode = statusCode;
        Body = body;
    }

    /// <summary>The OAuth error of a failed client authentication (RFC 6749 §5.2).</summary>
    public const string InvalidClient = "invalid_client";

    /// <summary>The OAuth error of a client that may not use a grant or a flow.</summary>
    public const string UnauthorizedClient = "unauthorized_client";

    /// <summary>The OAuth error of a refused request.</summary>
    public const string AccessDenied = "access_denied";

    /// <summary>
    /// Builds the subclass matching the status (401, 403, 404, 429) or a plain API exception. A body code that
    /// names a more specific error wins over the status, whatever the status is (the contract's <c>body_code_map</c>):
    /// <c>budget_exceeded</c> gives a <see cref="LumoAuthBudgetExceededException"/> (a <see cref="LumoAuthRateLimitException"/>),
    /// <c>invalid_client</c> a <see cref="LumoAuthAuthenticationException"/>, and <c>unauthorized_client</c> and
    /// <c>access_denied</c> a <see cref="LumoAuthPermissionDeniedException"/>. OAuth endpoints answer the last two with
    /// 400 (RFC 6749 §5.2), so the class does not change with the status.
    /// </summary>
    public static LumoAuthApiException Create(int statusCode, string? code, string message, JsonElement? body, TimeSpan? retryAfter = null)
    {
        switch (code)
        {
            case LumoAuthBudgetExceededException.BodyCode:
                return new LumoAuthBudgetExceededException(statusCode, code, message, body, retryAfter);
            case InvalidClient:
                // The client's own credential failed: one class for 401 (with WWW-Authenticate) and for 400.
                return new LumoAuthAuthenticationException(statusCode, code, message, body);
            case UnauthorizedClient:
            case AccessDenied:
                return new LumoAuthPermissionDeniedException(statusCode, code, message, body);
            case LumoAuthLimitExceededException.BodyCode:
                return new LumoAuthLimitExceededException(statusCode, code, message, body, retryAfter);
            case LumoAuthTooManyPendingApprovalsException.BodyCode:
                return new LumoAuthTooManyPendingApprovalsException(statusCode, code, message, body, retryAfter);
        }
        return statusCode switch
        {
            401 => new LumoAuthAuthenticationException(statusCode, code, message, body),
            403 => new LumoAuthPermissionDeniedException(statusCode, code, message, body),
            404 => new LumoAuthNotFoundException(statusCode, code, message, body),
            429 => new LumoAuthRateLimitException(statusCode, code, message, body, retryAfter),
            _ => new LumoAuthApiException(statusCode, code, message, body),
        };
    }

    /// <summary>The HTTP status of the response, or 0 when the exception was raised locally.</summary>
    public int StatusCode { get; }

    /// <summary>
    /// The <c>Retry-After</c> header of the answer when it is a whole number of seconds, for every status. The
    /// integrations copy it to their own 503 answer.
    /// </summary>
    internal int? RetryAfterSeconds { get; set; }

    /// <summary>The decoded response body: a JSON object/array/value, a string for non-JSON text, null when empty.</summary>
    public JsonElement? Body { get; }

    /// <summary>One string field of a JSON error body, when present.</summary>
    public string? BodyField(string key)
    {
        if (Body is { ValueKind: JsonValueKind.Object } body
            && body.TryGetProperty(key, out var value)
            && value.ValueKind == JsonValueKind.String)
        {
            return value.GetString();
        }
        return null;
    }
}

/// <summary>HTTP 401: the credential is missing, invalid or expired.</summary>
public class LumoAuthAuthenticationException : LumoAuthApiException
{
    public LumoAuthAuthenticationException(int statusCode, string? code, string message, JsonElement? body)
        : base(statusCode, code, message, body)
    {
    }

    /// <summary>An authentication failure detected locally (no HTTP round trip was made).</summary>
    public static LumoAuthAuthenticationException Local(string message, string? code = null)
        => new(0, code ?? ErrorCodes.Authentication, message, null);
}

/// <summary>
/// HTTP 403: the caller may not do this.
/// <para>When a route needs a user-delegated OAuth scope the credential lacks (for example
/// <c>authz:read</c> on <c>Permissions.ListAsync</c>), the server answers
/// <c>{"error":"forbidden","message":"Insufficient scope: …","status":403,"details":{"required_scopes":["authz:read"],"granted_scopes":[…]}}</c>
/// and <see cref="RequiredScopes"/> lists the scopes it named.</para>
/// </summary>
public class LumoAuthPermissionDeniedException : LumoAuthApiException
{
    public LumoAuthPermissionDeniedException(int statusCode, string? code, string message, JsonElement? body)
        : base(statusCode, code, message, body)
    {
        RequiredScopes = ExtractRequiredScopes(body);
    }

    /// <summary>
    /// The scopes a 403 scope refusal named in <c>details.required_scopes</c>; empty when the
    /// response carried none (a plain denial, or a local one). Never null.
    /// </summary>
    public IReadOnlyList<string> RequiredScopes { get; }

    private static IReadOnlyList<string> ExtractRequiredScopes(JsonElement? body)
    {
        if (body is not { ValueKind: JsonValueKind.Object } obj
            || !obj.TryGetProperty("details", out var details)
            || details.ValueKind != JsonValueKind.Object
            || !details.TryGetProperty("required_scopes", out var raw)
            || raw.ValueKind != JsonValueKind.Array)
        {
            return Array.Empty<string>();
        }
        var scopes = new List<string>();
        foreach (var item in raw.EnumerateArray())
        {
            if (item.ValueKind == JsonValueKind.String && item.GetString() is { Length: > 0 } s)
            {
                scopes.Add(s);
            }
        }
        return scopes.AsReadOnly();
    }

    /// <summary>A denial decided locally (a missing capability, for instance); the status is 0.</summary>
    public static LumoAuthPermissionDeniedException Local(string message) => new(0, ErrorCodes.PermissionDenied, message, null);
}

/// <summary>HTTP 404.</summary>
public class LumoAuthNotFoundException : LumoAuthApiException
{
    public LumoAuthNotFoundException(int statusCode, string? code, string message, JsonElement? body)
        : base(statusCode, code, message, body)
    {
    }
}

/// <summary>HTTP 429. <see cref="RetryAfter"/> carries the server's Retry-After hint when it sent one.</summary>
public class LumoAuthRateLimitException : LumoAuthApiException
{
    public LumoAuthRateLimitException(int statusCode, string? code, string message, JsonElement? body, TimeSpan? retryAfter)
        : base(statusCode, code, message, body)
    {
        RetryAfter = retryAfter;
    }

    /// <summary>How long the server asked the client to wait, when it said.</summary>
    public TimeSpan? RetryAfter { get; }

    /// <summary>The body's <c>retry_after</c> in seconds when it is a number of zero or more, otherwise the value of the header.</summary>
    private protected static TimeSpan? RetryAfterOf(JsonElement? body, TimeSpan? header)
    {
        if (body is { ValueKind: JsonValueKind.Object } answer && answer.TryGetProperty("retry_after", out var seconds)
            && seconds.ValueKind == JsonValueKind.Number && seconds.TryGetDouble(out var value) && value >= 0 && value <= TimeSpan.MaxValue.TotalSeconds)
        {
            return TimeSpan.FromSeconds(value);
        }
        return header;
    }

    private protected static int? WholeNumber(JsonElement? body, string member)
        => body is { ValueKind: JsonValueKind.Object } answer && answer.TryGetProperty(member, out var value)
           && value.ValueKind == JsonValueKind.Number && value.TryGetInt32(out var number) ? number : null;
}

/// <summary>
/// A limit rule of the organization refused the use: an answer with the body code <c>limit_exceeded</c>. It is a
/// <see cref="LumoAuthRateLimitException"/>, so code that catches the rate-limit error keeps working. The message is
/// LumoAuth's description of the limit. <see cref="LumoAuthRateLimitException.RetryAfter"/> is the time until the
/// window starts again, and it is null for a limit per task. The SDK never repeats the request by itself.
/// </summary>
public class LumoAuthLimitExceededException : LumoAuthRateLimitException
{
    /// <summary>The body code of the refusal.</summary>
    public const string BodyCode = "limit_exceeded";

    public LumoAuthLimitExceededException(int statusCode, string? code, string message, JsonElement? body, TimeSpan? retryAfter)
        : base(statusCode, code, message, body, RetryAfterOf(body, retryAfter))
    {
        Limit = body is { ValueKind: JsonValueKind.Object } answer && answer.TryGetProperty("limit", out var limit) && limit.ValueKind == JsonValueKind.Object ? limit : null;
    }

    /// <summary>The <c>limit</c> object of the answer, unchanged: the rule, its window and what is used. Null when the answer has none.</summary>
    public JsonElement? Limit { get; }

    /// <summary>The ID of the limit rule (<c>limit.limit_id</c>), when the answer names it.</summary>
    public string? LimitId => Text("limit_id") ?? Text("id");

    private string? Text(string member)
        => Limit is { } limit && limit.TryGetProperty(member, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;
}

/// <summary>
/// Too many approval requests already wait for a person: an answer with the body code
/// <c>too_many_pending_approvals</c>. It is a <see cref="LumoAuthRateLimitException"/>. The message is LumoAuth's
/// description. Wait until a person answered a waiting request; the SDK never repeats the request by itself.
/// </summary>
public class LumoAuthTooManyPendingApprovalsException : LumoAuthRateLimitException
{
    /// <summary>The body code of the refusal.</summary>
    public const string BodyCode = "too_many_pending_approvals";

    public LumoAuthTooManyPendingApprovalsException(int statusCode, string? code, string message, JsonElement? body, TimeSpan? retryAfter)
        : base(statusCode, code, message, body, RetryAfterOf(body, retryAfter))
    {
        Scope = BodyField("scope");
        MaxPending = WholeNumber(body, "max_pending");
        Pending = WholeNumber(body, "pending");
    }

    /// <summary>What the count is for, as LumoAuth answered it: for example <c>agent</c>.</summary>
    public string? Scope { get; }

    /// <summary>The largest number of requests that may wait.</summary>
    public int? MaxPending { get; }

    /// <summary>The number of requests that wait now.</summary>
    public int? Pending { get; }
}

/// <summary>
/// The agent's budget policy blocks the action. It is a <see cref="LumoAuthRateLimitException"/>, so code that
/// catches the rate-limit error keeps working.
/// <list type="bullet">
/// <item>LumoAuth refused the call: a 429 answer with the body code <c>budget_exceeded</c>. Every metered call of
/// an agent (Ask, token, JIT, attestation) is refused this way while a limit of its budget is reached.
/// <see cref="LumoAuthRateLimitException.RetryAfter"/> is the time until the spent window starts again,
/// <see cref="LumoAuthException.Code"/> is <c>budget_exceeded</c>, and <see cref="Budget"/> is null: read the
/// budget with <c>agent.BudgetAsync()</c>.</item>
/// <item><c>CheckBudgetAsync</c> found the budget spent, without a request: <see cref="LumoAuthApiException.StatusCode"/>
/// is 0, the code is <see cref="ErrorCodes.BudgetExceeded"/> and <see cref="Budget"/> is the policy that did.</item>
/// </list>
/// </summary>
public class LumoAuthBudgetExceededException : LumoAuthRateLimitException
{
    /// <summary>The body code of LumoAuth's refusal for a spent agent budget.</summary>
    public const string BodyCode = "budget_exceeded";

    /// <summary>A spent budget that the SDK found locally.</summary>
    public LumoAuthBudgetExceededException(Models.AgentBudget budget)
        : base(0, ErrorCodes.BudgetExceeded, "agent budget exceeded", null, null)
    {
        Budget = budget;
    }

    /// <summary>LumoAuth's answer with the body code <c>budget_exceeded</c>.</summary>
    public LumoAuthBudgetExceededException(int statusCode, string? code, string message, JsonElement? body, TimeSpan? retryAfter)
        : base(statusCode, code, message, body, retryAfter)
    {
    }

    /// <summary>The policy that blocked the action, when the SDK checked it locally; null for a refusal by LumoAuth.</summary>
    public Models.AgentBudget? Budget { get; }
}

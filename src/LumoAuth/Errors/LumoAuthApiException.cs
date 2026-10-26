using System.Text.Json;

namespace LumoAuth.Errors;

/// <summary>
/// Thrown when the server answers with a non-2xx status. <see cref="StatusCode"/> is the HTTP
/// status and <see cref="Body"/> the decoded response body (a JSON value when the body parsed as
/// JSON, a string value otherwise, null when empty).
/// <para>The four common statuses have their own subclasses; <see cref="Create"/> builds the right
/// one from a response.</para>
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

    /// <summary>Builds the subclass matching the status (401, 403, 404, 429) or a plain API exception.</summary>
    public static LumoAuthApiException Create(int statusCode, string? code, string message, JsonElement? body, TimeSpan? retryAfter = null)
    {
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
}

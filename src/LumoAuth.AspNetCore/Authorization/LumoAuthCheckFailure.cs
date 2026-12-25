using System.Globalization;
using LumoAuth.Errors;
using Microsoft.AspNetCore.Http;

namespace LumoAuth.AspNetCore.Authorization;

/// <summary>
/// The record of a LumoAuth check that gave no decision for the current request. The policy is then not met, and the
/// answer to the caller is not a 403: the caller did nothing wrong, and LumoAuth's own status is not the caller's.
/// <list type="bullet">
///   <item><b>503</b> (<c>temporarily_unavailable</c>): LumoAuth could not answer. No connection, a timeout, a status
///   5xx or 429. <see cref="RetryAfterSeconds"/> holds LumoAuth's <c>Retry-After</c> when it sent one.</item>
///   <item><b>502</b> (<c>server_error</c>): LumoAuth refused the application's own credential or request, or its
///   answer could not be read. The application is at fault, and the caller cannot repair it.</item>
///   <item><b>401</b>: the check ran with the caller's own access token, and LumoAuth no longer accepts that token.
///   The caller gets the usual challenge of the authentication scheme.</item>
/// </list>
/// <see cref="LumoAuthAuthorizationResultHandler"/> reads the record and writes the answer. A result handler of your
/// own calls <see cref="Get"/> and <see cref="WriteAsync"/>.
/// </summary>
public sealed class LumoAuthCheckFailure
{
    private static readonly object ItemKey = new();

    internal LumoAuthCheckFailure(int statusCode, int? retryAfterSeconds = null, bool endsSession = false)
    {
        StatusCode = statusCode;
        RetryAfterSeconds = retryAfterSeconds;
        EndsSession = endsSession;
    }

    /// <summary>The status for the caller: 503, 502 or 401.</summary>
    public int StatusCode { get; }

    /// <summary>The whole seconds of LumoAuth's <c>Retry-After</c>, for a 503, or null.</summary>
    public int? RetryAfterSeconds { get; }

    /// <summary>LumoAuth refused the refresh token of the session: the session ends before the challenge.</summary>
    internal bool EndsSession { get; }

    /// <summary>The record of this request, or null when every LumoAuth check of the request gave a decision.</summary>
    public static LumoAuthCheckFailure? Get(HttpContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        return context.Items.TryGetValue(ItemKey, out var value) ? value as LumoAuthCheckFailure : null;
    }

    /// <summary>Keeps the first failure of a request. A later one does not replace it.</summary>
    internal static void Record(HttpContext context, LumoAuthCheckFailure failure)
    {
        if (!context.Items.ContainsKey(ItemKey))
        {
            context.Items[ItemKey] = failure;
        }
    }

    /// <summary>
    /// Writes the 503 or the 502 answer: the status, a fixed JSON body, <c>Cache-Control: no-store</c> and, for a 503
    /// with a known wait, <c>Retry-After</c>. The answer holds nothing else of LumoAuth's answer. For a 401 record,
    /// challenge the authentication scheme in place of this call.
    /// </summary>
    /// <exception cref="InvalidOperationException">The record is a 401.</exception>
    public async Task WriteAsync(HttpContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        if (StatusCode == StatusCodes.Status401Unauthorized)
        {
            throw new InvalidOperationException("a 401 record is answered with the challenge of the authentication scheme");
        }
        var response = context.Response;
        response.StatusCode = StatusCode;
        response.Headers.CacheControl = "no-store";
        if (StatusCode == StatusCodes.Status503ServiceUnavailable && RetryAfterSeconds is { } seconds)
        {
            response.Headers.RetryAfter = seconds.ToString(CultureInfo.InvariantCulture);
        }
        response.ContentType = "application/json";
        var body = StatusCode == StatusCodes.Status503ServiceUnavailable ? "{\"error\":\"temporarily_unavailable\"}" : "{\"error\":\"server_error\"}";
        await response.WriteAsync(body, context.RequestAborted).ConfigureAwait(false);
    }

    /// <summary>
    /// What an error of a check means for the caller. Null is a denial: the policy is not met, and the answer is the
    /// usual 403. <paramref name="callerToken"/> says that the request to LumoAuth carried the caller's own access
    /// token, and not the application's credential.
    /// </summary>
    internal static LumoAuthCheckFailure? From(LumoAuthException error, bool callerToken) => error switch
    {
        LumoAuthNetworkException => Unavailable(null),
        LumoAuthApiException { StatusCode: 429 or >= 500 } busy => Unavailable(busy.RetryAfterSeconds),
        // A limit or a budget of the organization, whatever the status: the caller can try again later.
        LumoAuthRateLimitException => Unavailable(null),
        // LumoAuth does not know the named subject: a denial.
        LumoAuthApiException { StatusCode: 404 } => null,
        LumoAuthApiException { StatusCode: 401 } when callerToken => new LumoAuthCheckFailure(StatusCodes.Status401Unauthorized),
        LumoAuthApiException { StatusCode: 403 } when callerToken => null,
        // A 401 or 403 for the application's credential, another 4xx, or a status that is no answer to the question.
        LumoAuthApiException => BadGateway(),
        LumoAuthValidationException { IsUnreadableAnswer: true } => BadGateway(),
        // An argument of the check, such as a route value that the request does not have: a denial.
        LumoAuthValidationException => null,
        _ => BadGateway(),
    };

    /// <summary>What a failed renewal of the session's token means: a refused refresh token ends the session.</summary>
    internal static LumoAuthCheckFailure FromRenewal(LumoAuthException error)
        => error is LumoAuthApiException { Code: "invalid_grant" }
            ? new LumoAuthCheckFailure(StatusCodes.Status401Unauthorized, endsSession: true)
            : From(error, callerToken: false) ?? BadGateway();

    private static LumoAuthCheckFailure BadGateway() => new(StatusCodes.Status502BadGateway);

    private static LumoAuthCheckFailure Unavailable(int? retryAfterSeconds) => new(StatusCodes.Status503ServiceUnavailable, retryAfterSeconds);
}

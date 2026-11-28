namespace LumoAuth.Errors;

/// <summary>
/// Base class of every exception this SDK throws. Catch it for "anything went wrong", or a
/// subclass for a decision you want to make:
/// <code>
/// LumoAuthException                      every SDK error
/// ├── LumoAuthApiException               any non-2xx HTTP response
/// │   ├── LumoAuthAuthenticationException    401
/// │   ├── LumoAuthPermissionDeniedException  403
/// │   ├── LumoAuthNotFoundException          404
/// │   └── LumoAuthRateLimitException         429 (carries Retry-After)
/// │       └── LumoAuthBudgetExceededException    the agent's budget is spent (429 budget_exceeded, or CheckBudgetAsync)
/// ├── LumoAuthValidationException        bad input, or a response shape the SDK cannot use
/// ├── LumoAuthConfigException            missing or invalid configuration
/// ├── LumoAuthNetworkException           transport failure (DNS, TLS, timeout, cancellation)
/// ├── LumoAuthApprovalDeniedException    a human declined the action
/// ├── LumoAuthApprovalTimeoutException   nobody responded in time
/// └── LumoAuthApprovalNotDeliveredException  the approval prompt reached no device
/// </code>
/// <see cref="Code"/> is the stable code shared with the other SDKs (<see cref="ErrorCodes"/>).
/// </summary>
public class LumoAuthException : Exception
{
    public LumoAuthException(string message) : this(ErrorCodes.Error, message, null)
    {
    }

    public LumoAuthException(string message, Exception? innerException) : this(ErrorCodes.Error, message, innerException)
    {
    }

    protected LumoAuthException(string? code, string message, Exception? innerException) : base(message, innerException)
    {
        Code = string.IsNullOrEmpty(code) ? ErrorCodes.Error : code;
    }

    /// <summary>The machine-readable error code (one of <see cref="ErrorCodes"/>, or a server-supplied code).</summary>
    public string Code { get; }
}

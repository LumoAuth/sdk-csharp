namespace LumoAuth.Errors;

/// <summary>
/// The stable, machine-readable error codes shared by every LumoAuth SDK (see
/// <c>sdk-contract/errors.json</c>). Each exception class carries exactly one of these unless the
/// server supplied a more specific code.
/// </summary>
public static class ErrorCodes
{
    public const string Error = "LUMOAUTH_ERROR";
    public const string Api = "API_ERROR";
    public const string Authentication = "AUTHENTICATION_ERROR";
    public const string PermissionDenied = "PERMISSION_DENIED";
    public const string NotFound = "NOT_FOUND";
    public const string RateLimited = "RATE_LIMITED";
    public const string Validation = "VALIDATION_ERROR";
    public const string Config = "CONFIG_ERROR";
    public const string Network = "NETWORK_ERROR";
    public const string ApprovalDenied = "APPROVAL_DENIED";
    public const string ApprovalTimeout = "APPROVAL_TIMEOUT";
    public const string ApprovalNotDelivered = "APPROVAL_NOT_DELIVERED";
    public const string BudgetExceeded = "BUDGET_EXCEEDED";
    public const string LimitExceeded = "LIMIT_EXCEEDED";
    public const string TooManyPendingApprovals = "TOO_MANY_PENDING_APPROVALS";

    /// <summary>The default code for an HTTP status, used when the response body names none.</summary>
    public static string ForStatus(int status) => status switch
    {
        401 => Authentication,
        403 => PermissionDenied,
        404 => NotFound,
        429 => RateLimited,
        _ => Api,
    };
}

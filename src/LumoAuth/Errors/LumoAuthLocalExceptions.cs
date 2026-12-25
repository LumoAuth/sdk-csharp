using System.Text.Json;
using LumoAuth.Models;

namespace LumoAuth.Errors;

/// <summary>
/// Client-side validation failed: a required argument is missing or malformed, or the server
/// returned a response whose shape the SDK cannot use.
/// </summary>
public class LumoAuthValidationException : LumoAuthException
{
    public LumoAuthValidationException(string message) : this(message, null, null)
    {
    }

    public LumoAuthValidationException(string message, Exception? innerException) : this(message, null, innerException)
    {
    }

    public LumoAuthValidationException(string message, IReadOnlyList<JsonElement>? issues, Exception? innerException)
        : base(ErrorCodes.Validation, message, innerException)
    {
        Issues = issues ?? Array.Empty<JsonElement>();
    }

    /// <summary>Per-field detail when the server supplied it; empty otherwise.</summary>
    public IReadOnlyList<JsonElement> Issues { get; }

    /// <summary>True when the server sent an answer that the SDK could not read. The yes/no helpers answer false then.</summary>
    internal bool IsUnreadableAnswer { get; init; }
}

/// <summary>Missing or invalid configuration: no credential, no org ID, an unknown route.</summary>
public class LumoAuthConfigException : LumoAuthException
{
    public LumoAuthConfigException(string message) : base(ErrorCodes.Config, message, null)
    {
    }

    public LumoAuthConfigException(string message, Exception? innerException) : base(ErrorCodes.Config, message, innerException)
    {
    }
}

/// <summary>
/// The request failed before an HTTP response was received: DNS, connection, TLS, timeout, or
/// the call was cancelled while waiting.
/// </summary>
public class LumoAuthNetworkException : LumoAuthException
{
    public LumoAuthNetworkException(string message, Exception? innerException) : base(ErrorCodes.Network, message, innerException)
    {
    }
}

/// <summary>
/// A human declined: a push approval was denied (<see cref="Approval"/> is the final payload, for audit), or the user
/// refused a device or CIBA sign-in request (the token endpoint answered <c>access_denied</c>; <see cref="OAuthError"/>
/// is set and <see cref="Approval"/> holds only the status <c>denied</c>).
/// </summary>
public class LumoAuthApprovalDeniedException : LumoAuthException
{
    public LumoAuthApprovalDeniedException(ApprovalResult approval) : base(ErrorCodes.ApprovalDenied, "approval was denied", null)
    {
        Approval = approval;
    }

    /// <summary>
    /// An answer that is not an approval and that the SDK does not know: a cancelled request, a status of a newer
    /// server, or an answer without a status. <paramref name="message"/> names the status.
    /// </summary>
    public LumoAuthApprovalDeniedException(ApprovalResult approval, string message) : base(ErrorCodes.ApprovalDenied, message, null)
    {
        Approval = approval;
    }

    /// <summary>A refusal of a device or CIBA request, from the token endpoint's OAuth error.</summary>
    public LumoAuthApprovalDeniedException(string message, string oauthError, Exception? innerException = null)
        : base(ErrorCodes.ApprovalDenied, message, innerException)
    {
        OAuthError = oauthError;
        Approval = new ApprovalResult { Status = "denied" };
    }

    public ApprovalResult Approval { get; }

    /// <summary>The token endpoint's error (<c>access_denied</c>) for a device or CIBA request; null for a push approval.</summary>
    public string? OAuthError { get; }
}

/// <summary>
/// Nobody answered in time: a push approval passed its deadline or expired server-side (<see cref="Approval"/> is the
/// last state seen), or a device or CIBA request expired (the token endpoint answered <c>expired_token</c>, or the
/// SDK's deadline passed; <see cref="OAuthError"/> is set then, and <see cref="Approval"/> holds only the status
/// <c>expired</c>).
/// </summary>
public class LumoAuthApprovalTimeoutException : LumoAuthException
{
    public LumoAuthApprovalTimeoutException(ApprovalResult approval) : base(ErrorCodes.ApprovalTimeout, "approval timed out", null)
    {
        Approval = approval;
    }

    /// <summary>An expired device or CIBA request.</summary>
    public LumoAuthApprovalTimeoutException(string message, string oauthError, Exception? innerException = null)
        : base(ErrorCodes.ApprovalTimeout, message, innerException)
    {
        OAuthError = oauthError;
        Approval = new ApprovalResult { Status = "expired" };
    }

    public ApprovalResult Approval { get; }

    /// <summary><c>expired_token</c> (the server's answer) or <c>deadline</c> (the SDK stopped waiting); null for a push approval.</summary>
    public string? OAuthError { get; }
}

/// <summary>
/// A token was refused by a local verifier (<c>AccessTokenVerifier</c>, <c>JitTokenVerifier</c>,
/// <c>VerifyAuthorizationResponseAsync</c>). It is a <see cref="LumoAuthValidationException"/>.
/// <see cref="Reason"/> is a stable code for the check that failed (<see cref="Reasons"/>); <see cref="OAuthError"/> is
/// the error for a <c>WWW-Authenticate</c> answer: <c>invalid_token</c>, <c>invalid_dpop_proof</c> or <c>use_dpop_nonce</c>.
/// </summary>
public class LumoAuthTokenException : LumoAuthValidationException
{
    public LumoAuthTokenException(string message, string reason, string oauthError = "invalid_token", Exception? innerException = null)
        : base(message, innerException)
    {
        Reason = reason;
        OAuthError = oauthError;
    }

    /// <summary>Why the token was refused, one of <see cref="Reasons"/>.</summary>
    public string Reason { get; }

    /// <summary><c>invalid_token</c>, <c>invalid_dpop_proof</c> or <c>use_dpop_nonce</c>.</summary>
    public string OAuthError { get; }

    /// <summary>The stable reason codes.</summary>
    public static class Reasons
    {
        public const string Missing = "TOKEN_MISSING";
        public const string Malformed = "TOKEN_MALFORMED";
        public const string WrongType = "TOKEN_WRONG_TYPE";
        public const string BadAlgorithm = "TOKEN_BAD_ALG";
        public const string UnknownKey = "TOKEN_UNKNOWN_KEY";
        public const string KeysUnavailable = "TOKEN_KEYS_UNAVAILABLE";
        public const string BadSignature = "TOKEN_BAD_SIGNATURE";
        public const string WrongIssuer = "TOKEN_WRONG_ISSUER";
        public const string WrongAudience = "TOKEN_WRONG_AUDIENCE";
        public const string Expired = "TOKEN_EXPIRED";
        public const string NotYetValid = "TOKEN_NOT_YET_VALID";
        public const string MissingClaim = "TOKEN_MISSING_CLAIM";
        public const string TestToken = "TOKEN_TEST_TOKEN";
        public const string NotJit = "TOKEN_NOT_JIT";
        public const string NotForCaller = "TOKEN_NOT_FOR_CALLER";
        public const string NotCovered = "TOKEN_NOT_COVERED";
        public const string WrongState = "TOKEN_WRONG_STATE";
        public const string DpopRequired = "DPOP_REQUIRED";
        public const string DpopNotBound = "DPOP_NOT_BOUND";
        public const string DpopWrongScheme = "DPOP_WRONG_SCHEME";
        public const string DpopInvalid = "DPOP_INVALID";
        public const string DpopKeyMismatch = "DPOP_KEY_MISMATCH";
        public const string DpopReplayed = "DPOP_REPLAYED";
        public const string DpopUseNonce = "DPOP_USE_NONCE";
    }
}

/// <summary>
/// The approval prompt reached no device, so no human can approve it in this call.
/// <para><see cref="Reason"/> says why. <see cref="ReasonEmailFallbackSent"/> means the server
/// answered 202: the user has no enrolled push device (or does not exist; the server gives the same
/// answer on purpose) and got an email notice without an approval link. There is no approval token
/// and nothing to poll. <see cref="ReasonNoEnrolledDevice"/> means the server answered 428: the user
/// has no enrolled device and the email notice could not be sent either.</para>
/// <para>This is never an approval. Tell the user to enrol a device in the LumoAuth push app.</para>
/// </summary>
public class LumoAuthApprovalNotDeliveredException : LumoAuthException
{
    /// <summary>The 202 reason: an email notice went out instead of a push prompt.</summary>
    public const string ReasonEmailFallbackSent = "email_fallback_sent";

    /// <summary>The 428 reason: no enrolled device, and the email notice could not be sent.</summary>
    public const string ReasonNoEnrolledDevice = "no_enrolled_device";

    public LumoAuthApprovalNotDeliveredException(string reason, string message, string? taskId = null, int statusCode = 0, Exception? innerException = null)
        : base(ErrorCodes.ApprovalNotDelivered, message, innerException)
    {
        Reason = reason;
        TaskId = taskId;
        StatusCode = statusCode;
    }

    /// <summary><see cref="ReasonEmailFallbackSent"/> or <see cref="ReasonNoEnrolledDevice"/>.</summary>
    public string Reason { get; }

    /// <summary>The task ID from the server reply, when it sent one.</summary>
    public string? TaskId { get; }

    /// <summary>The HTTP status of the reply (202 or 428), or 0 when unknown.</summary>
    public int StatusCode { get; }
}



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

/// <summary>A human explicitly denied a push approval. <see cref="Approval"/> is the final payload, for audit.</summary>
public class LumoAuthApprovalDeniedException : LumoAuthException
{
    public LumoAuthApprovalDeniedException(ApprovalResult approval) : base(ErrorCodes.ApprovalDenied, "approval was denied", null)
    {
        Approval = approval;
    }

    public ApprovalResult Approval { get; }
}

/// <summary>Nobody answered the push approval before the deadline, or it expired server-side. <see cref="Approval"/> is the last state seen.</summary>
public class LumoAuthApprovalTimeoutException : LumoAuthException
{
    public LumoAuthApprovalTimeoutException(ApprovalResult approval) : base(ErrorCodes.ApprovalTimeout, "approval timed out", null)
    {
        Approval = approval;
    }

    public ApprovalResult Approval { get; }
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

/// <summary>The agent's budget policy blocks the action. <see cref="Budget"/> is the policy that did.</summary>
public class LumoAuthBudgetExceededException : LumoAuthException
{
    public LumoAuthBudgetExceededException(AgentBudget budget) : base(ErrorCodes.BudgetExceeded, "agent budget exceeded", null)
    {
        Budget = budget;
    }

    public AgentBudget Budget { get; }
}

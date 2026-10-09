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

/// <summary>The agent's budget policy blocks the action. <see cref="Budget"/> is the policy that did.</summary>
public class LumoAuthBudgetExceededException : LumoAuthException
{
    public LumoAuthBudgetExceededException(AgentBudget budget) : base(ErrorCodes.BudgetExceeded, "agent budget exceeded", null)
    {
        Budget = budget;
    }

    public AgentBudget Budget { get; }
}

using LumoAuth.Errors;
using LumoAuth.Internal;
using LumoAuth.Models;

namespace LumoAuth.Resources;

/// <summary>
/// Push approvals for agent actions.
/// <para>The headline call is <see cref="RequireAsync"/>: when an agent is about to do something
/// irreversible, it asks first, a push lands on the user's phone with the context, and the call
/// returns once a human decides.</para>
/// </summary>
public sealed class ApprovalsResource
{
    private readonly HttpTransport _http;

    public ApprovalsResource(HttpTransport http)
    {
        _http = http;
    }

    /// <summary>The clock used for polling delays; tests substitute a fake.</summary>
    public TimeProvider TimeProvider { get; set; } = TimeProvider.System;

    /// <summary>
    /// Opens an approval request and returns immediately with the pending approval, whose token
    /// identifies it. A portal test token is refused with 403 <c>test_token_not_accepted</c>. When the
    /// user has no enrolled device, the server emails a plain notification without a sign-in link
    /// and answers 202 with the status <c>email_fallback_sent</c>.
    /// </summary>
    public async Task<ApprovalResult> CreateAsync(ApprovalRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        var result = await _http.CallAsync<ApprovalResult>(Routes.ApprovalsCreate, null, ApiRequest.Json(request.ToBody()), cancellationToken).ConfigureAwait(false);
        if (result is null || string.IsNullOrEmpty(result.Token))
        {
            throw new LumoAuthValidationException("the server did not return an approval_token");
        }
        return result;
    }

    /// <summary>The current state of an approval. Read-only, so safe to expose to a polling frontend.</summary>
    public async Task<ApprovalResult> StatusAsync(string approvalToken, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(approvalToken))
        {
            throw new LumoAuthValidationException("an approval token is required");
        }
        var parameters = new Dictionary<string, string> { ["token"] = approvalToken };
        var result = await _http.CallAsync<ApprovalResult>(Routes.ApprovalsStatus, parameters, null, cancellationToken).ConfigureAwait(false)
                     ?? throw new LumoAuthValidationException("the approval status endpoint returned no body");
        return string.IsNullOrEmpty(result.Token) ? result with { Token = approvalToken } : result;
    }

    /// <summary>
    /// Polls an approval until it leaves pending or the deadline passes, returning the last
    /// observed state. A still-pending result means the wait timed out, not that the request was
    /// denied.
    /// </summary>
    public async Task<ApprovalResult> WaitForAsync(string approvalToken, WaitOptions? options = null, CancellationToken cancellationToken = default)
    {
        var opts = (options ?? WaitOptions.ApprovalDefaults).OrDefaults(WaitOptions.ApprovalDefaults);
        var deadline = TimeProvider.GetUtcNow() + opts.Timeout;
        var last = ApprovalResult.Pending(approvalToken);
        while (TimeProvider.GetUtcNow() < deadline)
        {
            await Task.Delay(opts.PollInterval, TimeProvider, cancellationToken).ConfigureAwait(false);
            last = await StatusAsync(approvalToken, cancellationToken).ConfigureAwait(false);
            if (!last.IsPending)
            {
                return last;
            }
        }
        return last;
    }

    /// <summary>
    /// Opens an approval request and blocks until a human decides. Anything other than approval is
    /// an exception, so the happy path reads as a guard:
    /// <code>
    /// ApprovalResult approval = await lumo.Approvals.RequireAsync(new ApprovalRequest
    /// {
    ///     TaskId = "wire-001", Reason = "Wire $4,500 to vendor INV-7741", OnBehalfOf = "ada@acme.com", Impact = ApprovalImpact.High,
    /// });
    /// // approval.Token authorises the side-effecting call.
    /// </code>
    /// Catch <see cref="LumoAuthApprovalDeniedException"/> and <see cref="LumoAuthApprovalTimeoutException"/>
    /// to tell the outcomes apart; both carry the final payload for audit. To handle a denial
    /// without an exception, call <see cref="CreateAsync"/> and <see cref="WaitForAsync"/> yourself.
    /// </summary>
    public async Task<ApprovalResult> RequireAsync(ApprovalRequest request, WaitOptions? options = null, CancellationToken cancellationToken = default)
    {
        var created = await CreateAsync(request, cancellationToken).ConfigureAwait(false);
        var result = await WaitForAsync(created.Token!, options, cancellationToken).ConfigureAwait(false);
        if (result.IsApproved)
        {
            return result;
        }
        if (result.IsDenied)
        {
            throw new LumoAuthApprovalDeniedException(result);
        }
        // Pending at the deadline, or expired server-side.
        throw new LumoAuthApprovalTimeoutException(result);
    }
}

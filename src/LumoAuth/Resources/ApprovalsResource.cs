using System.Text.Json;
using LumoAuth.Errors;
using LumoAuth.Internal;
using LumoAuth.Models;

namespace LumoAuth.Resources;

/// <summary>
/// Push approvals for agent actions.
/// <para>Put <see cref="RequireAsync"/> in front of an action that cannot be undone. The agent asks first,
/// the user gets a push request with the context, and the call returns only after a person approved.
/// Every other outcome is an exception, so the action does not run.</para>
/// <para><see cref="RequestAndWaitAsync"/> makes the same two requests and returns the outcome as a value.
/// Check <see cref="ApprovalResult.IsApproved"/> on its result before you act.</para>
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
    /// Opens an approval request and returns immediately. Usually the result is pending and its
    /// token identifies the approval; poll it with <see cref="StatusAsync"/> or <see cref="WaitForAsync"/>.
    /// A portal test token is refused with 403 <c>test_token_not_accepted</c>.
    /// <para>When the user has no enrolled push device, the server answers 202 and emails the user
    /// a notice without an approval link. The result then has the status
    /// <see cref="ApprovalResult.StatusEmailFallbackSent"/> and no token, so there is nothing to poll.
    /// The server gives the same answer when the user does not exist. Tell the user to check their
    /// email and enrol a device.</para>
    /// <para>When the email notice cannot be sent either (HTTP 428 <c>no_enrolled_device</c>), the call
    /// throws <see cref="LumoAuthApprovalNotDeliveredException"/> with the reason
    /// <see cref="LumoAuthApprovalNotDeliveredException.ReasonNoEnrolledDevice"/>.</para>
    /// </summary>
    public async Task<ApprovalResult> CreateAsync(ApprovalRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ApprovalResult? result;
        try
        {
            result = await _http.CallAsync<ApprovalResult>(Routes.ApprovalsCreate, null, ApiRequest.Json(request.ToBody()), cancellationToken).ConfigureAwait(false);
        }
        catch (LumoAuthApiException e) when (e.StatusCode == 428)
        {
            throw new LumoAuthApprovalNotDeliveredException(
                LumoAuthApprovalNotDeliveredException.ReasonNoEnrolledDevice,
                e.BodyField("message") ?? "the user has no enrolled push device and the email notice could not be sent",
                e.BodyField("task_id") ?? request.TaskId,
                e.StatusCode,
                e);
        }
        if (result is not null && result.IsEmailFallbackSent)
        {
            return result with { Token = null, TaskId = result.TaskId ?? request.TaskId };
        }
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
    /// Redeems one use of an approved request. Call it right before the action, and run the action only when it
    /// returns. LumoAuth counts the use, and it compares the call digest, the amount and the currency with what the
    /// person approved, when the approval states them.
    /// <code>
    /// ApprovalRedemption use = await agent.Approvals.RedeemAsync(approval.Token!, new ApprovalRedeemRequest { Amount = "50.00", Currency = "USD" });
    /// await RefundAsync();                                   // runs only after the redemption
    /// </code>
    /// <para>The method returns only when LumoAuth answered 200 with <c>redeemed</c> as the JSON boolean <c>true</c>.
    /// Every other answer throws, and the action must not run. The SDK never repeats the call, because a second call
    /// spends a second use.</para>
    /// </summary>
    /// <exception cref="LumoAuthValidationException">The token is empty (no request is sent).</exception>
    /// <exception cref="LumoAuthApiException">
    /// LumoAuth refused. <see cref="LumoAuthException.Code"/> is <c>not_approved</c>, <c>call_mismatch</c>,
    /// <c>amount_mismatch</c>, <c>grant_used</c>, <c>grant_not_active</c>, <c>limit_exceeded</c>
    /// (<see cref="LumoAuthRateLimitException"/>), <c>call_required</c> or <c>amount_required</c>.
    /// </exception>
    /// <exception cref="LumoAuthApprovalDeniedException">A 2xx answer did not confirm the redemption.</exception>
    public async Task<ApprovalRedemption> RedeemAsync(string approvalToken, ApprovalRedeemRequest? request = null, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(approvalToken))
        {
            throw new LumoAuthValidationException("an approval token is required");
        }
        var route = _http.Resolve(Routes.ApprovalsRedeem, new Dictionary<string, string> { ["token"] = approvalToken });
        var body = (request ?? new ApprovalRedeemRequest()).ToBody();
        var answer = await RedeemCall.SendAsync(_http, route, ApiRequest.Json(body), cancellationToken).ConfigureAwait(false);
        return new ApprovalRedemption
        {
            Use = RedeemCall.Whole(answer, "use"),
            MaxUses = RedeemCall.Whole(answer, "max_uses"),
            UsesRemaining = RedeemCall.Whole(answer, "uses_remaining"),
            ExpiresAt = RedeemCall.Time(answer, "expires_at"),
            AuthorizationDetails = RedeemCall.Object(answer, "authorization_details"),
            CallSha256 = RedeemCall.Text(answer, "call_sha256"),
            Amount = RedeemCall.Text(answer, "amount"),
            Currency = RedeemCall.Text(answer, "currency"),
            TaskId = RedeemCall.Text(answer, "task_id"),
            AgentId = RedeemCall.Text(answer, "agent_id"),
            Raw = answer,
        };
    }

    /// <summary>
    /// Polls an approval until it leaves pending or the deadline passes, returning the last
    /// observed state. A still-pending result means the wait timed out, not that the request was
    /// denied.
    /// </summary>
    public async Task<ApprovalResult> WaitForAsync(string approvalToken, WaitOptions? options = null, CancellationToken cancellationToken = default)
    {
        TraceContext.BeginCall(); // every poll carries one trace ID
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
    /// Opens an approval request and waits for a person to answer. The call returns only when the last status
    /// that it read is exactly <c>approved</c>. Every other outcome is an exception, so code after the call
    /// runs only after an approval:
    /// <code>
    /// ApprovalResult approval = await lumo.Approvals.RequireAsync(new ApprovalRequest
    /// {
    ///     TaskId = "wire-001", Reason = "Wire $4,500 to vendor INV-7741", OnBehalfOf = "ada@acme.com", Impact = ApprovalImpact.High,
    /// });
    /// await SendWireAsync(approval.Token);   // runs only after the approval
    /// </code>
    /// The result of this call is always approved: there is no status to check.
    /// <para>After the approval the call redeems one use (<see cref="RedeemAsync"/>) and returns only when LumoAuth
    /// counted it. <see cref="ApprovalResult.Redemption"/> holds the use. With <see cref="ApprovalRequest.Call"/> the
    /// approval and the redemption are bound to that one call. When the redemption is refused, the call throws as
    /// <see cref="RedeemAsync"/> does. <c>new WaitOptions { Redeem = false }</c> switches the redemption off.</para>
    /// </summary>
    /// <exception cref="LumoAuthApprovalDeniedException">The person denied the request. The same class is thrown for a
    /// cancelled request, for a status that this SDK version does not know and for an answer without a status;
    /// the message names the status then. <c>Approval</c> holds the last answer.</exception>
    /// <exception cref="LumoAuthApprovalTimeoutException">The request expired, or the wait of <paramref name="options"/>
    /// ended while the request was still pending. <c>Approval.Status</c> tells the two apart.</exception>
    /// <exception cref="LumoAuthApprovalNotDeliveredException">The request reached no device: reason
    /// <c>email_fallback_sent</c> (HTTP 202, an email notice went out) or <c>no_enrolled_device</c> (HTTP 428).
    /// The call does not poll then.</exception>
    /// <exception cref="LumoAuthValidationException">An argument is missing, or the create answer has no approval token.</exception>
    /// <exception cref="LumoAuthApiException">LumoAuth refused the create call or a status call.</exception>
    /// <exception cref="LumoAuthNetworkException">LumoAuth could not be reached.</exception>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> was cancelled. The call never returns a result then.</exception>
    public async Task<ApprovalResult> RequireAsync(ApprovalRequest request, WaitOptions? options = null, CancellationToken cancellationToken = default)
    {
        TraceContext.BeginCall(); // the create request, every poll and the redemption carry one trace ID
        var result = await CreateAndWaitAsync(request, options, cancellationToken).ConfigureAwait(false);
        cancellationToken.ThrowIfCancellationRequested();
        switch (result.Status)
        {
            case ApprovalResult.StatusApproved:
                if (options is { Redeem: false })
                {
                    return result;
                }
                // One request, never repeated. When LumoAuth does not count the use, the call throws and the action does not run.
                var redemption = await RedeemAsync(result.Token!, request.RedemptionOfOneUse(), cancellationToken).ConfigureAwait(false);
                return result with
                {
                    Redemption = redemption,
                    // The status answer of an approved request does not always repeat the facts. The redemption does.
                    AuthorizationDetails = result.AuthorizationDetails ?? redemption.AuthorizationDetails,
                    MaxUses = redemption.MaxUses ?? result.MaxUses,
                    UsesRemaining = redemption.UsesRemaining ?? result.UsesRemaining,
                };
            case ApprovalResult.StatusDenied:
                throw new LumoAuthApprovalDeniedException(result);
            case ApprovalResult.StatusExpired:
            case ApprovalResult.StatusPending:
                // Expired at LumoAuth, or still pending when the wait of the caller ended.
                throw new LumoAuthApprovalTimeoutException(result);
            case null:
                throw new LumoAuthApprovalDeniedException(result, "the approval answer has no status, so it is not an approval");
            default:
                throw new LumoAuthApprovalDeniedException(result, $"the approval has the status \"{Shorten(result.Status)}\", which is not an approval");
        }
    }

    /// <summary>
    /// Opens an approval request, waits for a person to answer and returns the outcome as a value. Use it when
    /// your code handles a denial itself. The result can be approved, denied, expired, or still pending when the
    /// wait of <paramref name="options"/> ended, so check it before you act:
    /// <code>
    /// ApprovalResult outcome = await lumo.Approvals.RequestAndWaitAsync(request);
    /// if (!outcome.IsApproved) { return; }   // denied, expired or still pending
    /// </code>
    /// <see cref="ApprovalResult.IsApproved"/> is true only for the exact status <c>approved</c>. To stop on every
    /// outcome but an approval, call <see cref="RequireAsync"/>.
    /// </summary>
    /// <exception cref="LumoAuthValidationException">An argument is missing, the create answer has no approval token,
    /// or the status is one that this SDK version does not know (or is missing). The call does not return a value
    /// that the caller would have to interpret.</exception>
    /// <exception cref="LumoAuthApprovalNotDeliveredException">The request reached no device. The call does not poll then.</exception>
    /// <exception cref="LumoAuthApiException">LumoAuth refused the create call or a status call.</exception>
    /// <exception cref="LumoAuthNetworkException">LumoAuth could not be reached.</exception>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> was cancelled.</exception>
    public async Task<ApprovalResult> RequestAndWaitAsync(ApprovalRequest request, WaitOptions? options = null, CancellationToken cancellationToken = default)
    {
        var result = await CreateAndWaitAsync(request, options, cancellationToken).ConfigureAwait(false);
        cancellationToken.ThrowIfCancellationRequested();
        return result.Status switch
        {
            ApprovalResult.StatusApproved or ApprovalResult.StatusDenied or ApprovalResult.StatusExpired or ApprovalResult.StatusPending => result,
            null => throw new LumoAuthValidationException("the approval answer has no status"),
            _ => throw new LumoAuthValidationException($"the approval has the status \"{Shorten(result.Status)}\", which this SDK version does not know"),
        };
    }

    private async Task<ApprovalResult> CreateAndWaitAsync(ApprovalRequest request, WaitOptions? options, CancellationToken cancellationToken)
    {
        TraceContext.BeginCall(); // the create request and every poll carry one trace ID
        var created = await CreateAsync(request, cancellationToken).ConfigureAwait(false);
        if (created.IsEmailFallbackSent || string.IsNullOrEmpty(created.Token))
        {
            throw new LumoAuthApprovalNotDeliveredException(
                LumoAuthApprovalNotDeliveredException.ReasonEmailFallbackSent,
                created.Message ?? "the user has no enrolled push device; an email notice was sent instead",
                created.TaskId,
                202);
        }
        options?.OnCreated?.Invoke(created);
        var defaults = WaitOptions.ApprovalDefaultsFor(request.ExpiresIn);
        return await WaitForAsync(created.Token!, options?.OrDefaults(defaults) ?? defaults, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>A status of the server for an error message: printable characters only, at most 40.</summary>
    private static string Shorten(string status)
    {
        var clean = new string(status.Where(c => c is >= ' ' and <= '~' and not '"').Take(40).ToArray());
        return status.Length > 40 ? clean + "…" : clean;
    }
}

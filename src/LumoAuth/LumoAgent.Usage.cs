using LumoAuth.Errors;
using LumoAuth.Models;

namespace LumoAuth;

public sealed partial class LumoAgent : IAsyncDisposable
{
    private readonly object _usageLock = new();
    private readonly SemaphoreSlim _usageGate = new(1, 1);
    private long _pendingTokens;
    private double _pendingCostUsd;
    private DateTimeOffset? _firstPendingAt;
    private DateTimeOffset? _noReportBefore;
    private Task _usageReport = Task.CompletedTask;

    /// <summary>The clock of usage tracking. Tests substitute a fake.</summary>
    internal TimeProvider UsageClock { get; set; } = TimeProvider.System;

    /// <summary>The automatic report that is running or ran last. For tests.</summary>
    internal Task UsageReportInFlight
    {
        get
        {
            lock (_usageLock)
            {
                return _usageReport;
            }
        }
    }

    /// <summary>
    /// Whether usage tracking is on: <see cref="LumoAgentOptions.ReportUsage"/>, else <c>LUMOAUTH_REPORT_USAGE</c> with
    /// the value <c>1</c> or <c>true</c>. It is off by default: the SDK then reports nothing about model usage unless
    /// you call <see cref="ReportUsageAsync"/> yourself.
    /// </summary>
    public bool ReportsUsage { get; }

    /// <summary>The tokens that were tracked and not reported yet.</summary>
    public long PendingUsageTokens
    {
        get
        {
            lock (_usageLock)
            {
                return _pendingTokens;
            }
        }
    }

    /// <summary>
    /// Adds the usage of one model call to a pending total. The SDK reports the total to LumoAuth with later calls:
    /// when 60 seconds have passed since the first usage that is still pending, when the pending tokens reach 100000,
    /// when you call <see cref="FlushUsageAsync"/>, and when the agent is disposed. The method returns at once and
    /// never throws for a failed report. With usage tracking off it keeps no total and makes no request.
    /// <code>
    /// agent.TrackUsage(response.Usage.TotalTokens, costUsd: 0.0042);
    /// </code>
    /// </summary>
    /// <exception cref="LumoAuthValidationException">The count or the cost is negative (also with usage tracking off).</exception>
    public void TrackUsage(long tokens, double costUsd = 0)
    {
        if (tokens < 0)
        {
            throw new LumoAuthValidationException("tokens must not be negative");
        }
        if (costUsd < 0 || !double.IsFinite(costUsd))
        {
            throw new LumoAuthValidationException("costUsd must be a number that is not negative");
        }
        if (!ReportsUsage || (tokens == 0 && costUsd == 0))
        {
            return;
        }
        lock (_usageLock)
        {
            var now = UsageClock.GetUtcNow();
            _pendingTokens = tokens > long.MaxValue - _pendingTokens ? long.MaxValue : _pendingTokens + tokens;
            _pendingCostUsd += costUsd;
            _firstPendingAt ??= now;
            var due = now - _firstPendingAt.Value >= UsageTracker.ReportAfter || _pendingTokens >= UsageTracker.ReportAtTokens;
            if (due && (_noReportBefore is null || now >= _noReportBefore) && _usageReport.IsCompleted)
            {
                // In the background: usage reporting never stops the agent's work.
                _usageReport = Task.Run(() => ReportPendingAsync(quietly: true, CancellationToken.None));
            }
        }
    }

    /// <summary>
    /// <see cref="TrackUsage(long, double)"/> for the answer of a model call: the SDK reads the token count from the
    /// usage members of the answer (<see cref="UsageTracker.TokensFrom"/>). An answer of another form counts as 0
    /// tokens. The SDK reads numbers only, never the text of a prompt or of an answer, and it keeps no reference to
    /// the answer.
    /// </summary>
    public void TrackUsage(object? modelAnswer, double costUsd = 0)
        => TrackUsage(
            modelAnswer is sbyte or byte or short or ushort or int or uint or long
                ? Convert.ToInt64(modelAnswer, System.Globalization.CultureInfo.InvariantCulture) // a count such as an int? of a model library
                : UsageTracker.TokensFrom(modelAnswer),
            costUsd);

    /// <summary>
    /// Reports the pending total now and returns LumoAuth's answer. Returns null when nothing is pending or usage
    /// tracking is off. Unlike <see cref="TrackUsage(long, double)"/> it throws when the report fails: the total is
    /// then kept for the next report, except after a 400 answer, which would be refused again. Call it before the
    /// process ends.
    /// </summary>
    public Task<UsageReportResult?> FlushUsageAsync(CancellationToken cancellationToken = default)
        => ReportsUsage ? ReportPendingAsync(quietly: false, cancellationToken) : Task.FromResult<UsageReportResult?>(null);

    private async Task<UsageReportResult?> ReportPendingAsync(bool quietly, CancellationToken cancellationToken)
    {
        if (quietly)
        {
            if (!await _usageGate.WaitAsync(0, CancellationToken.None).ConfigureAwait(false))
            {
                return null; // another report is on its way
            }
        }
        else
        {
            await _usageGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
        try
        {
            long tokens;
            double cost;
            lock (_usageLock)
            {
                tokens = _pendingTokens;
                cost = _pendingCostUsd;
            }
            if (tokens == 0 && cost == 0)
            {
                return null;
            }
            try
            {
                var result = await ReportUsageAsync(tokens, cost, cancellationToken).ConfigureAwait(false);
                Settle(tokens, cost);
                return result;
            }
            catch (LumoAuthApiException e) when (e.StatusCode == 400)
            {
                // The same total would be refused again.
                Settle(tokens, cost);
                if (!quietly)
                {
                    throw;
                }
            }
            catch (Exception e) when (quietly || e is LumoAuthException or HttpRequestException or OperationCanceledException or ObjectDisposedException)
            {
                // The total is kept and goes out with the next report.
                lock (_usageLock)
                {
                    _noReportBefore = UsageClock.GetUtcNow() + UsageTracker.ReportAfter;
                }
                if (!quietly)
                {
                    throw;
                }
            }
            return null;
        }
        finally
        {
            _usageGate.Release();
        }
    }

    /// <summary>Takes a reported (or refused) total out of the pending total.</summary>
    private void Settle(long tokens, double cost)
    {
        lock (_usageLock)
        {
            _pendingTokens = Math.Max(0, _pendingTokens - tokens);
            _pendingCostUsd = Math.Max(0, _pendingCostUsd - cost);
            if (_pendingTokens == 0 && _pendingCostUsd < 1e-12)
            {
                _pendingCostUsd = 0;
                _firstPendingAt = null;
            }
            else
            {
                _firstPendingAt = UsageClock.GetUtcNow();
            }
            _noReportBefore = null;
        }
    }

    /// <summary>Reports the pending usage, when usage tracking is on, and then releases the agent. A failed report is dropped.</summary>
    public async ValueTask DisposeAsync()
    {
        if (ReportsUsage && PendingUsageTokens + (_pendingCostUsd > 0 ? 1 : 0) > 0)
        {
            await ReportPendingAsync(quietly: true, CancellationToken.None).ConfigureAwait(false);
        }
        DisposeCore();
    }
}

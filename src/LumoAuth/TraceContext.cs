using System.Diagnostics;
using System.Security.Cryptography;

namespace LumoAuth;

/// <summary>
/// W3C Trace Context for the requests of the SDK. Every request to LumoAuth carries a <c>traceparent</c> header with no
/// code from you, so LumoAuth's audit entries carry the trace ID of the work that caused them.
/// <para>The value of a request comes from the first of these sources that gives a valid value: the
/// <c>Traceparent</c> option of the call, the <c>TraceparentProvider</c> of the client,
/// <see cref="Activity.Current"/>, and otherwise a new trace that the SDK starts. An invalid value is ignored and
/// never sent. All requests of one SDK call carry one trace ID.</para>
/// <code>
/// using (TraceContext.Begin(TraceContext.NewTraceparent()))   // one trace for several SDK calls
/// {
///     await agent.AskAsync("invoice:refund", new { id = "INV-1001" });
///     await agent.Approvals.RequireAsync(request);
/// }
/// </code>
/// </summary>
public static class TraceContext
{
    /// <summary>The name of the header.</summary>
    public const string HeaderName = "traceparent";

    private static readonly AsyncLocal<CallTrace?> Call = new();

    /// <summary>The trace of one SDK call: every request of the call carries this trace ID.</summary>
    private sealed class CallTrace
    {
        public string? TraceId;
        public string Flags = "00";
    }

    /// <summary>
    /// A new <c>traceparent</c> value: version <c>00</c>, a random trace ID, a random parent ID and the flags <c>00</c>.
    /// Nothing records the span, so the value does not say that it is sampled.
    /// </summary>
    public static string NewTraceparent() => $"00-{RandomHex(16)}-{RandomHex(8)}-00";

    /// <summary>
    /// The trace ID of a <c>traceparent</c> value, or null when the value is not valid. A value is valid when, after
    /// trimming and lower-casing, it has the form <c>&lt;2 hex&gt;-&lt;32 hex&gt;-&lt;16 hex&gt;-&lt;2 hex&gt;</c>, its version is not
    /// <c>ff</c>, and neither ID is all zeros.
    /// </summary>
    public static string? TraceIdOf(string? traceparent) => Normalize(traceparent)?.Substring(3, 32);

    /// <summary>Whether a <c>traceparent</c> value is valid.</summary>
    public static bool IsValid(string? traceparent) => Normalize(traceparent) is not null;

    /// <summary>
    /// Gives every SDK request inside the returned scope one trace ID, until the scope is disposed. With a valid
    /// <paramref name="traceparent"/> it is that trace; otherwise it is the trace of the first request in the scope.
    /// A <c>Traceparent</c> option and a <c>TraceparentProvider</c> still have priority for their requests.
    /// </summary>
    public static IDisposable Begin(string? traceparent = null)
    {
        var previous = Call.Value;
        var trace = new CallTrace();
        if (Normalize(traceparent) is { } value)
        {
            trace.TraceId = value.Substring(3, 32);
            trace.Flags = value[53..];
        }
        Call.Value = trace;
        return new Scope(previous);
    }

    /// <summary>
    /// Starts the trace of one SDK call when none is open: the requests of the call then share a trace ID. In an async
    /// method the trace ends with the method, because the method's context does not flow back to its caller.
    /// </summary>
    internal static void BeginCall()
    {
        Call.Value ??= new CallTrace();
    }

    /// <summary>A trace that an object keeps for several SDK calls, such as one JIT task.</summary>
    internal static object NewCall() => new CallTrace();

    /// <summary>Makes a kept trace the trace of the current async method, unless a trace is already open.</summary>
    internal static void BeginCall(object kept)
    {
        Call.Value ??= (CallTrace)kept;
    }

    /// <summary>The value to send with one request. <paramref name="explicitValue"/> is the header that the call already carries.</summary>
    internal static string ForRequest(string? explicitValue, Func<string?>? provider)
    {
        var call = Call.Value;
        if (Normalize(explicitValue) is { } given)
        {
            return Remember(call, given);
        }
        if (provider is not null && Normalize(provider()) is { } provided)
        {
            return Remember(call, provided);
        }
        var activity = Activity.Current;
        if (call?.TraceId is { } traceId)
        {
            // The parent is the current span when it belongs to this trace, and a new ID otherwise.
            var parent = FromActivity(activity) is { } current && current.Substring(3, 32) == traceId ? current.Substring(36, 16) : RandomHex(8);
            return $"00-{traceId}-{parent}-{call.Flags}";
        }
        return Remember(call, FromActivity(activity) ?? NewTraceparent());
    }

    /// <summary>
    /// Puts the header on a request that another component sends to LumoAuth. A valid header that the request already
    /// carries is kept; a header that is not valid is replaced.
    /// </summary>
    internal static void Apply(HttpRequestMessage request, Func<string?>? provider = null)
    {
        var existing = request.Headers.TryGetValues(HeaderName, out var values) ? values.FirstOrDefault() : null;
        request.Headers.Remove(HeaderName);
        request.Headers.TryAddWithoutValidation(HeaderName, ForRequest(existing, provider));
    }

    private static string Remember(CallTrace? call, string value)
    {
        if (call is not null && call.TraceId is null)
        {
            call.TraceId = value.Substring(3, 32);
            call.Flags = value[53..];
        }
        return value;
    }

    /// <summary>
    /// The value for a span of the platform: version <c>00</c>, the span's trace ID, its span ID as the parent ID, and
    /// the flags <c>01</c> when the span is recorded. Null when there is no span, or its IDs are not in the W3C form.
    /// </summary>
    internal static string? FromActivity(Activity? activity)
    {
        if (activity is null || activity.IdFormat != ActivityIdFormat.W3C)
        {
            return null;
        }
        return FromSpan(activity.TraceId.ToHexString(), activity.SpanId.ToHexString(), activity.Recorded);
    }

    internal static string? FromSpan(string traceId, string spanId, bool sampled)
        => Normalize($"00-{traceId}-{spanId}-{(sampled ? "01" : "00")}");

    /// <summary>The value as it is sent (trimmed, lower case), or null when it is not valid.</summary>
    internal static string? Normalize(string? traceparent)
    {
        if (traceparent is null)
        {
            return null;
        }
        var value = traceparent.Trim().ToLowerInvariant();
        if (value.Length != 55 || value[2] != '-' || value[35] != '-' || value[52] != '-')
        {
            return null;
        }
        for (var i = 0; i < value.Length; i++)
        {
            if (i is 2 or 35 or 52)
            {
                continue;
            }
            if (value[i] is not ((>= '0' and <= '9') or (>= 'a' and <= 'f')))
            {
                return null;
            }
        }
        if (value.StartsWith("ff", StringComparison.Ordinal) || AllZero(value.AsSpan(3, 32)) || AllZero(value.AsSpan(36, 16)))
        {
            return null;
        }
        return value;
    }

    private static bool AllZero(ReadOnlySpan<char> hex)
    {
        foreach (var c in hex)
        {
            if (c != '0')
            {
                return false;
            }
        }
        return true;
    }

    private static string RandomHex(int bytes)
    {
        while (true)
        {
            var hex = Convert.ToHexString(RandomNumberGenerator.GetBytes(bytes)).ToLowerInvariant();
            if (!AllZero(hex))
            {
                return hex;
            }
        }
    }

    private sealed class Scope : IDisposable
    {
        private readonly CallTrace? _previous;
        private bool _disposed;

        public Scope(CallTrace? previous) => _previous = previous;

        public void Dispose()
        {
            if (!_disposed)
            {
                _disposed = true;
                Call.Value = _previous;
            }
        }
    }
}

using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using LumoAuth.Errors;

namespace LumoAuth.Models;

/// <summary>How a tool call was decided.</summary>
public enum ToolCallDecision
{
    /// <summary>A policy allowed the call.</summary>
    Allowed,

    /// <summary>A person approved the call.</summary>
    Approved,

    /// <summary>A person denied the call. It did not run.</summary>
    Denied,

    /// <summary>A policy refused the call. It did not run.</summary>
    Refused,

    /// <summary>The approval request expired. The call did not run.</summary>
    Expired,

    /// <summary>The agent's own guard blocked the call. It did not run.</summary>
    Blocked,
}

/// <summary>How a tool call ended.</summary>
public enum ToolCallOutcome
{
    Succeeded,
    Failed,

    /// <summary>The call did not run.</summary>
    NotRun,
}

/// <summary>
/// A receipt for one tool call: which tool the agent called, how the call was decided and how it ended. LumoAuth
/// writes one audit entry for each receipt and marks it as reported by the agent.
/// <para>A receipt never holds the arguments or the result of a call. It has no member for them: only the SHA-256
/// digest of the arguments, which <see cref="ForCall"/> computes on your machine.</para>
/// <code>
/// await agent.ReportToolCallsAsync([
///     ToolCallReceipt.ForCall("github__create_issue", ToolCallDecision.Approved, arguments) with { Outcome = ToolCallOutcome.Succeeded, DurationMs = 840 },
///     new ToolCallReceipt { Tool = "shell__exec", Decision = ToolCallDecision.Blocked },
/// ]);
/// </code>
/// </summary>
public sealed partial record ToolCallReceipt
{
    /// <summary>The largest number of receipts in one request. A longer list is sent in several requests.</summary>
    public const int MaxPerRequest = 50;

    /// <summary>The tool's name, at most 200 characters. Required.</summary>
    public required string Tool { get; init; }

    /// <summary>How the call was decided. Required.</summary>
    public required ToolCallDecision Decision { get; init; }

    /// <summary>The MCP server or the tool group that the tool belongs to.</summary>
    public string? ServerId { get; init; }

    /// <summary>
    /// How the call ended. After a decision of denied, refused, expired or blocked the call did not run: the SDK sends
    /// <see cref="ToolCallOutcome.NotRun"/> when this is null, and refuses another value.
    /// </summary>
    public ToolCallOutcome? Outcome { get; init; }

    /// <summary>How long the call took, in whole milliseconds: 0 to 86400000.</summary>
    public long? DurationMs { get; init; }

    /// <summary>The digest of the call's arguments: 64 lower-case hex characters. See <see cref="ArgumentsSha256(object?)"/>.</summary>
    public string? ArgumentsSha256Digest { get; init; }

    /// <summary>The <c>AuditId</c> of the Ask answer that decided the call: 16 lower-case hex characters.</summary>
    public string? AuditId { get; init; }

    /// <summary>When the call happened. Default: the time at which this receipt was created.</summary>
    public DateTimeOffset OccurredAt { get; init; } = DateTimeOffset.UtcNow;

    /// <summary>A short code for a failed call: 1 to 64 letters, digits, <c>_</c>, <c>.</c>, <c>:</c> or <c>-</c>. Never an error message.</summary>
    public string? ErrorCode { get; init; }

    /// <summary>The action ID of the LumoAuth decision that the call ran under: <c>act_</c> and 24 lower-case hex characters.</summary>
    public string? ActionId { get; init; }

    /// <summary>The task that the call belongs to: 1 to 100 letters, digits, <c>_</c>, <c>.</c>, <c>:</c> or <c>-</c>.</summary>
    public string? TaskId { get; init; }

    /// <summary>The W3C <c>traceparent</c> of this one call, for a report that is sent later or in a batch.</summary>
    public string? Traceparent { get; init; }

    /// <summary>
    /// A receipt for a call with these arguments. Only the digest of the arguments is kept: the arguments themselves
    /// are not stored in the receipt and are never sent.
    /// </summary>
    public static ToolCallReceipt ForCall(string tool, ToolCallDecision decision, object? arguments = null)
        => new() { Tool = tool, Decision = decision, ArgumentsSha256Digest = ArgumentsSha256(arguments) };

    /// <summary>
    /// The lower-case hex SHA-256 digest of the canonical JSON of a tool call's arguments. Every LumoAuth SDK gives the
    /// same digest for the same arguments, so two calls can be matched in the audit log without their content.
    /// <para>The canonical JSON has the keys of every object sorted, no white space, and strings and numbers as
    /// JavaScript's <c>JSON.stringify</c> writes them. Null arguments count as the empty object. Arguments that have
    /// no JSON form give the digest of the text <c>"[unserializable]"</c>.</para>
    /// </summary>
    public static string ArgumentsSha256(object? arguments)
        => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(CanonicalJson(arguments)))).ToLowerInvariant();

    /// <summary>The canonical JSON text that <see cref="ArgumentsSha256(object?)"/> hashes.</summary>
    public static string CanonicalJson(object? arguments)
    {
        const string unserializable = "\"[unserializable]\"";
        if (arguments is null)
        {
            return "{}";
        }
        try
        {
            var element = arguments is JsonElement given ? given : JsonSerializer.SerializeToElement(arguments, arguments.GetType());
            if (element.ValueKind is JsonValueKind.Null or JsonValueKind.Undefined)
            {
                return "{}";
            }
            // The same routine as CallDigest. A receipt is still sent for text with half of a surrogate pair.
            return Internal.CanonicalJson.Of(element, strict: false);
        }
        catch (Exception e) when (e is JsonException or NotSupportedException or InvalidOperationException or ArgumentException or FormatException or OverflowException)
        {
            return unserializable;
        }
    }

    /// <summary>A number as ECMAScript writes it. The one routine is <see cref="Internal.CanonicalJson.EcmaNumber"/>.</summary>
    internal static string EcmaNumber(double value) => Internal.CanonicalJson.EcmaNumber(value);

    [GeneratedRegex(@"^[0-9a-f]{64}\z")]
    private static partial Regex DigestPattern();

    [GeneratedRegex(@"^[0-9a-f]{16}\z")]
    private static partial Regex AuditIdPattern();

    [GeneratedRegex(@"^act_[0-9a-f]{24}\z")]
    private static partial Regex ActionIdPattern();

    [GeneratedRegex(@"^[A-Za-z0-9_.:-]{1,64}\z")]
    private static partial Regex ErrorCodePattern();

    [GeneratedRegex(@"^[A-Za-z0-9_.:-]{1,100}\z")]
    private static partial Regex TaskIdPattern();

    private bool DidNotRun => Decision is ToolCallDecision.Denied or ToolCallDecision.Refused or ToolCallDecision.Expired or ToolCallDecision.Blocked;

    /// <summary>The receipt as it is sent. Members without a value are left out.</summary>
    /// <exception cref="LumoAuthValidationException">A member breaks a rule. The message names the member and never its value.</exception>
    public Dictionary<string, object?> ToBody()
    {
        if (string.IsNullOrWhiteSpace(Tool))
        {
            throw new LumoAuthValidationException("a tool-call receipt needs the tool's name");
        }
        if (Tool.Length > 200 && Tool.EnumerateRunes().Count() > 200)
        {
            throw new LumoAuthValidationException("the tool name of a receipt has at most 200 characters");
        }
        if (!Enum.IsDefined(Decision))
        {
            throw new LumoAuthValidationException("the decision of a receipt is one of allowed, approved, denied, refused, expired and blocked");
        }
        if (Outcome is { } given && !Enum.IsDefined(given))
        {
            throw new LumoAuthValidationException("the outcome of a receipt is one of succeeded, failed and not_run");
        }
        if (DidNotRun && Outcome is ToolCallOutcome.Succeeded or ToolCallOutcome.Failed)
        {
            throw new LumoAuthValidationException($"a call with the decision {Name(Decision)} did not run, so its outcome cannot be succeeded or failed");
        }
        if (DurationMs is < 0 or > 86_400_000)
        {
            throw new LumoAuthValidationException("DurationMs is a number of milliseconds from 0 to 86400000");
        }
        Check(ArgumentsSha256Digest, DigestPattern(), "ArgumentsSha256Digest is 64 lower-case hex characters: compute it with ToolCallReceipt.ArgumentsSha256(arguments)");
        Check(AuditId, AuditIdPattern(), "AuditId is the 16 lower-case hex characters of an Ask answer's AuditId");
        Check(ActionId, ActionIdPattern(), "ActionId is \"act_\" and 24 lower-case hex characters");
        Check(ErrorCode, ErrorCodePattern(), "ErrorCode is a short code of 1 to 64 letters, digits, \"_\", \".\", \":\" or \"-\", never an error message");
        Check(TaskId, TaskIdPattern(), "TaskId has 1 to 100 letters, digits, \"_\", \".\", \":\" or \"-\"");
        string? traceparent = null;
        if (Traceparent is not null && (traceparent = TraceContext.Normalize(Traceparent)) is null)
        {
            throw new LumoAuthValidationException("Traceparent of a receipt is not a valid W3C traceparent value");
        }
        var utc = OccurredAt.UtcDateTime;
        var body = new Dictionary<string, object?>(StringComparer.Ordinal) { ["tool"] = Tool };
        Put(body, "server_id", ServerId);
        body["decision"] = Name(Decision);
        var outcome = Outcome ?? (DidNotRun ? ToolCallOutcome.NotRun : null);
        if (outcome is { } ended)
        {
            body["outcome"] = ended switch { ToolCallOutcome.Succeeded => "succeeded", ToolCallOutcome.Failed => "failed", _ => "not_run" };
        }
        if (DurationMs is { } duration)
        {
            body["duration_ms"] = duration;
        }
        Put(body, "arguments_sha256", ArgumentsSha256Digest);
        Put(body, "audit_id", AuditId);
        body["occurred_at"] = utc.ToString(utc.Ticks % TimeSpan.TicksPerSecond == 0 ? "yyyy-MM-dd'T'HH:mm:ss'Z'" : "yyyy-MM-dd'T'HH:mm:ss.fff'Z'", CultureInfo.InvariantCulture);
        Put(body, "error_code", ErrorCode);
        Put(body, "action_id", ActionId);
        Put(body, "task_id", TaskId);
        Put(body, "traceparent", traceparent);
        return body;
    }

    private static string Name(ToolCallDecision decision) => decision.ToString().ToLowerInvariant();

    private static void Check(string? value, Regex pattern, string rule)
    {
        if (value is not null && !pattern.IsMatch(value))
        {
            throw new LumoAuthValidationException(rule);
        }
    }

    private static void Put(Dictionary<string, object?> body, string name, string? value)
    {
        if (!string.IsNullOrEmpty(value))
        {
            body[name] = value;
        }
    }
}

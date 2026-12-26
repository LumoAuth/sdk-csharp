using System.Text;
using System.Text.Json;

namespace LumoAuth.Models;

/// <summary>
/// An agent's request to a named user for authorization of one action, while the user is somewhere else
/// (<c>LumoAgent.RequireUserAuthorizationAsync</c>).
/// <code>
/// new UserAuthorizationRequest
/// {
///     LoginHint = "ada@acme.com",
///     AuthorizationDetails = new { type = "email_access", actions = new[] { "send" }, identifier = "board@acme.com" },
///     BindingMessage = "Send Q3 report to board list",
/// }
/// </code>
/// </summary>
public sealed record UserAuthorizationRequest
{
    /// <summary>The user, by email address or user name. Give this or <see cref="IdTokenHint"/>, never both.</summary>
    public string? LoginHint { get; init; }

    /// <summary>The user, by an ID token that LumoAuth issued for them. Give this or <see cref="LoginHint"/>.</summary>
    public string? IdTokenHint { get; init; }

    /// <summary>
    /// What the agent asks for: one object with a <c>type</c> (RFC 9396), as an anonymous object, a dictionary or a
    /// <see cref="JsonElement"/>. A list with exactly one object is also accepted. Required.
    /// </summary>
    public object? AuthorizationDetails { get; init; }

    /// <summary>A short text that the user sees with the request, at most 255 characters.</summary>
    public string? BindingMessage { get; init; }

    /// <summary>How long the user has to answer, in seconds.</summary>
    public int? RequestedExpiry { get; init; }

    /// <summary>How long the issued token should live, in seconds.</summary>
    public int? RequestedTtl { get; init; }

    // An ID token names a person and can be replayed as a hint: a debug form shows only that it is there.
    private bool PrintMembers(StringBuilder builder)
    {
        builder.Append("LoginHint = ").Append(LoginHint).Append(", IdTokenHint = ").Append(ModelHelpers.Presence(IdTokenHint))
            .Append(", AuthorizationDetails = ").Append(AuthorizationDetails).Append(", BindingMessage = ").Append(BindingMessage)
            .Append(", RequestedExpiry = ").Append(RequestedExpiry).Append(", RequestedTtl = ").Append(RequestedTtl);
        return true;
    }
}

/// <summary>A started user authorization: the ID to poll with, and how often and how long to poll.</summary>
public sealed record UserAuthorizationStart
{
    /// <summary>The ID of the request. It works for one token.</summary>
    public required string AuthReqId { get; init; }

    /// <summary>The seconds after which the request expires. 300 when LumoAuth names none.</summary>
    public int ExpiresIn { get; init; } = 300;

    /// <summary>The seconds to wait between two polls. 5 when LumoAuth names none.</summary>
    public int Interval { get; init; } = 5;

    /// <summary>LumoAuth's full answer.</summary>
    public JsonElement Raw { get; init; }

    private bool PrintMembers(System.Text.StringBuilder builder) => ModelHelpers.PrintWithoutJson(this, builder, nameof(AuthReqId));
}

/// <summary>The token that LumoAuth issued after the user approved. It is short-lived, and there is no refresh token.</summary>
public sealed record UserAuthorizationToken
{
    public required string AccessToken { get; init; }

    public string TokenType { get; init; } = "Bearer";

    /// <summary>The token's lifetime in seconds, or 0 when LumoAuth named none.</summary>
    public int ExpiresIn { get; init; }

    /// <summary>The approved list of authorization details: what the token is good for. Compare it with what you asked for.</summary>
    public IReadOnlyList<JsonElement> AuthorizationDetails { get; init; } = [];

    /// <summary>The ID of the Just-in-Time request behind the token.</summary>
    public string? JitRequestId { get; init; }

    /// <summary>The ID of the task that the token belongs to.</summary>
    public string? TaskId { get; init; }

    /// <summary>LumoAuth's full answer. It holds the token.</summary>
    public JsonElement Raw { get; init; }

    // The token never appears in a log line or a debugger view of the record.
    private bool PrintMembers(StringBuilder builder)
    {
        builder.Append("AccessToken = present, TokenType = ").Append(TokenType)
            .Append(", ExpiresIn = ").Append(ExpiresIn)
            .Append(", JitRequestId = ").Append(JitRequestId)
            .Append(", TaskId = ").Append(TaskId);
        return true;
    }
}

/// <summary>The answer to one poll: the token, or the state "pending".</summary>
public sealed record UserAuthorizationPoll
{
    public const string StatusComplete = "complete";
    public const string StatusPending = "pending";
    public const string StatusSlowDown = "slow_down";

    /// <summary><c>complete</c>, <c>pending</c> or <c>slow_down</c> (pending, and wait 5 seconds longer between polls).</summary>
    public required string Status { get; init; }

    /// <summary>The token, when <see cref="Status"/> is <c>complete</c>.</summary>
    public UserAuthorizationToken? Token { get; init; }

    /// <summary>LumoAuth's text for a pending request. It says whether the request waits for the user or for a reviewer.</summary>
    public string? Description { get; init; }

    public bool IsComplete => Token is not null;
}

/// <summary>Options of <c>LumoAgent.RequireUserAuthorizationAsync</c>.</summary>
public sealed record UserAuthorizationWaitOptions
{
    /// <summary>Called after each poll that found the request pending, with LumoAuth's text (or null).</summary>
    public Action<string?>? OnPending { get; init; }

    /// <summary>Called once after the start, for example to show the user what to look for.</summary>
    public Action<UserAuthorizationStart>? OnStarted { get; init; }

    /// <summary>The clock of the waits. Tests substitute a fake.</summary>
    public TimeProvider? TimeProvider { get; init; }
}

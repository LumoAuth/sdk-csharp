using System.Text.Json;
using System.Text.Json.Serialization;
using LumoAuth.Errors;

namespace LumoAuth.Models;

/// <summary>
/// A request that a personal agent sent to your API, as <c>Poppy.VerifyRequestAsync</c> takes it.
/// </summary>
/// <param name="Method">The HTTP method of the request.</param>
/// <param name="Url">
/// The public address that the personal agent called, for example
/// <c>https://shop.example.com/api/orders</c>. Build it from your configured public origin, never
/// from the <c>Host</c> header. A query or fragment is dropped.
/// </param>
/// <param name="Headers">
/// The headers of the request. You can pass all of them: only <c>Poppy-Session</c>,
/// <c>Poppy-Version</c>, <c>Poppy-Extensions</c>, <c>Authorization</c> and <c>DPoP</c> are sent to
/// LumoAuth.
/// </param>
public sealed record PoppyRequest(string Method, string Url, IEnumerable<KeyValuePair<string, string>> Headers)
{
    /// <summary>The header values carry the Session and the access token: only their names are printed.</summary>
    private bool PrintMembers(System.Text.StringBuilder builder)
    {
        builder.Append("Method = ").Append(Method).Append(", Url = ").Append(Url).Append(", Headers = ").Append(ModelHelpers.HeaderNames(Headers));
        return true;
    }
}

/// <summary>What one operation needs from a request of a personal agent.</summary>
public sealed record PoppyVerifyOptions
{
    /// <summary>The scopes that the operation needs, as a space-separated string. Null or empty for none.</summary>
    public string? RequiredScope { get; init; }

    /// <summary>The scopes that the operation needs, as a list. Sent together with <see cref="RequiredScope"/> when both are set.</summary>
    public IReadOnlyList<string>? RequiredScopes { get; init; }

    /// <summary>The resource identifier of your service, when it takes only tokens issued for it.</summary>
    public string? Resource { get; init; }

    /// <summary>Accepts a Session JWT that was verified before. Default: false.</summary>
    public bool AllowReplay { get; init; }

    /// <summary>Options that need the given scopes.</summary>
    public static PoppyVerifyOptions ForScopes(params string[] scopes) => new() { RequiredScopes = scopes };

    /// <summary>The scopes as one space-separated string, or null when no scope is needed.</summary>
    internal string? ScopeValue()
    {
        var parts = new List<string>();
        if (!string.IsNullOrWhiteSpace(RequiredScope))
        {
            parts.Add(RequiredScope.Trim());
        }
        if (RequiredScopes is not null)
        {
            parts.AddRange(RequiredScopes.Where(s => !string.IsNullOrWhiteSpace(s)).Select(s => s.Trim()));
        }
        return parts.Count == 0 ? null : string.Join(' ', parts);
    }
}

/// <summary>The Session of a verified request.</summary>
public sealed record PoppySession
{
    /// <summary>LumoAuth's ID of the Session. Store your own Session state under it.</summary>
    [JsonPropertyName("id")] public long Id { get; init; }

    /// <summary>The Session ID that the personal agent chose.</summary>
    [JsonPropertyName("sid")] public string Sid { get; init; } = "";

    /// <summary>True when this request started the Session (the <c>new</c> member).</summary>
    [JsonPropertyName("new")] public bool IsNew { get; init; }

    [JsonPropertyName("started_at")] public DateTimeOffset? StartedAt { get; init; }
}

/// <summary>The account of a verified signed-in request: whose access token the request carried.</summary>
public sealed record PoppyAccount
{
    /// <summary>The ID of the user in your LumoAuth organization.</summary>
    [JsonPropertyName("sub")] public string Sub { get; init; } = "";

    /// <summary>The scopes of the access token, space-separated.</summary>
    [JsonPropertyName("scope")] public string Scope { get; init; } = "";

    /// <summary><see cref="Scope"/> split at spaces.</summary>
    [JsonIgnore] public IReadOnlyList<string> Scopes => ModelHelpers.SplitScopes(Scope);

    [JsonPropertyName("aud")] public IReadOnlyList<string> Aud { get; init; } = Array.Empty<string>();

    /// <summary>When the access token expires, in seconds since the Unix epoch. Null when LumoAuth sent none.</summary>
    [JsonPropertyName("exp")] public long? Exp { get; init; }

    /// <summary><c>Bearer</c> or <c>DPoP</c>.</summary>
    [JsonPropertyName("token_type")] public string? TokenType { get; init; }
}

/// <summary>
/// The response that the personal agent must get when its request is refused. Return it unchanged:
/// the status, every header and the body.
/// </summary>
public sealed record PoppyRelayResponse
{
    [JsonPropertyName("status")] public int Status { get; init; }

    [JsonPropertyName("headers")] public IReadOnlyDictionary<string, string> Headers { get; init; } = new Dictionary<string, string>();

    /// <summary>
    /// The JSON object to send as the body with <c>Content-Type: application/json</c>. Null means
    /// that the response has no body and no <c>Content-Type</c>.
    /// </summary>
    [JsonPropertyName("body")] public JsonElement? Body { get; init; }
}

/// <summary>
/// The answer to <c>Poppy.VerifyRequestAsync</c>. When <see cref="Active"/> is true the request is
/// verified, and the members up to <see cref="Extensions"/> say who it is from. When it is false the
/// request is refused: <see cref="Error"/> says why, and <see cref="Response"/> is the response that
/// the personal agent must get.
/// </summary>
public sealed record PoppyVerification : IRawPayload<PoppyVerification>
{
    [JsonPropertyName("active")] public bool Active { get; init; }

    /// <summary>The personal agent: the <c>client_id</c> that LumoAuth checked.</summary>
    [JsonPropertyName("client_id")] public string? ClientId { get; init; }

    /// <summary>The name that the personal agent gives itself.</summary>
    [JsonPropertyName("client_name")] public string? ClientName { get; init; }

    /// <summary>The agent's name for its user at your company. It is not an account: use <see cref="Account"/> for account data.</summary>
    [JsonPropertyName("user_id")] public string? UserId { get; init; }

    [JsonPropertyName("agent_id")] public string? AgentId { get; init; }

    [JsonPropertyName("session")] public PoppySession? Session { get; init; }

    /// <summary>Whether the request carried a valid access token.</summary>
    [JsonPropertyName("signed_in")] public bool SignedIn { get; init; }

    /// <summary>Whose access token the request carried. Null for a signed-out request.</summary>
    [JsonPropertyName("account")] public PoppyAccount? Account { get; init; }

    /// <summary>The <c>Poppy-Version</c> of the request.</summary>
    [JsonPropertyName("version")] public string? Version { get; init; }

    /// <summary>The extensions that the request declares, as name and version.</summary>
    [JsonPropertyName("extensions")] public IReadOnlyDictionary<string, string> Extensions { get; init; } = new Dictionary<string, string>();

    /// <summary>The protocol error of a refusal, for example <c>invalid_session</c>.</summary>
    [JsonPropertyName("error")] public string? Error { get; init; }

    [JsonPropertyName("error_description")] public string? ErrorDescription { get; init; }

    /// <summary>The scopes that a refused request lacks, when the refusal is about scopes.</summary>
    [JsonPropertyName("scope")] public string? Scope { get; init; }

    /// <summary>The response to relay for a refusal. Null for a verified request.</summary>
    [JsonPropertyName("response")] public PoppyRelayResponse? Response { get; init; }

    [JsonIgnore] public JsonElement Raw { get; init; }

    public PoppyVerification WithRaw(JsonElement raw) => this with { Raw = raw };

    /// <summary>
    /// Reads the body of a 200 answer. The body must be exactly a verified result or a well-formed
    /// refusal. Any other shape is an error, and is never read as verified.
    /// </summary>
    /// <exception cref="LumoAuthValidationException">the body has another shape</exception>
    internal static PoppyVerification FromJson(JsonElement? answer)
    {
        if (answer is not { ValueKind: JsonValueKind.Object } body)
        {
            throw PoppyJson.Malformed("the answer is not a JSON object");
        }
        if (!body.TryGetProperty("active", out var active) || active.ValueKind is not (JsonValueKind.True or JsonValueKind.False))
        {
            throw PoppyJson.Malformed("\"active\" is missing or is not a boolean");
        }
        return (active.ValueKind == JsonValueKind.True ? Verified(body) : Refused(body)) with { Raw = body };
    }

    private static PoppyVerification Verified(JsonElement body)
    {
        if (!body.TryGetProperty("session", out var session) || session.ValueKind != JsonValueKind.Object)
        {
            throw PoppyJson.Malformed("a verified answer has no \"session\"");
        }
        if (!session.TryGetProperty("id", out var id) || id.ValueKind != JsonValueKind.Number || !id.TryGetInt64(out var sessionId))
        {
            throw PoppyJson.Malformed("\"session.id\" is missing or is not an integer");
        }
        PoppyAccount? account = null;
        if (body.TryGetProperty("account", out var accountNode) && accountNode.ValueKind != JsonValueKind.Null)
        {
            if (accountNode.ValueKind != JsonValueKind.Object)
            {
                throw PoppyJson.Malformed("\"account\" is not an object");
            }
            account = new PoppyAccount
            {
                Sub = PoppyJson.RequiredString(accountNode, "sub", "account.sub"),
                Scope = PoppyJson.OptionalString(accountNode, "scope", "account.scope") ?? "",
                Aud = PoppyJson.StringList(accountNode, "aud", "account.aud"),
                Exp = PoppyJson.OptionalInteger(accountNode, "exp", "account.exp"),
                TokenType = PoppyJson.OptionalString(accountNode, "token_type", "account.token_type"),
            };
        }
        var signedIn = PoppyJson.OptionalBoolean(body, "signed_in") ?? (account is not null);
        if (signedIn != (account is not null))
        {
            throw PoppyJson.Malformed("\"signed_in\" and \"account\" do not agree");
        }
        return new PoppyVerification
        {
            Active = true,
            ClientId = PoppyJson.RequiredString(body, "client_id", "client_id"),
            ClientName = PoppyJson.OptionalString(body, "client_name", "client_name"),
            UserId = PoppyJson.RequiredString(body, "user_id", "user_id"),
            AgentId = PoppyJson.OptionalString(body, "agent_id", "agent_id"),
            Session = new PoppySession
            {
                Id = sessionId,
                Sid = PoppyJson.RequiredString(session, "sid", "session.sid"),
                IsNew = PoppyJson.OptionalBoolean(session, "new") ?? false,
                StartedAt = ModelHelpers.ParseInstant(PoppyJson.OptionalString(session, "started_at", "session.started_at")),
            },
            SignedIn = signedIn,
            Account = account,
            Version = PoppyJson.OptionalString(body, "version", "version"),
            Extensions = PoppyJson.StringMap(body, "extensions", "extensions"),
        };
    }

    private static PoppyVerification Refused(JsonElement body)
    {
        if (!body.TryGetProperty("response", out var response) || response.ValueKind != JsonValueKind.Object)
        {
            throw PoppyJson.Malformed("a refusal has no \"response\" to relay");
        }
        if (!response.TryGetProperty("status", out var statusNode) || statusNode.ValueKind != JsonValueKind.Number
            || !statusNode.TryGetInt32(out var status) || status is < 400 or > 599)
        {
            throw PoppyJson.Malformed("\"response.status\" is missing or is not an error status");
        }
        JsonElement? relayBody = null;
        if (response.TryGetProperty("body", out var bodyNode) && bodyNode.ValueKind != JsonValueKind.Null)
        {
            if (bodyNode.ValueKind != JsonValueKind.Object)
            {
                throw PoppyJson.Malformed("\"response.body\" is neither a JSON object nor null");
            }
            relayBody = bodyNode;
        }
        return new PoppyVerification
        {
            Active = false,
            Error = PoppyJson.RequiredString(body, "error", "error"),
            ErrorDescription = PoppyJson.OptionalString(body, "error_description", "error_description"),
            Scope = ModelHelpers.BlankToNull(PoppyJson.OptionalString(body, "scope", "scope")),
            Response = new PoppyRelayResponse
            {
                Status = status,
                Headers = PoppyJson.StringMap(response, "headers", "response.headers"),
                Body = relayBody,
            },
        };
    }

    private bool PrintMembers(System.Text.StringBuilder builder) => ModelHelpers.PrintWithoutJson(this, builder);
}

/// <summary>The values of <see cref="PoppySessionStatus.Status"/>.</summary>
public static class PoppySessionState
{
    /// <summary>The Session stands.</summary>
    public const string Active = "active";

    /// <summary>The Session was ended.</summary>
    public const string Ended = "ended";

    /// <summary>No Session has this <c>sid</c>: it never started, or it was forgotten after the idle period.</summary>
    public const string Unknown = "unknown";
}

/// <summary>The answer to <c>Poppy.GetSessionStatusAsync</c>.</summary>
public sealed record PoppySessionStatus : IRawPayload<PoppySessionStatus>
{
    /// <summary><c>active</c>, <c>ended</c> or <c>unknown</c> (see <see cref="PoppySessionState"/>).</summary>
    [JsonPropertyName("status")] public string Status { get; init; } = PoppySessionState.Unknown;

    [JsonPropertyName("user_id")] public string? UserId { get; init; }

    [JsonPropertyName("agent_id")] public string? AgentId { get; init; }

    /// <summary>The ID of the account that the Session used, or null.</summary>
    [JsonPropertyName("account")] public string? Account { get; init; }

    /// <summary>
    /// True while the Session is active, it used an account, and the personal agent still holds a
    /// valid refresh token for that account.
    /// </summary>
    [JsonPropertyName("signed_in")] public bool SignedIn { get; init; }

    [JsonPropertyName("last_seen_at")] public DateTimeOffset? LastSeenAt { get; init; }

    [JsonIgnore] public JsonElement Raw { get; init; }

    /// <summary>Whether the Session stands.</summary>
    [JsonIgnore] public bool IsActive => Status == PoppySessionState.Active;

    public PoppySessionStatus WithRaw(JsonElement raw) => this with { Raw = raw };

    /// <exception cref="LumoAuthValidationException">the body is not a Session status</exception>
    internal static PoppySessionStatus FromJson(JsonElement? answer)
    {
        if (answer is not { ValueKind: JsonValueKind.Object } body)
        {
            throw PoppyJson.Malformed("the answer is not a JSON object");
        }
        return new PoppySessionStatus
        {
            Status = PoppyJson.RequiredString(body, "status", "status"),
            UserId = PoppyJson.OptionalString(body, "user_id", "user_id"),
            AgentId = PoppyJson.OptionalString(body, "agent_id", "agent_id"),
            Account = PoppyJson.OptionalString(body, "account", "account"),
            SignedIn = PoppyJson.OptionalBoolean(body, "signed_in") ?? throw PoppyJson.Malformed("\"signed_in\" is missing"),
            LastSeenAt = ModelHelpers.ParseInstant(PoppyJson.OptionalString(body, "last_seen_at", "last_seen_at")),
            Raw = body,
        };
    }

    private bool PrintMembers(System.Text.StringBuilder builder) => ModelHelpers.PrintWithoutJson(this, builder);
}

/// <summary>
/// Strict readers for the answers of the Personal Agent Protocol routes. A member of the wrong
/// type is an error. The messages name the member and never quote a value.
/// </summary>
internal static class PoppyJson
{
    internal static LumoAuthValidationException Malformed(string reason)
        => new("LumoAuth returned an answer that the SDK cannot use for a personal agent's Session: " + reason);

    internal static string RequiredString(JsonElement node, string name, string label)
    {
        var value = OptionalString(node, name, label);
        return string.IsNullOrEmpty(value) ? throw Malformed($"\"{label}\" is missing") : value;
    }

    /// <summary>A string member; null when the member is absent or JSON null.</summary>
    internal static string? OptionalString(JsonElement node, string name, string label)
    {
        if (!node.TryGetProperty(name, out var value) || value.ValueKind == JsonValueKind.Null)
        {
            return null;
        }
        return value.ValueKind == JsonValueKind.String ? value.GetString() : throw Malformed($"\"{label}\" is not a string");
    }

    /// <summary>A boolean member; null when the member is absent or JSON null.</summary>
    internal static bool? OptionalBoolean(JsonElement node, string name)
    {
        if (!node.TryGetProperty(name, out var value) || value.ValueKind == JsonValueKind.Null)
        {
            return null;
        }
        return value.ValueKind switch
        {
            JsonValueKind.True => true,
            JsonValueKind.False => false,
            _ => throw Malformed($"\"{name}\" is not a boolean"),
        };
    }

    internal static long? OptionalInteger(JsonElement node, string name, string label)
    {
        if (!node.TryGetProperty(name, out var value) || value.ValueKind == JsonValueKind.Null)
        {
            return null;
        }
        return value.ValueKind == JsonValueKind.Number && value.TryGetInt64(out var number)
            ? number
            : throw Malformed($"\"{label}\" is not an integer");
    }

    /// <summary>A list of strings; empty when the member is absent or JSON null.</summary>
    internal static IReadOnlyList<string> StringList(JsonElement node, string name, string label)
    {
        if (!node.TryGetProperty(name, out var value) || value.ValueKind == JsonValueKind.Null)
        {
            return Array.Empty<string>();
        }
        if (value.ValueKind != JsonValueKind.Array)
        {
            throw Malformed($"\"{label}\" is not a list");
        }
        var items = new List<string>();
        foreach (var item in value.EnumerateArray())
        {
            items.Add(item.ValueKind == JsonValueKind.String ? item.GetString()! : throw Malformed($"\"{label}\" holds a value that is not a string"));
        }
        return items.AsReadOnly();
    }

    /// <summary>
    /// An object of string values; empty when the member is absent, JSON null or an empty list (the
    /// form in which some JSON encoders write an empty object).
    /// </summary>
    internal static IReadOnlyDictionary<string, string> StringMap(JsonElement node, string name, string label)
    {
        var map = new Dictionary<string, string>(StringComparer.Ordinal);
        if (!node.TryGetProperty(name, out var value) || value.ValueKind == JsonValueKind.Null
            || (value.ValueKind == JsonValueKind.Array && value.GetArrayLength() == 0))
        {
            return map;
        }
        if (value.ValueKind != JsonValueKind.Object)
        {
            throw Malformed($"\"{label}\" is not an object");
        }
        foreach (var member in value.EnumerateObject())
        {
            map[member.Name] = member.Value.ValueKind == JsonValueKind.String
                ? member.Value.GetString()!
                : throw Malformed($"\"{label}\" holds a value that is not a string");
        }
        return map;
    }
}

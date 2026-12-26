using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using LumoAuth.AAuth;
using LumoAuth.Errors;

namespace LumoAuth.Models;

/// <summary>
/// One capability that an enrolling agent asks for. The person who approves the enrollment sees the list and can
/// change it. A plain string converts to a capability with the risk <c>read</c>, the scope as its label, and a tick.
/// <code>
/// Capabilities = ["invoices:read", new EnrollmentCapability("invoices:send") { Risk = "external", Label = "Send invoices by email", Checked = false }]
/// </code>
/// </summary>
/// <param name="Scope">The capability, written <c>&lt;resource&gt;:&lt;action&gt;</c>.</param>
public sealed record EnrollmentCapability(string Scope)
{
    /// <summary>How risky the capability is, as the agent sees it. LumoAuth grades the scope itself and can only raise the level. Default: <c>read</c>.</summary>
    public string Risk { get; init; } = "read";

    /// <summary>The text that the approval page shows. Default: the scope.</summary>
    public string? Label { get; init; }

    /// <summary>Whether the agent asks for a tick in advance. LumoAuth ticks a capability in advance only when it reads the scope as a plain read. Default: true.</summary>
    public bool Checked { get; init; } = true;

    public static implicit operator EnrollmentCapability(string scope) => new(scope);

    internal Dictionary<string, object?> ToBody() => new(StringComparer.Ordinal)
    {
        ["scope"] = Scope,
        ["risk"] = string.IsNullOrWhiteSpace(Risk) ? "read" : Risk,
        ["label"] = string.IsNullOrWhiteSpace(Label) ? Scope : Label,
        ["checked"] = Checked,
    };
}

/// <summary>The start request of an agent enrollment (<c>Agents.StartEnrollmentAsync</c>).</summary>
public sealed record StartEnrollmentRequest
{
    /// <summary>The largest number of capabilities in one enrollment.</summary>
    public const int MaxCapabilities = 200;

    /// <summary>The name of the agent on the approval page, at most 100 characters. Required.</summary>
    public required string Name { get; init; }

    /// <summary>The program that hosts the agent: <c>other</c> (the default), <c>openclaw</c> or <c>hermes</c>.</summary>
    public string Host { get; init; } = "other";

    /// <summary>The machine that the agent runs on, at most 100 characters.</summary>
    public string? HostLabel { get; init; }

    /// <summary>The public key of the agent. A JWK with a private member is refused before any request.</summary>
    public required Jwk PublicJwk { get; init; }

    /// <summary>The capabilities that the agent asks for: 1 to 200, each scope once.</summary>
    public required IReadOnlyList<EnrollmentCapability> Capabilities { get; init; }

    /// <summary>The agent asks to act on behalf of the person who approves. Default: false.</summary>
    public bool Delegation { get; init; }

    /// <summary>Checks the capability list: not empty, at most 200, no scope twice, no scope with a dot and no colon.</summary>
    /// <exception cref="LumoAuthValidationException">The list breaks one of the rules.</exception>
    public static void ValidateCapabilities(IReadOnlyList<EnrollmentCapability>? capabilities)
    {
        if (capabilities is null || capabilities.Count == 0)
        {
            throw new LumoAuthValidationException("an enrollment needs at least one capability, written <resource>:<action>, such as \"invoices:read\"");
        }
        if (capabilities.Count > MaxCapabilities)
        {
            throw new LumoAuthValidationException($"an enrollment takes at most {MaxCapabilities} capabilities, and this one has {capabilities.Count}");
        }
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var capability in capabilities)
        {
            var scope = capability?.Scope;
            if (string.IsNullOrWhiteSpace(scope))
            {
                throw new LumoAuthValidationException("a capability needs a scope, written <resource>:<action>");
            }
            if (scope.Contains('.', StringComparison.Ordinal) && !scope.Contains(':', StringComparison.Ordinal))
            {
                throw new LumoAuthValidationException($"the capability \"{scope}\" uses a dot: write it <resource>:<action>, such as \"{scope.Replace('.', ':')}\"");
            }
            if (!seen.Add(scope))
            {
                throw new LumoAuthValidationException($"the capability \"{scope}\" is in the list twice");
            }
        }
    }

    internal Dictionary<string, object?> ToBody()
    {
        if (string.IsNullOrWhiteSpace(Name))
        {
            throw new LumoAuthValidationException("an enrollment needs a name for the agent");
        }
        if (Host is not ("other" or "openclaw" or "hermes"))
        {
            throw new LumoAuthValidationException($"host must be \"other\", \"openclaw\" or \"hermes\", got \"{Host}\"");
        }
        ArgumentNullException.ThrowIfNull(PublicJwk);
        if (PublicJwk.Kty != "EC" || PublicJwk.Crv != "P-256" || string.IsNullOrEmpty(PublicJwk.X) || string.IsNullOrEmpty(PublicJwk.Y))
        {
            throw new LumoAuthValidationException("the enrollment key must be a public P-256 key (kty EC, crv P-256, x, y)");
        }
        ValidateCapabilities(Capabilities);
        var thumbprint = PublicJwk.Thumbprint();
        // Written member by member: only the public members of the key can reach the request.
        var key = new Dictionary<string, object?>(StringComparer.Ordinal)
        {
            ["kty"] = "EC", ["crv"] = "P-256", ["x"] = PublicJwk.X, ["y"] = PublicJwk.Y,
            ["kid"] = thumbprint, ["use"] = "sig", ["alg"] = "ES256",
        };
        var body = new Dictionary<string, object?>(StringComparer.Ordinal)
        {
            ["name"] = Cut(Name.Trim()),
            ["host"] = Host,
        };
        if (!string.IsNullOrWhiteSpace(HostLabel))
        {
            body["host_label"] = Cut(HostLabel.Trim());
        }
        body["jwks"] = new Dictionary<string, object?>(StringComparer.Ordinal) { ["keys"] = new[] { key } };
        body["capabilities"] = Capabilities.Select(c => c.ToBody()).ToArray();
        body["delegation"] = Delegation;
        return body;
    }

    internal static string Cut(string text) => text.Length <= 100 ? text : text[..100];
}

/// <summary>
/// The answer to the start request of an enrollment. <see cref="EnrollmentCode"/> is the secret of the flow: use it
/// for <c>Agents.PollEnrollmentAsync</c> and nothing else. Do not show it, log it or store it. <c>ToString()</c> shows
/// whether it is present, never its value.
/// </summary>
public sealed record EnrollmentStart
{
    [JsonPropertyName("enrollment_code")] public string EnrollmentCode { get; init; } = "";
    [JsonPropertyName("user_code")] public string UserCode { get; init; } = "";
    [JsonPropertyName("verification_uri")] public string VerificationUri { get; init; } = "";
    [JsonPropertyName("verification_uri_complete")] public string? VerificationUriComplete { get; init; }

    /// <summary>The fingerprint of the key that LumoAuth registered. It must equal the fingerprint of the key that this machine holds.</summary>
    [JsonPropertyName("key_fingerprint")] public string KeyFingerprint { get; init; } = "";

    /// <summary>How many capabilities are ticked when the approval page opens, or null when LumoAuth did not say.</summary>
    [JsonPropertyName("pre_ticked")] public int? PreTicked { get; init; }

    /// <summary>How long the person has to approve, in seconds.</summary>
    [JsonPropertyName("expires_in")] public int ExpiresIn { get; init; }

    /// <summary>The shortest time between two polls, in seconds.</summary>
    [JsonPropertyName("interval")] public int Interval { get; init; }

    /// <summary>What a person needs to approve the enrollment. It holds no secret.</summary>
    public EnrollmentPrompt Prompt => new(UserCode, VerificationUri, VerificationUriComplete ?? VerificationUri, KeyFingerprint, ExpiresIn);

    private bool PrintMembers(StringBuilder builder)
    {
        builder.Append("EnrollmentCode = ").Append(ModelHelpers.Presence(EnrollmentCode)).Append(", UserCode = ").Append(UserCode)
            .Append(", VerificationUri = ").Append(VerificationUri).Append(", KeyFingerprint = ").Append(KeyFingerprint)
            .Append(", ExpiresIn = ").Append(ExpiresIn).Append(", Interval = ").Append(Interval);
        return true;
    }
}

/// <summary>
/// What the SDK shows a person during an enrollment, and what the <c>OnCode</c> callback gets. It holds public values
/// only: the enrollment code of the flow is never part of it.
/// </summary>
/// <param name="UserCode">The short code that the person compares or types, such as <c>BCDF-GHJK</c>.</param>
/// <param name="VerificationUri">The approval page.</param>
/// <param name="VerificationUriComplete">The approval page with the code filled in.</param>
/// <param name="KeyFingerprint">The fingerprint of this machine's key. The approval page shows the same one.</param>
/// <param name="ExpiresIn">How long the person has to approve, in seconds.</param>
public sealed record EnrollmentPrompt(string UserCode, string VerificationUri, string VerificationUriComplete, string KeyFingerprint, int ExpiresIn);

/// <summary>The identity that an approved enrollment gave the agent. It holds no secret.</summary>
public sealed record EnrollmentResult : IRawPayload<EnrollmentResult>
{
    [JsonPropertyName("agent_id")] public string AgentId { get; init; } = "";
    [JsonPropertyName("client_id")] public string? ClientId { get; init; }
    [JsonPropertyName("issuer")] public string Issuer { get; init; } = "";
    [JsonPropertyName("token_endpoint")] public string TokenEndpoint { get; init; } = "";
    [JsonPropertyName("key_id")] public string? KeyId { get; init; }
    [JsonPropertyName("capabilities")] public IReadOnlyList<string> Capabilities { get; init; } = Array.Empty<string>();
    [JsonPropertyName("can_act_on_behalf_of_users")] public bool CanActOnBehalfOfUsers { get; init; }
    [JsonPropertyName("owner_user_id")] public string? OwnerUserId { get; init; }
    [JsonPropertyName("agent_url")] public string? AgentUrl { get; init; }
    [JsonIgnore] public JsonElement Raw { get; init; }

    public EnrollmentResult WithRaw(JsonElement raw) => this with { Raw = raw };

    private bool PrintMembers(System.Text.StringBuilder builder) => ModelHelpers.PrintWithoutJson(this, builder);
}

/// <summary>
/// The answer to one poll of an enrollment. <see cref="Result"/> is set when a person approved. Otherwise
/// <see cref="Status"/> says whether to poll again after the interval (<see cref="StatusPending"/>) or after the
/// interval plus five seconds (<see cref="StatusSlowDown"/>).
/// </summary>
public sealed record EnrollmentPoll
{
    public const string StatusComplete = "complete";
    public const string StatusPending = "authorization_pending";
    public const string StatusSlowDown = "slow_down";

    public string Status { get; init; } = StatusPending;

    /// <summary>The agent's identity after an approval. LumoAuth delivers it once: store it before you do anything else.</summary>
    public EnrollmentResult? Result { get; init; }

    public bool IsComplete => Result is not null;
}

/// <summary>
/// An enrollment as it is stored on this machine: the file <c>&lt;profile&gt;.json</c> next to the private key file
/// <c>&lt;profile&gt;.key.pem</c>. It holds no secret. Every LumoAuth SDK and the CLI read and write the same form.
/// </summary>
public sealed record StoredEnrollment
{
    [JsonPropertyName("version")] public int Version { get; init; } = 1;
    [JsonPropertyName("base_url")] public string? BaseUrl { get; init; }
    [JsonPropertyName("org_id")] public string? OrgId { get; init; }
    [JsonPropertyName("custom_domain")] public string? CustomDomain { get; init; }
    [JsonPropertyName("profile")] public string Profile { get; init; } = "default";
    [JsonPropertyName("agent_id")] public string AgentId { get; init; } = "";
    [JsonPropertyName("client_id")] public string? ClientId { get; init; }
    [JsonPropertyName("issuer")] public string Issuer { get; init; } = "";
    [JsonPropertyName("token_endpoint")] public string TokenEndpoint { get; init; } = "";
    [JsonPropertyName("key_id")] public string KeyId { get; init; } = "";
    [JsonPropertyName("key_alg")] public string KeyAlg { get; init; } = "ES256";

    /// <summary>The name of the key file in the same directory. Never a path.</summary>
    [JsonPropertyName("key_file")] public string KeyFile { get; init; } = "";

    /// <summary>What the approver granted at that time, for display. The agent reads its present capabilities from LumoAuth.</summary>
    [JsonPropertyName("capabilities")] public IReadOnlyList<string> Capabilities { get; init; } = Array.Empty<string>();
    [JsonPropertyName("can_act_on_behalf_of_users")] public bool CanActOnBehalfOfUsers { get; init; }
    [JsonPropertyName("owner_user_id")] public string? OwnerUserId { get; init; }
    [JsonPropertyName("agent_url")] public string? AgentUrl { get; init; }
    [JsonPropertyName("enrolled_at")] public string? EnrolledAt { get; init; }

    /// <summary>The path of the JSON file that this enrollment was read from or written to.</summary>
    [JsonIgnore] public string? Path { get; init; }

    /// <summary>The path of the private key file.</summary>
    [JsonIgnore] public string? KeyPath { get; init; }
}

/// <summary>
/// Settings of <c>LumoAgent.EnrollAsync</c>. Every unset member falls back to the environment as on
/// <see cref="LumoAgentOptions"/>: <c>LUMOAUTH_URL</c>, <c>LUMOAUTH_ORG_ID</c>, <c>LUMOAUTH_CUSTOM_DOMAIN</c>,
/// <c>LUMOAUTH_AGENT_PROFILE</c> and <c>LUMOAUTH_HOME</c>.
/// </summary>
public sealed class EnrollOptions
{
    /// <summary>The LumoAuth region URL.</summary>
    public string? BaseUrl { get; set; }

    /// <summary>The organization's slug. Required unless <see cref="CustomDomain"/> is set.</summary>
    public string? OrgId { get; set; }

    /// <summary>The organization's custom domain.</summary>
    public string? CustomDomain { get; set; }

    /// <summary>The name of the stored enrollment. Default: <c>default</c>. Use one profile for each agent on a machine.</summary>
    public string? Profile { get; set; }

    /// <summary>The directory of LumoAuth's files. Default: <c>.lumoauth</c> in the user's home directory.</summary>
    public string? Home { get; set; }

    /// <summary>The name of the agent on the approval page. Default: <c>&lt;program name&gt; on &lt;machine name&gt;</c>.</summary>
    public string? Name { get; set; }

    /// <summary>The program that hosts the agent: <c>other</c> (the default), <c>openclaw</c> or <c>hermes</c>.</summary>
    public string Host { get; set; } = "other";

    /// <summary>The machine that the agent runs on. Default: the machine name.</summary>
    public string? HostLabel { get; set; }

    /// <summary>The capabilities that the agent asks for, written <c>&lt;resource&gt;:&lt;action&gt;</c>. Required for a new enrollment.</summary>
    public IReadOnlyList<EnrollmentCapability> Capabilities { get; set; } = Array.Empty<EnrollmentCapability>();

    /// <summary>The agent asks to act on behalf of the person who approves. Default: false.</summary>
    public bool Delegation { get; set; }

    /// <summary>
    /// Called once with the link, the code and the key fingerprint, so that your program can show them. Without a
    /// callback the SDK writes three lines to standard error.
    /// </summary>
    public Action<EnrollmentPrompt>? OnCode { get; set; }

    /// <summary>Enroll again and replace a stored enrollment of the same profile. Default: false, which loads the stored one.</summary>
    public bool Replace { get; set; }

    /// <summary>Switches usage tracking of the returned agent on or off. See <see cref="LumoAgentOptions.ReportUsage"/>.</summary>
    public bool? ReportUsage { get; set; }

    /// <summary>The scopes that the returned agent requests with its tokens.</summary>
    public List<string> Scopes { get; set; } = new();

    /// <summary>Bring your own <see cref="System.Net.Http.HttpClient"/>. The SDK never disposes it.</summary>
    public HttpClient? HttpClient { get; set; }

    /// <summary>The per-request timeout.</summary>
    public TimeSpan? Timeout { get; set; }

    /// <summary>Your source of the W3C <c>traceparent</c> header, asked for each request. See <see cref="LumoAuthOptions.TraceparentProvider"/>.</summary>
    public Func<string?>? TraceparentProvider { get; set; }

    /// <summary>The clock for the waits between polls. Tests substitute a fake.</summary>
    public TimeProvider? TimeProvider { get; set; }

    /// <summary>Where the three lines go when <see cref="OnCode"/> is not set. Default: standard error.</summary>
    public TextWriter? Output { get; set; }
}

using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using LumoAuth.AAuth;
using LumoAuth.Errors;
using LumoAuth.Jose;

namespace LumoAuth.Models;

// ── Device authorization (RFC 8628) ───────────────────────────────────

/// <summary>
/// A device authorization request (RFC 8628 §3.1). A public client sends its <see cref="ClientId"/> only; a confidential
/// client sets <see cref="Client"/>, which also names the client.
/// </summary>
public sealed record DeviceAuthorizationRequest
{
    /// <summary>The client ID of a public client. Not needed with <see cref="Client"/>.</summary>
    public string? ClientId { get; init; }

    /// <summary>The requested scopes. Empty: LumoAuth grants <c>openid profile email</c> as far as the client allows them.</summary>
    public IReadOnlyList<string> Scopes { get; init; } = Array.Empty<string>();

    /// <summary>The RFC 8707 resource indicator of the API that the token is for.</summary>
    public string? Resource { get; init; }

    /// <summary>What the user is asked to approve (RFC 9396), as objects with a <c>type</c>. See <see cref="AuthorizationDetails"/>.</summary>
    public IReadOnlyList<object> AuthorizationDetails { get; init; } = Array.Empty<object>();

    /// <summary>How a confidential client authenticates (as at the token endpoint).</summary>
    public ClientAuthentication? Client { get; init; }
}

/// <summary>The device authorization response (RFC 8628 §3.2). Show <see cref="UserCode"/> and <see cref="VerificationUri"/> to the user.</summary>
public sealed record DeviceAuthorization : IRawPayload<DeviceAuthorization>
{
    /// <summary>The code that the device polls with. It is a credential: keep it out of logs.</summary>
    [JsonPropertyName("device_code")] public string DeviceCode { get; init; } = "";

    /// <summary>The short code that the user enters, for example <c>WDJB-MJHT</c>.</summary>
    [JsonPropertyName("user_code")] public string UserCode { get; init; } = "";

    /// <summary>Where the user enters the code.</summary>
    [JsonPropertyName("verification_uri")] public string VerificationUri { get; init; } = "";

    /// <summary><see cref="VerificationUri"/> with the code filled in (for a link or a QR code), when the server sends it.</summary>
    [JsonPropertyName("verification_uri_complete")] public string? VerificationUriComplete { get; init; }

    /// <summary>Seconds until both codes expire.</summary>
    [JsonPropertyName("expires_in")] public int ExpiresIn { get; init; }

    /// <summary>The minimum polling interval in seconds (5 when the server sends none).</summary>
    [JsonPropertyName("interval")] public int Interval { get; init; } = 5;

    [JsonIgnore] public JsonElement Raw { get; init; }

    public DeviceAuthorization WithRaw(JsonElement raw) => this with { Raw = raw };

    private bool PrintMembers(StringBuilder builder)
    {
        builder.Append("DeviceCode = ").Append(ModelHelpers.Presence(DeviceCode)).Append(", UserCode = ").Append(UserCode)
            .Append(", VerificationUri = ").Append(VerificationUri).Append(", ExpiresIn = ").Append(ExpiresIn).Append(", Interval = ").Append(Interval);
        return true;
    }
}

/// <summary>
/// How to poll the token endpoint for a device or CIBA grant. The SDK waits <see cref="Interval"/> before each request,
/// adds 5 seconds on <c>slow_down</c> (RFC 8628 §3.5), keeps polling on <c>authorization_pending</c>, and stops at the
/// deadline.
/// </summary>
public sealed record TokenPollOptions
{
    /// <summary>The wait between requests. Default: the interval of the server's answer, else 5 seconds.</summary>
    public TimeSpan? Interval { get; init; }

    /// <summary>The longest total wait. Default: the <c>expires_in</c> of the server's answer; without one, until the server answers <c>expired_token</c>.</summary>
    public TimeSpan? ExpiresIn { get; init; }

    /// <summary>The client ID of a public client. Not needed with <see cref="Client"/>.</summary>
    public string? ClientId { get; init; }

    /// <summary>How a confidential client authenticates. It must be the client that started the flow.</summary>
    public ClientAuthentication? Client { get; init; }

    /// <summary>The clock and the timers of the waits (tests use a fake one). Default: the system clock.</summary>
    public TimeProvider? TimeProvider { get; init; }
}

// ── Pushed authorization requests (RFC 9126) ─────────────────────────

/// <summary>The answer to a pushed authorization request: the <c>request_uri</c> for the authorization URL.</summary>
public sealed record PushedAuthorization : IRawPayload<PushedAuthorization>
{
    /// <summary><c>urn:ietf:params:oauth:request_uri:…</c>: pass it to <c>AuthorizationUrl(clientId, requestUri)</c>.</summary>
    [JsonPropertyName("request_uri")] public string RequestUri { get; init; } = "";

    /// <summary>Seconds until the request URI expires.</summary>
    [JsonPropertyName("expires_in")] public int ExpiresIn { get; init; }

    [JsonIgnore] public JsonElement Raw { get; init; }

    public PushedAuthorization WithRaw(JsonElement raw) => this with { Raw = raw };

    private bool PrintMembers(System.Text.StringBuilder builder) => ModelHelpers.PrintWithoutJson(this, builder);
}

// ── CIBA (OpenID Connect Client-Initiated Backchannel Authentication) ─

/// <summary>
/// A backchannel authentication request (CIBA Core §7.1, poll mode). Name the user with exactly one of
/// <see cref="LoginHint"/>, <see cref="IdTokenHint"/> or <see cref="LoginHintToken"/>.
/// <code>
/// new BackchannelAuthenticationRequest { LoginHint = "ada@acme.com", Scopes = ["openid", "payments:approve"], BindingMessage = "Order 7741" }
/// </code>
/// </summary>
public sealed record BackchannelAuthenticationRequest
{
    /// <summary>The requested scopes; <c>openid</c> is required by CIBA.</summary>
    public IReadOnlyList<string> Scopes { get; init; } = new[] { "openid" };

    /// <summary>The user's email address or user ID.</summary>
    public string? LoginHint { get; init; }

    /// <summary>An ID token that the client received for the user.</summary>
    public string? IdTokenHint { get; init; }

    /// <summary>A token that names the user.</summary>
    public string? LoginHintToken { get; init; }

    /// <summary>A short text that the client also shows, so the user knows which request to approve.</summary>
    public string? BindingMessage { get; init; }

    /// <summary>How long the request may wait for the user, in seconds.</summary>
    public int? RequestedExpiry { get; init; }

    /// <summary>The requested authentication context classes, space-separated.</summary>
    public string? AcrValues { get; init; }

    /// <summary>
    /// More form parameters. <c>authorization_details</c> is refused here: LumoAuth does not read it on an application's
    /// CIBA request (only an agent's approval request carries it, see <c>LumoAgent.Approvals.RequireAsync</c>), so it would be
    /// ignored without an error.
    /// </summary>
    public IReadOnlyDictionary<string, string> Extra { get; init; } = new Dictionary<string, string>();

    private bool PrintMembers(StringBuilder builder)
    {
        builder.Append("Scopes = [").Append(string.Join(", ", Scopes ?? Array.Empty<string>())).Append("], LoginHint = ").Append(LoginHint)
            .Append(", IdTokenHint = ").Append(ModelHelpers.Presence(IdTokenHint)).Append(", LoginHintToken = ").Append(ModelHelpers.Presence(LoginHintToken))
            .Append(", BindingMessage = ").Append(BindingMessage).Append(", RequestedExpiry = ").Append(RequestedExpiry).Append(", AcrValues = ").Append(AcrValues);
        return true;
    }
}

/// <summary>The answer to a backchannel authentication request (CIBA Core §7.3).</summary>
public sealed record BackchannelAuthentication : IRawPayload<BackchannelAuthentication>
{
    /// <summary>The ID that the client polls the token endpoint with. Keep it out of logs.</summary>
    [JsonPropertyName("auth_req_id")] public string AuthReqId { get; init; } = "";

    /// <summary>Seconds until the request expires.</summary>
    [JsonPropertyName("expires_in")] public int ExpiresIn { get; init; }

    /// <summary>The minimum polling interval in seconds, when the server sends one.</summary>
    [JsonPropertyName("interval")] public int? Interval { get; init; }

    [JsonIgnore] public JsonElement Raw { get; init; }

    public BackchannelAuthentication WithRaw(JsonElement raw) => this with { Raw = raw };

    private bool PrintMembers(StringBuilder builder)
    {
        builder.Append("AuthReqId = ").Append(ModelHelpers.Presence(AuthReqId)).Append(", ExpiresIn = ").Append(ExpiresIn).Append(", Interval = ").Append(Interval);
        return true;
    }
}

// ── Introspection (RFC 7662) ──────────────────────────────────────────

/// <summary>
/// The RFC 7662 answer for a token. <c>Active == false</c> is a normal answer: the token is unknown, expired, revoked,
/// or was issued to another client; nothing else is then set.
/// </summary>
public sealed record TokenIntrospection : IRawPayload<TokenIntrospection>
{
    [JsonPropertyName("active")] public bool Active { get; init; }
    [JsonPropertyName("scope")] public string? Scope { get; init; }
    [JsonPropertyName("client_id")] public string? ClientId { get; init; }
    [JsonPropertyName("sub")] public string? Sub { get; init; }
    [JsonPropertyName("username")] public string? Username { get; init; }
    [JsonPropertyName("token_type")] public string? TokenType { get; init; }
    [JsonPropertyName("exp")] public long? Exp { get; init; }
    [JsonPropertyName("iat")] public long? Iat { get; init; }
    [JsonPropertyName("nbf")] public long? Nbf { get; init; }
    [JsonPropertyName("iss")] public string? Iss { get; init; }

    /// <summary>The audiences: one value or several (RFC 8707).</summary>
    [JsonPropertyName("aud"), JsonConverter(typeof(StringOrArrayConverter))] public IReadOnlyList<string> Aud { get; init; } = Array.Empty<string>();

    [JsonPropertyName("jti")] public string? Jti { get; init; }

    /// <summary>The RFC 8693 actor of a delegated token, with earlier actors nested under <c>act</c>.</summary>
    [JsonPropertyName("act")] public JsonElement? Act { get; init; }

    /// <summary>What the token's user approved (RFC 9396), when the token carries it; every member kept.</summary>
    [JsonPropertyName("authorization_details"), JsonConverter(typeof(ObjectListConverter))] public IReadOnlyList<JsonElement> AuthorizationDetails { get; init; } = Array.Empty<JsonElement>();

    [JsonIgnore] public JsonElement Raw { get; init; }

    public TokenIntrospection WithRaw(JsonElement raw) => this with { Raw = raw };

    /// <summary>The granted scopes, split on whitespace.</summary>
    public IReadOnlyList<string> Scopes => ModelHelpers.SplitScopes(Scope);

    /// <summary>When the token expires, if the server said.</summary>
    public DateTimeOffset? ExpiresAt => Exp is { } exp ? DateTimeOffset.FromUnixTimeSeconds(exp) : null;

    private bool PrintMembers(System.Text.StringBuilder builder) => ModelHelpers.PrintWithoutJson(this, builder);
}

/// <summary>Reads a JSON string or an array of strings as a list; anything else reads as an empty list.</summary>
public sealed class StringOrArrayConverter : JsonConverter<IReadOnlyList<string>>
{
    public override bool HandleNull => true;

    public override IReadOnlyList<string> Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        using var document = JsonDocument.ParseValue(ref reader);
        var value = document.RootElement;
        return value.ValueKind switch
        {
            JsonValueKind.String => new[] { value.GetString()! },
            JsonValueKind.Array => value.EnumerateArray().Where(v => v.ValueKind == JsonValueKind.String).Select(v => v.GetString()!).ToArray(),
            _ => Array.Empty<string>(),
        };
    }

    public override void Write(Utf8JsonWriter writer, IReadOnlyList<string> value, JsonSerializerOptions options)
    {
        writer.WriteStartArray();
        foreach (var item in value)
        {
            writer.WriteStringValue(item);
        }
        writer.WriteEndArray();
    }
}

// ── Dynamic client registration (RFC 7591 / 7592) ────────────────────

/// <summary>
/// RFC 7591 client metadata for <c>RegisterClientAsync</c>. Unset members are left out; <see cref="Extra"/> carries any
/// other member. LumoAuth registers the <c>authorization_code</c> and <c>refresh_token</c> grants only.
/// <code>
/// new ClientMetadata { ClientName = "Invoice CLI", RedirectUris = ["http://127.0.0.1:8765/callback"], TokenEndpointAuthMethod = "none" }
/// </code>
/// </summary>
public sealed record ClientMetadata
{
    public IReadOnlyList<string> RedirectUris { get; init; } = Array.Empty<string>();
    public string? ClientName { get; init; }
    public IReadOnlyList<string> GrantTypes { get; init; } = Array.Empty<string>();
    public IReadOnlyList<string> ResponseTypes { get; init; } = Array.Empty<string>();

    /// <summary><c>none</c> (a public client), <c>client_secret_basic</c>, <c>client_secret_post</c> or <c>private_key_jwt</c>.</summary>
    public string? TokenEndpointAuthMethod { get; init; }

    /// <summary>Space-separated scopes.</summary>
    public string? Scope { get; init; }
    public string? JwksUri { get; init; }

    /// <summary>The client's public keys (for <c>private_key_jwt</c> and signed request objects).</summary>
    public Jwks? Jwks { get; init; }

    /// <summary><c>web</c> or <c>native</c>.</summary>
    public string? ApplicationType { get; init; }
    public IReadOnlyList<string> PostLogoutRedirectUris { get; init; } = Array.Empty<string>();
    public IReadOnlyList<string> Contacts { get; init; } = Array.Empty<string>();
    public string? ClientUri { get; init; }
    public string? LogoUri { get; init; }
    public string? PolicyUri { get; init; }
    public string? TosUri { get; init; }
    public string? RequestObjectSigningAlg { get; init; }
    public string? TokenEndpointAuthSigningAlg { get; init; }

    /// <summary>Any other RFC 7591 member, by its wire name.</summary>
    public IReadOnlyDictionary<string, object?> Extra { get; init; } = new Dictionary<string, object?>();

    /// <summary>The JSON body.</summary>
    public Dictionary<string, object?> ToBody()
    {
        var body = new Dictionary<string, object?>(StringComparer.Ordinal);
        void List(string name, IReadOnlyList<string>? values)
        {
            if (values is { Count: > 0 })
            {
                body[name] = values;
            }
        }
        void Text(string name, string? value)
        {
            if (!string.IsNullOrWhiteSpace(value))
            {
                body[name] = value;
            }
        }
        List("redirect_uris", RedirectUris);
        Text("client_name", ClientName);
        List("grant_types", GrantTypes);
        List("response_types", ResponseTypes);
        Text("token_endpoint_auth_method", TokenEndpointAuthMethod);
        Text("scope", Scope);
        Text("jwks_uri", JwksUri);
        if (Jwks is not null)
        {
            body["jwks"] = Jwks;
        }
        Text("application_type", ApplicationType);
        List("post_logout_redirect_uris", PostLogoutRedirectUris);
        List("contacts", Contacts);
        Text("client_uri", ClientUri);
        Text("logo_uri", LogoUri);
        Text("policy_uri", PolicyUri);
        Text("tos_uri", TosUri);
        Text("request_object_signing_alg", RequestObjectSigningAlg);
        Text("token_endpoint_auth_signing_alg", TokenEndpointAuthSigningAlg);
        foreach (var (name, value) in Extra)
        {
            body[name] = value;
        }
        return body;
    }
}

/// <summary>
/// A registered client: the registration answer (RFC 7591 §3.2.1) or the stored configuration (RFC 7592 §3). The
/// secret and the registration access token come only in the registration answer; keep both in a secret store.
/// Every other member is in <see cref="Raw"/>.
/// </summary>
public sealed record ClientRegistration : IRawPayload<ClientRegistration>
{
    [JsonPropertyName("client_id")] public string ClientId { get; init; } = "";

    /// <summary>The plaintext secret of a confidential client, shown once.</summary>
    [JsonPropertyName("client_secret")] public string? ClientSecret { get; init; }

    /// <summary>Unix seconds; 0 means that the secret does not expire.</summary>
    [JsonPropertyName("client_secret_expires_at")] public long? ClientSecretExpiresAt { get; init; }
    [JsonPropertyName("client_id_issued_at")] public long? ClientIdIssuedAt { get; init; }

    /// <summary>The bearer token for <c>GetClientConfigurationAsync</c>, shown once.</summary>
    [JsonPropertyName("registration_access_token")] public string? RegistrationAccessToken { get; init; }
    [JsonPropertyName("registration_client_uri")] public string? RegistrationClientUri { get; init; }
    [JsonPropertyName("client_name")] public string? ClientName { get; init; }
    [JsonPropertyName("redirect_uris")] public IReadOnlyList<string> RedirectUris { get; init; } = Array.Empty<string>();
    [JsonPropertyName("grant_types")] public IReadOnlyList<string> GrantTypes { get; init; } = Array.Empty<string>();
    [JsonPropertyName("response_types")] public IReadOnlyList<string> ResponseTypes { get; init; } = Array.Empty<string>();
    [JsonPropertyName("token_endpoint_auth_method")] public string? TokenEndpointAuthMethod { get; init; }
    [JsonPropertyName("application_type")] public string? ApplicationType { get; init; }
    [JsonPropertyName("scope")] public string? Scope { get; init; }
    [JsonIgnore] public JsonElement Raw { get; init; }

    public ClientRegistration WithRaw(JsonElement raw) => this with { Raw = raw };

    private bool PrintMembers(StringBuilder builder)
    {
        builder.Append("ClientId = ").Append(ClientId).Append(", ClientSecret = ").Append(ModelHelpers.Presence(ClientSecret))
            .Append(", RegistrationAccessToken = ").Append(ModelHelpers.Presence(RegistrationAccessToken))
            .Append(", RegistrationClientUri = ").Append(RegistrationClientUri).Append(", ClientName = ").Append(ClientName)
            .Append(", TokenEndpointAuthMethod = ").Append(TokenEndpointAuthMethod);
        return true;
    }
}

// ── Signed request objects (JAR, RFC 9101) and JARM ──────────────────

/// <summary>How <c>CreateRequestObject</c> signs a request object.</summary>
public sealed record RequestObjectOptions
{
    /// <summary>The client's signing key; register its public key on the application. Required.</summary>
    public required JwtSigningKey Key { get; init; }

    /// <summary>Time from <c>nbf</c> to <c>exp</c>: 1 second to 60 minutes (FAPI 2 limit). Default: 5 minutes.</summary>
    public TimeSpan Lifetime { get; init; } = TimeSpan.FromMinutes(5);

    /// <summary>The <c>aud</c>. Default: the organization's issuer identifier.</summary>
    public string? Audience { get; init; }

    /// <summary>The clock. Default: the system clock.</summary>
    public TimeProvider? TimeProvider { get; init; }
}

/// <summary>What <c>VerifyAuthorizationResponseAsync</c> checks a JARM response against.</summary>
public sealed record AuthorizationResponseOptions
{
    /// <summary>The client ID: the response's <c>aud</c>. Required.</summary>
    public required string ClientId { get; init; }

    /// <summary>When set, the response's <c>state</c> must be this value.</summary>
    public string? ExpectedState { get; init; }

    /// <summary>The issuer's keys, when you pin them. Default: read from the discovery document and cached.</summary>
    public Jwks? Jwks { get; init; }

    /// <summary>Leeway for <c>exp</c>. Default: 60 seconds.</summary>
    public TimeSpan ClockSkew { get; init; } = TimeSpan.FromSeconds(60);

    /// <summary>The clock. Default: the system clock.</summary>
    public TimeProvider? TimeProvider { get; init; }
}

/// <summary>
/// The parameters of a verified authorization response (JARM). On success <see cref="Code"/> and <see cref="State"/>
/// are set; when the user or LumoAuth refused, <see cref="Error"/> is set. Every claim is in <see cref="Claims"/>.
/// </summary>
public sealed record AuthorizationResponse(string? Code, string? State, string? Issuer, string? Error, string? ErrorDescription, JsonElement Claims)
{
    /// <summary>Whether the response carries an error instead of a code.</summary>
    public bool IsError => !string.IsNullOrEmpty(Error);

    private bool PrintMembers(StringBuilder builder)
    {
        builder.Append("Code = ").Append(ModelHelpers.Presence(Code)).Append(", State = ").Append(ModelHelpers.Presence(State))
            .Append(", Issuer = ").Append(Issuer).Append(", Error = ").Append(Error).Append(", ErrorDescription = ").Append(ErrorDescription);
        return true;
    }
}

/// <summary>Internal checks shared by the request models.</summary>
internal static class OAuthFlowRules
{
    internal static void RequireOneHint(BackchannelAuthenticationRequest request)
    {
        var hints = new[] { request.LoginHint, request.IdTokenHint, request.LoginHintToken }.Count(h => !string.IsNullOrWhiteSpace(h));
        if (hints != 1)
        {
            throw new LumoAuthValidationException("name the user with exactly one of LoginHint, IdTokenHint or LoginHintToken");
        }
    }
}

// ── authorization_details (RFC 9396) ─────────────────────────────────

/// <summary>
/// Rich authorization requests (RFC 9396): what a user is asked to approve, as a list of objects that each name a
/// <c>type</c>, for example <c>new { type = "payment_initiation", actions = new[] { "initiate" }, identifier = "INV-2026-11-28" }</c>.
/// The SDK checks only that the list holds objects with a non-empty string <c>type</c>; LumoAuth checks the types.
/// </summary>
public static class AuthorizationDetails
{
    /// <summary>The request and claim parameter name.</summary>
    public const string Parameter = "authorization_details";

    /// <summary>The list as a JSON array, or null when it is empty.</summary>
    /// <exception cref="LumoAuthValidationException">an entry is not an object with a non-empty string <c>type</c></exception>
    public static JsonElement? ToJson(IEnumerable<object>? details)
    {
        var list = details?.ToArray() ?? Array.Empty<object>();
        if (list.Length == 0)
        {
            return null;
        }
        var elements = list.Select(d => d is JsonElement e ? e : Internal.Json.ToElement(d)).ToArray();
        for (var i = 0; i < elements.Length; i++)
        {
            if (elements[i].ValueKind != JsonValueKind.Object
                || !elements[i].TryGetProperty("type", out var type) || type.ValueKind != JsonValueKind.String || string.IsNullOrWhiteSpace(type.GetString()))
            {
                throw new LumoAuthValidationException($"authorization_details[{i}] must be an object with a non-empty string \"type\"");
            }
        }
        return Internal.Json.ToElement(elements);
    }

    /// <summary>The list as the JSON text of a query or form parameter, or null when it is empty.</summary>
    public static string? ToParameter(IEnumerable<object>? details) => ToJson(details) is { } json ? json.GetRawText() : null;
}

/// <summary>Reads a JSON array of objects as a list of elements (unknown members kept); anything else reads as an empty list.</summary>
internal sealed class ObjectListConverter : JsonConverter<IReadOnlyList<JsonElement>>
{
    public override bool HandleNull => true;

    public override IReadOnlyList<JsonElement> Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        using var document = JsonDocument.ParseValue(ref reader);
        var value = document.RootElement;
        return value.ValueKind == JsonValueKind.Array
            ? value.EnumerateArray().Where(v => v.ValueKind == JsonValueKind.Object).Select(v => v.Clone()).ToArray()
            : Array.Empty<JsonElement>();
    }

    public override void Write(Utf8JsonWriter writer, IReadOnlyList<JsonElement> value, JsonSerializerOptions options)
    {
        writer.WriteStartArray();
        foreach (var item in value)
        {
            item.WriteTo(writer);
        }
        writer.WriteEndArray();
    }
}

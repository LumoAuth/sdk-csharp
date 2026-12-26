using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace LumoAuth.Models;

/// <summary>
/// Parameters of an authorization-code redirect.
/// <code>
/// new AuthorizationUrlRequest(clientId, "https://app.example.com/callback") { State = state, CodeChallenge = challenge }
/// </code>
/// </summary>
public sealed record AuthorizationUrlRequest(string ClientId, string RedirectUri)
{
    public const string DefaultScope = "openid profile email";

    /// <summary>Defaults to <see cref="DefaultScope"/>.</summary>
    public string? Scope { get; init; }

    /// <summary>The CSRF token echoed back to the redirect URI.</summary>
    public string? State { get; init; }

    /// <summary>Defaults to "code".</summary>
    public string? ResponseType { get; init; }

    /// <summary>Enables PKCE; the method defaults to S256.</summary>
    public string? CodeChallenge { get; init; }

    public string? CodeChallengeMethod { get; init; }

    /// <summary>The OIDC prompt parameter ("consent", "login", "none").</summary>
    public string? Prompt { get; init; }

    /// <summary>"offline" requests a refresh token.</summary>
    public string? AccessType { get; init; }

    /// <summary>
    /// The response mode, for example <c>jwt</c> or <c>query.jwt</c> for a signed response (JARM): the callback then carries
    /// one <c>response</c> parameter, which <c>VerifyAuthorizationResponseAsync</c> checks.
    /// </summary>
    public string? ResponseMode { get; init; }

    /// <summary>The OpenID Connect <c>nonce</c>, echoed in the ID token.</summary>
    public string? Nonce { get; init; }

    /// <summary>The RFC 8707 resource indicator of the API that the token is for.</summary>
    public string? Resource { get; init; }

    /// <summary>
    /// What the user is asked to approve (RFC 9396): objects with a <c>type</c>. Sent as JSON text in the URL, the pushed
    /// request and the device request, and as a JSON array claim in a request object. See <see cref="Models.AuthorizationDetails"/>.
    /// </summary>
    public IReadOnlyList<object> AuthorizationDetails { get; init; } = Array.Empty<object>();

    /// <summary>Arbitrary extra query parameters.</summary>
    public IReadOnlyDictionary<string, string> Extra { get; init; } = new Dictionary<string, string>();
}

/// <summary>An authorization-code exchange.</summary>
/// <param name="Code">the authorization code from the callback. Required.</param>
/// <param name="RedirectUri">must match the one used to obtain the code. Required.</param>
/// <param name="ClientId">the OAuth client. Required.</param>
public sealed record CodeExchangeRequest(string Code, string RedirectUri, string ClientId)
{
    /// <summary>Required for confidential clients.</summary>
    public string? ClientSecret { get; init; }

    /// <summary>The PKCE verifier matching the challenge sent to the authorization endpoint.</summary>
    public string? CodeVerifier { get; init; }

    /// <summary>
    /// How the application authenticates, instead of <see cref="ClientSecret"/> in the form: for example
    /// <see cref="ClientAuthentication.PrivateKeyJwt(string, Jose.ClientAssertionSigner, string?)"/> or
    /// <see cref="ClientAuthentication.SecretBasic"/>. Its client ID must be <see cref="ClientId"/>.
    /// </summary>
    public ClientAuthentication? Client { get; init; }

    /// <summary>
    /// The part of the approved <c>authorization_details</c> (RFC 9396) that this token is for. Null (the default) asks for
    /// all of it; an empty list for none. LumoAuth refuses entries that the person did not approve (<c>invalid_authorization_details</c>).
    /// </summary>
    public IReadOnlyList<object>? AuthorizationDetails { get; init; }

    private bool PrintMembers(StringBuilder builder)
    {
        builder.Append("Code = ").Append(ModelHelpers.Presence(Code)).Append(", RedirectUri = ").Append(RedirectUri)
            .Append(", ClientId = ").Append(ClientId).Append(", ClientSecret = ").Append(ModelHelpers.Presence(ClientSecret))
            .Append(", CodeVerifier = ").Append(ModelHelpers.Presence(CodeVerifier)).Append(", Client = ").Append(Client);
        return true;
    }
}

/// <summary>A refresh-token grant.</summary>
/// <param name="RefreshToken">the token to redeem. Required.</param>
/// <param name="ClientId">the OAuth client. Required.</param>
/// <param name="ClientSecret">required for confidential clients.</param>
public sealed record RefreshTokenRequest(string RefreshToken, string ClientId, string? ClientSecret = null)
{
    /// <summary>Optionally narrows the refreshed token; must be a subset of the original grant.</summary>
    public IReadOnlyList<string> Scopes { get; init; } = Array.Empty<string>();

    /// <summary>How the application authenticates, instead of <see cref="ClientSecret"/> in the form. Its client ID must be <see cref="ClientId"/>.</summary>
    public ClientAuthentication? Client { get; init; }

    /// <summary>
    /// Optionally narrows the refreshed token to part of the approved <c>authorization_details</c> (RFC 9396). Null (the
    /// default) keeps all of it; an empty list asks for none. Wider entries are refused (<c>invalid_authorization_details</c>).
    /// </summary>
    public IReadOnlyList<object>? AuthorizationDetails { get; init; }

    private bool PrintMembers(StringBuilder builder)
    {
        builder.Append("RefreshToken = ").Append(ModelHelpers.Presence(RefreshToken)).Append(", ClientId = ").Append(ClientId)
            .Append(", ClientSecret = ").Append(ModelHelpers.Presence(ClientSecret))
            .Append(", Scopes = [").Append(string.Join(", ", Scopes ?? Array.Empty<string>())).Append("], Client = ").Append(Client);
        return true;
    }
}

/// <summary>A token revocation.</summary>
/// <param name="Token">the access or refresh token to revoke. Required.</param>
public sealed record RevokeRequest(string Token)
{
    public const string HintAccessToken = "access_token";
    public const string HintRefreshToken = "refresh_token";

    /// <summary>"access_token" or "refresh_token".</summary>
    public string? TokenTypeHint { get; init; }

    /// <summary>Authenticates the revocation together with the secret.</summary>
    public string? ClientId { get; init; }

    public string? ClientSecret { get; init; }

    /// <summary>How the application authenticates, instead of <see cref="ClientId"/> and <see cref="ClientSecret"/> (for example <c>private_key_jwt</c>).</summary>
    public ClientAuthentication? Client { get; init; }

    public static RevokeRequest ForRefreshToken(string token, string? clientId, string? clientSecret)
        => new(token) { TokenTypeHint = HintRefreshToken, ClientId = clientId, ClientSecret = clientSecret };

    private bool PrintMembers(StringBuilder builder)
    {
        builder.Append("Token = ").Append(ModelHelpers.Presence(Token)).Append(", TokenTypeHint = ").Append(TokenTypeHint)
            .Append(", ClientId = ").Append(ClientId).Append(", ClientSecret = ").Append(ModelHelpers.Presence(ClientSecret)).Append(", Client = ").Append(Client);
        return true;
    }
}

/// <summary>An RFC 8693 token exchange.</summary>
/// <param name="SubjectToken">the token representing the principal being acted for. Required.</param>
public sealed record TokenExchangeRequest(string SubjectToken)
{
    /// <summary>The token of the party doing the acting (the agent); set it to build a delegation chain with an <c>act</c> claim.</summary>
    public string? ActorToken { get; init; }

    /// <summary>
    /// Sent as the RFC 8693 <c>audience</c> parameter. LumoAuth binds the issued token's <c>aud</c> from
    /// <see cref="Resource"/>, not from this.
    /// </summary>
    public string? Audience { get; init; }

    /// <summary>
    /// The RFC 8707 resource indicator: the absolute https URL of the API the issued token is for. It becomes
    /// the token's <c>aud</c>; without it an agent on-behalf-of token is bound to the acting agent's id.
    /// </summary>
    public string? Resource { get; init; }

    /// <summary>Optionally narrows the issued token.</summary>
    public IReadOnlyList<string> Scopes { get; init; } = Array.Empty<string>();

    /// <summary>
    /// What <see cref="SubjectToken"/> is: <see cref="Resources.AuthResource.TokenTypeAccessToken"/> (the default),
    /// <see cref="Resources.AuthResource.TokenTypeJwt"/>, <see cref="Resources.AuthResource.TokenTypeIdToken"/> or
    /// <see cref="Resources.AuthResource.TokenTypeRefreshToken"/>. The server refuses a token that does not match its declared type,
    /// and never accepts a refresh token as the subject when an agent acts on a user's behalf.
    /// </summary>
    public string? SubjectTokenType { get; init; }

    /// <summary>What <see cref="ActorToken"/> is; defaults to an access token.</summary>
    public string? ActorTokenType { get; init; }

    /// <summary>
    /// How the application authenticates at the token endpoint, for an exchange of a confidential application of
    /// its own (the application must have token exchange turned on): <see cref="ClientAuthentication.SecretBasic"/>,
    /// <see cref="ClientAuthentication.SecretPost"/> or <c>ClientAuthentication.PrivateKeyJwt</c>. Null for an
    /// agent that acts with its <see cref="ActorToken"/>.
    /// </summary>
    public ClientAuthentication? Client { get; init; }

    private bool PrintMembers(StringBuilder builder)
    {
        builder.Append("SubjectToken = ").Append(ModelHelpers.Presence(SubjectToken)).Append(", ActorToken = ").Append(ModelHelpers.Presence(ActorToken))
            .Append(", Audience = ").Append(Audience).Append(", Resource = ").Append(Resource)
            .Append(", Scopes = [").Append(string.Join(", ", Scopes ?? Array.Empty<string>())).Append(']')
            .Append(", SubjectTokenType = ").Append(SubjectTokenType).Append(", ActorTokenType = ").Append(ActorTokenType)
            .Append(", Client = ").Append(Client);
        return true;
    }
}

/// <summary>The consent redirect a user follows to let an agent act on their behalf.</summary>
/// <param name="ClientId">the client ID of the APPLICATION that the person signs in to. Required. LumoAuth refuses an agent's
/// <c>agt_…</c> ID here; <c>DelegationChain</c> with a <c>ConsentApplication</c> builds the whole flow, with PKCE.</param>
/// <param name="RedirectUri">where consent returns the user. Required.</param>
public sealed record ConsentUrlRequest(string ClientId, string RedirectUri)
{
    public static readonly IReadOnlyList<string> DefaultScopes = new[] { "documents:read" };

    private readonly IReadOnlyList<string> _scopes = DefaultScopes;

    /// <summary>The scopes being requested; defaults to <see cref="DefaultScopes"/> (<c>documents:read</c>).</summary>
    public IReadOnlyList<string> Scopes
    {
        get => _scopes;
        init => _scopes = value is { Count: > 0 } ? value : DefaultScopes;
    }

    /// <summary>The CSRF token echoed back to the redirect URI.</summary>
    public string? State { get; init; }
}

/// <summary>An OAuth 2.1 token endpoint response.</summary>
public sealed record TokenResponse
{
    [JsonPropertyName("access_token")] public string AccessToken { get; init; } = "";
    [JsonPropertyName("refresh_token")] public string? RefreshToken { get; init; }
    [JsonPropertyName("id_token")] public string? IdToken { get; init; }
    [JsonPropertyName("token_type")] public string? TokenType { get; init; }
    [JsonPropertyName("expires_in")] public int ExpiresIn { get; init; }
    [JsonPropertyName("scope")] public string? Scope { get; init; }
    [JsonPropertyName("issued_token_type")] public string? IssuedTokenType { get; init; }

    /// <summary>What the user approved (RFC 9396), when LumoAuth names it in the token answer; every member kept.</summary>
    [JsonPropertyName("authorization_details"), JsonConverter(typeof(ObjectListConverter))] public IReadOnlyList<JsonElement> AuthorizationDetails { get; init; } = Array.Empty<JsonElement>();

    /// <summary>The granted scopes, split on whitespace.</summary>
    public IReadOnlyList<string> Scopes => ModelHelpers.SplitScopes(Scope);

    private bool PrintMembers(StringBuilder builder)
    {
        builder.Append("AccessToken = ").Append(ModelHelpers.Presence(AccessToken)).Append(", RefreshToken = ").Append(ModelHelpers.Presence(RefreshToken))
            .Append(", IdToken = ").Append(ModelHelpers.Presence(IdToken)).Append(", TokenType = ").Append(TokenType)
            .Append(", ExpiresIn = ").Append(ExpiresIn).Append(", Scope = ").Append(Scope).Append(", IssuedTokenType = ").Append(IssuedTokenType);
        if (AuthorizationDetails is { Count: > 0 })
        {
            builder.Append(", AuthorizationDetails = ").Append(AuthorizationDetails.Count);
        }
        return true;
    }
}

/// <summary>
/// The answer of <c>lumo.Auth.RequestWorkloadGrantAsync</c>: a Workload Authorization Grant
/// (draft-carleton-workload-authz-grant-02). <see cref="Grant"/> is a signed statement (a JWT with <c>typ</c>
/// <c>oauth-wag+jwt</c>) that names the agent at one authorization server. It is not an access token: present it at
/// that server's token endpoint with <c>lumo.Auth.RedeemWorkloadGrantAsync</c>. It is valid for a few minutes and
/// works once, so do not keep it. <c>ToString()</c> shows whether the grant is present, never its value.
/// </summary>
/// <param name="Grant">The grant. A credential: never log it.</param>
/// <param name="ExpiresIn">The lifetime of the grant in seconds, or null when LumoAuth did not state it.</param>
/// <param name="Scope">The scopes that LumoAuth asserted in the grant, separated by spaces, when the organization lists scopes for that server; otherwise null.</param>
/// <param name="Audience">The authorization server that the grant was requested for, exactly as the caller named it.</param>
public sealed record WorkloadGrant(string Grant, int? ExpiresIn = null, string? Scope = null, string Audience = "")
{
    /// <summary>The scopes of <see cref="Scope"/>, split on whitespace.</summary>
    public IReadOnlyList<string> Scopes => ModelHelpers.SplitScopes(Scope);

    private bool PrintMembers(StringBuilder builder)
    {
        builder.Append("Grant = ").Append(ModelHelpers.Presence(Grant)).Append(", ExpiresIn = ").Append(ExpiresIn)
            .Append(", Scope = ").Append(Scope).Append(", Audience = ").Append(Audience);
        return true;
    }
}

/// <summary>
/// An identity assertion (ID-JAG): a signed statement about a user that names the authorization server of another
/// application. It is a grant, not an access token: present it once with
/// <c>lumo.Auth.RedeemIdentityAssertionAsync</c>, and never send it as a bearer token.
/// </summary>
/// <param name="Assertion">The assertion.</param>
/// <param name="ExpiresIn">Its lifetime in seconds, when LumoAuth names it.</param>
/// <param name="Scope">The scope that the assertion carries, when LumoAuth names it.</param>
/// <param name="Audience">The audience that was asked for.</param>
public sealed record IdentityAssertion(string Assertion, int? ExpiresIn = null, string? Scope = null, string Audience = "")
{
    /// <summary>The scopes of <see cref="Scope"/>, split on whitespace.</summary>
    public IReadOnlyList<string> Scopes => ModelHelpers.SplitScopes(Scope);

    private bool PrintMembers(StringBuilder builder)
    {
        builder.Append("Assertion = ").Append(ModelHelpers.Presence(Assertion)).Append(", ExpiresIn = ").Append(ExpiresIn)
            .Append(", Scope = ").Append(Scope).Append(", Audience = ").Append(Audience);
        return true;
    }
}

/// <summary>
/// A transaction token: a signed JWT that lasts 300 seconds and carries the user, the scope, the purpose and the
/// requesting workload through a call chain. It is not an access token: send <see cref="Token"/> in a header of its
/// own, such as <c>Txn-Token</c>, never as a bearer token.
/// </summary>
/// <param name="Token">The transaction token.</param>
/// <param name="ExpiresIn">Its lifetime in seconds, when LumoAuth names it.</param>
/// <param name="IssuedTokenType">Always <c>AuthResource.TransactionTokenType</c>.</param>
public sealed record TransactionToken(string Token, int? ExpiresIn = null, string IssuedTokenType = "urn:ietf:params:oauth:token-type:txn_token")
{
    private bool PrintMembers(StringBuilder builder)
    {
        builder.Append("Token = ").Append(ModelHelpers.Presence(Token)).Append(", ExpiresIn = ").Append(ExpiresIn)
            .Append(", IssuedTokenType = ").Append(IssuedTokenType);
        return true;
    }
}

/// <summary>
/// An OIDC UserInfo response. Agent principals additionally carry <see cref="Capabilities"/> and
/// <see cref="BudgetPolicy"/>; every other claim is in <see cref="Raw"/>.
/// </summary>
public sealed record UserInfo : IRawPayload<UserInfo>
{
    [JsonPropertyName("sub")] public string? Sub { get; init; }
    [JsonPropertyName("email")] public string? Email { get; init; }
    [JsonPropertyName("email_verified")] public bool EmailVerified { get; init; }
    [JsonPropertyName("name")] public string? Name { get; init; }
    [JsonPropertyName("given_name")] public string? GivenName { get; init; }
    [JsonPropertyName("family_name")] public string? FamilyName { get; init; }
    [JsonPropertyName("picture")] public string? Picture { get; init; }
    [JsonPropertyName("preferred_username")] public string? PreferredUsername { get; init; }
    [JsonPropertyName("roles")] public IReadOnlyList<string> Roles { get; init; } = Array.Empty<string>();
    [JsonPropertyName("agent_id")] public string? AgentId { get; init; }
    [JsonPropertyName("client_id")] public string? ClientId { get; init; }
    [JsonPropertyName("capabilities")] public IReadOnlyList<string> Capabilities { get; init; } = Array.Empty<string>();
    [JsonPropertyName("budget_policy")] public AgentBudget? BudgetPolicy { get; init; }
    [JsonIgnore] public JsonElement Raw { get; init; }

    public UserInfo WithRaw(JsonElement raw) => this with { Raw = raw };

    /// <summary>True for agent principals (the response carries an agent_id).</summary>
    public bool IsAgent => !string.IsNullOrEmpty(AgentId);

    /// <summary>Any claim by name, including ones not modelled as a property; null when absent.</summary>
    public JsonElement? Claim(string name)
    {
        return Raw.ValueKind == JsonValueKind.Object && Raw.TryGetProperty(name, out var value) ? value : null;
    }

    private bool PrintMembers(System.Text.StringBuilder builder) => ModelHelpers.PrintWithoutJson(this, builder);
}

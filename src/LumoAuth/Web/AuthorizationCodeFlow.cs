using LumoAuth.Errors;
using LumoAuth.Models;

namespace LumoAuth.Web;

/// <summary>
/// The OAuth 2.1 Authorization Code + PKCE flow as framework-neutral steps, for web apps that do
/// not use the ASP.NET Core OpenID Connect handler (minimal APIs with their own session store,
/// Blazor Server, desktop apps with a loopback listener).
/// <code>
/// var flow = new AuthorizationCodeFlow(lumo, clientId, "https://app.example.com/auth/callback") { ClientSecret = clientSecret };
///
/// // GET /auth/login
/// PendingLogin login = flow.Start("/dashboard");
/// session.Set("lumo_login", login);          // keep it server-side
/// return Results.Redirect(login.AuthorizationUrl);
///
/// // GET /auth/callback?code=...&amp;state=...
/// SignedIn user = await flow.CompleteAsync(session.Get("lumo_login"), request.Query);
/// session.Set("lumo_user", user);
/// return Results.Redirect(login.ReturnTo);
/// </code>
/// <para>For a FAPI 2 application, set <see cref="Client"/> (<c>private_key_jwt</c>), <see cref="UsePushedAuthorization"/>,
/// <see cref="RequestObjectKey"/> (a signed request object), <see cref="ResponseMode"/> <c>jwt</c> (a signed answer) and
/// <see cref="Dpop"/>, and start the login with <see cref="StartAsync"/>.</para>
/// </summary>
public sealed class AuthorizationCodeFlow
{
    /// <summary>The per-login state carried across the redirect. Store it server-side; it holds the PKCE verifier.</summary>
    public sealed record PendingLogin(string State, string CodeVerifier, string RedirectUri, string ReturnTo, string AuthorizationUrl)
    {
        /// <summary>The state and the verifier show as present or absent, and the authorization URL without its query.</summary>
        private bool PrintMembers(System.Text.StringBuilder builder)
        {
            var address = AuthorizationUrl is null ? null : AuthorizationUrl.Split('?')[0];
            builder.Append("State = ").Append(ModelHelpers.Presence(State)).Append(", CodeVerifier = ").Append(ModelHelpers.Presence(CodeVerifier))
                .Append(", RedirectUri = ").Append(RedirectUri).Append(", ReturnTo = ").Append(ReturnTo).Append(", AuthorizationUrl = ").Append(address);
            return true;
        }
    }

    /// <summary>A signed-in user: their UserInfo claims and the tokens issued for them.</summary>
    public sealed record SignedIn(UserInfo User, TokenResponse Tokens, DateTimeOffset? ExpiresAt)
    {
        public bool Expired => ExpiresAt is { } at && DateTimeOffset.UtcNow > at;
    }

    private readonly LumoAuthClient _lumo;
    private readonly string _clientId;
    private readonly string _redirectUri;

    public AuthorizationCodeFlow(LumoAuthClient lumo, string clientId, string redirectUri)
    {
        _lumo = lumo ?? throw new LumoAuthConfigException("a LumoAuthClient is required");
        if (string.IsNullOrWhiteSpace(clientId))
        {
            throw new LumoAuthConfigException("clientId is required");
        }
        if (string.IsNullOrWhiteSpace(redirectUri))
        {
            throw new LumoAuthConfigException("redirectUri is required and must match a redirect URI registered on the OAuth client");
        }
        _clientId = clientId;
        _redirectUri = redirectUri;
    }

    /// <summary>Required for confidential clients; omit for public ones, which rely on PKCE alone.</summary>
    public string? ClientSecret { get; init; }

    /// <summary>
    /// How the application authenticates, instead of <see cref="ClientSecret"/>: for example
    /// <c>ClientAuthentication.PrivateKeyJwt(clientId, signer)</c>. Used for the pushed request, the code exchange, the
    /// refresh and the revocation; a new assertion is signed for every attempt.
    /// </summary>
    public ClientAuthentication? Client { get; init; }

    /// <summary>Defaults to <c>openid profile email</c>.</summary>
    public string Scope { get; init; } = AuthorizationUrlRequest.DefaultScope;

    /// <summary>Push each login to LumoAuth first (PAR, RFC 9126): start it with <see cref="StartAsync"/>. The URL then carries only <c>client_id</c> and <c>request_uri</c>.</summary>
    public bool UsePushedAuthorization { get; init; }

    /// <summary>The application's key for a signed request object (JAR); needs <see cref="UsePushedAuthorization"/>.</summary>
    public Jose.JwtSigningKey? RequestObjectKey { get; init; }

    /// <summary>
    /// The response mode. <c>jwt</c>, <c>query.jwt</c> or <c>form_post.jwt</c> ask for a signed answer (JARM):
    /// <see cref="CompleteAsync"/> verifies it before it uses the code and the state, and refuses an unsigned answer.
    /// With a <c>form_post</c> mode, pass the posted form to <see cref="CompleteAsync"/>.
    /// </summary>
    public string? ResponseMode { get; init; }

    /// <summary>
    /// A DPoP signer: the pushed request, the code exchange, the refresh and UserInfo carry proofs, so the user's tokens
    /// are bound to its key; <see cref="ClientFor"/> uses it too. A <c>use_dpop_nonce</c> answer is retried once, with a new
    /// client assertion.
    /// </summary>
    public Jose.IDpopProofProvider? Dpop { get; init; }

    /// <summary>What each login asks the user to approve (RFC 9396), unless <see cref="StartAsync"/> names other entries.</summary>
    public IReadOnlyList<object> AuthorizationDetails { get; init; } = Array.Empty<object>();

    private bool SignedAnswers => ResponseMode?.EndsWith("jwt", StringComparison.OrdinalIgnoreCase) == true;

    /// <summary>The client for the token calls: no credential, the DPoP signer.</summary>
    private LumoAuthClient TokenClient => _tokenClient ??= _lumo.ForTokenCalls(Dpop);

    private LumoAuthClient? _tokenClient;

    /// <summary>
    /// Starts a login: generates PKCE and state and builds the authorization URL. <paramref name="returnTo"/> is sanitised
    /// against open redirects. A flow with <see cref="UsePushedAuthorization"/> needs <see cref="StartAsync"/>.
    /// </summary>
    /// <exception cref="LumoAuthConfigException">the flow pushes its requests</exception>
    public PendingLogin Start(string? returnTo = null)
    {
        if (UsePushedAuthorization || RequestObjectKey is not null)
        {
            throw new LumoAuthConfigException("this flow pushes its authorization requests: start the login with StartAsync");
        }
        var (pkce, state, request) = NewRequest(null);
        return new PendingLogin(state, pkce.Verifier, _redirectUri, SanitizeReturnTo(returnTo, "/"), _lumo.Auth.AuthorizationUrl(request));
    }

    /// <summary>
    /// Starts a login like <see cref="Start"/>, and with <see cref="UsePushedAuthorization"/> pushes it first (signed with
    /// <see cref="RequestObjectKey"/> when set, authenticated with <see cref="Client"/> or the secret, with a DPoP proof when
    /// <see cref="Dpop"/> is set). <paramref name="authorizationDetails"/> replaces the flow's
    /// <see cref="AuthorizationDetails"/> for this login.
    /// </summary>
    public async Task<PendingLogin> StartAsync(string? returnTo = null, IReadOnlyList<object>? authorizationDetails = null, CancellationToken cancellationToken = default)
    {
        if (RequestObjectKey is not null && !UsePushedAuthorization)
        {
            throw new LumoAuthConfigException("a signed request object is pushed: set UsePushedAuthorization");
        }
        var (pkce, state, request) = NewRequest(authorizationDetails);
        string url;
        if (UsePushedAuthorization)
        {
            var client = Authentication();
            var pushed = RequestObjectKey is { } key
                ? await TokenClient.Auth.PushAuthorizationRequestAsync(_clientId, _lumo.Auth.CreateRequestObject(request, new RequestObjectOptions { Key = key }), client, cancellationToken).ConfigureAwait(false)
                : await TokenClient.Auth.PushAuthorizationRequestAsync(request, client, cancellationToken).ConfigureAwait(false);
            url = _lumo.Auth.AuthorizationUrl(_clientId, pushed.RequestUri);
        }
        else
        {
            url = _lumo.Auth.AuthorizationUrl(request);
        }
        return new PendingLogin(state, pkce.Verifier, _redirectUri, SanitizeReturnTo(returnTo, "/"), url);
    }

    private (Pkce.Pair Pkce, string State, AuthorizationUrlRequest Request) NewRequest(IReadOnlyList<object>? authorizationDetails)
    {
        var pkce = Pkce.Generate();
        var state = Pkce.RandomToken(32);
        var request = new AuthorizationUrlRequest(_clientId, _redirectUri)
        {
            Scope = string.IsNullOrWhiteSpace(Scope) ? AuthorizationUrlRequest.DefaultScope : Scope,
            State = state,
            CodeChallenge = pkce.Challenge,
            ResponseMode = string.IsNullOrWhiteSpace(ResponseMode) ? null : ResponseMode,
            AuthorizationDetails = authorizationDetails ?? AuthorizationDetails,
        };
        return (pkce, state, request);
    }

    /// <summary>The client authentication of the token calls: <see cref="Client"/>, else the secret, else a public client.</summary>
    private ClientAuthentication Authentication()
        => Client ?? (string.IsNullOrWhiteSpace(ClientSecret) ? ClientAuthentication.PublicClient(_clientId) : ClientAuthentication.SecretPost(_clientId, ClientSecret));

    /// <summary>
    /// Completes a login from the callback's parameters (the query, or the posted form for a <c>form_post</c> mode): checks
    /// the error and state parameters, exchanges the code, and fetches the user's claims. With a <c>*.jwt</c>
    /// <see cref="ResponseMode"/> the signed <c>response</c> is verified first (signature, <c>iss</c>, <c>aud</c>, <c>exp</c>,
    /// state) and its code and state are used; an unsigned answer is refused. Otherwise an <c>iss</c> parameter must name the
    /// organization's issuer (RFC 9207).
    /// </summary>
    /// <exception cref="LumoAuthAuthenticationException">the provider reported an error or the state does not match</exception>
    /// <exception cref="Errors.LumoAuthTokenException">the signed answer is refused</exception>
    public async Task<SignedIn> CompleteAsync(PendingLogin? pending, IReadOnlyDictionary<string, string?> callbackParams, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(callbackParams);
        if (pending is null)
        {
            throw LumoAuthAuthenticationException.Local("no login in progress");
        }
        callbackParams.TryGetValue("response", out var signed);
        if (SignedAnswers || !string.IsNullOrEmpty(signed))
        {
            if (string.IsNullOrEmpty(signed))
            {
                throw new LumoAuthTokenException("the authorization response is not signed, but the flow asks for a signed one (JARM)", LumoAuthTokenException.Reasons.Missing);
            }
            var verified = await _lumo.Auth.VerifyAuthorizationResponseAsync(signed, new AuthorizationResponseOptions { ClientId = _clientId, ExpectedState = pending.State }, cancellationToken).ConfigureAwait(false);
            var parameters = new Dictionary<string, string?>(StringComparer.Ordinal)
            {
                ["code"] = verified.Code, ["state"] = verified.State, ["iss"] = verified.Issuer, ["error"] = verified.Error, ["error_description"] = verified.ErrorDescription,
            };
            callbackParams = parameters;
        }
        else if (callbackParams.TryGetValue("iss", out var iss) && !string.IsNullOrEmpty(iss) && iss.TrimEnd('/') != _lumo.Issuer.TrimEnd('/'))
        {
            throw LumoAuthAuthenticationException.Local("the authorization response comes from another issuer (iss)", "invalid_issuer");
        }
        callbackParams.TryGetValue("error", out var error);
        if (!string.IsNullOrWhiteSpace(error))
        {
            callbackParams.TryGetValue("error_description", out var description);
            throw LumoAuthAuthenticationException.Local(error + (string.IsNullOrEmpty(description) ? "" : ": " + description), error);
        }
        callbackParams.TryGetValue("code", out var code);
        callbackParams.TryGetValue("state", out var state);
        if (string.IsNullOrWhiteSpace(code) || string.IsNullOrWhiteSpace(state))
        {
            throw new LumoAuthValidationException("missing code or state");
        }
        if (state != pending.State)
        {
            throw LumoAuthAuthenticationException.Local("CSRF state mismatch");
        }
        var tokens = await TokenClient.Auth.ExchangeCodeAsync(new CodeExchangeRequest(code, pending.RedirectUri, _clientId)
        {
            ClientSecret = Client is null ? ClientSecret : null,
            Client = Client,
            CodeVerifier = pending.CodeVerifier,
        }, cancellationToken).ConfigureAwait(false);
        var user = await UserInfoAsync(tokens, cancellationToken).ConfigureAwait(false);
        return new SignedIn(user, tokens, Expiry(tokens));
    }

    /// <summary>UserInfo with the new token: with the DPoP scheme and a proof when the token is bound.</summary>
    private async Task<UserInfo> UserInfoAsync(TokenResponse tokens, CancellationToken cancellationToken)
    {
        if (Dpop is not null && string.Equals(tokens.TokenType, Jose.DpopProofSigner.Scheme, StringComparison.OrdinalIgnoreCase))
        {
            using var asUser = _lumo.WithAccessToken(tokens.AccessToken, Dpop);
            return await asUser.Auth.UserInfoAsync(null, cancellationToken).ConfigureAwait(false);
        }
        return await _lumo.Auth.UserInfoAsync(tokens.AccessToken, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Renews an expired session's access token with its refresh token; null when there is nothing to refresh.</summary>
    public Task<SignedIn?> RefreshAsync(SignedIn? session, CancellationToken cancellationToken = default)
        => RefreshAsync(session, null, cancellationToken);

    /// <summary>
    /// Renews the session's access token for part of what the person approved: <paramref name="authorizationDetails"/>
    /// (RFC 9396) narrows the new token; null keeps all of it, an empty list asks for none.
    /// </summary>
    public async Task<SignedIn?> RefreshAsync(SignedIn? session, IReadOnlyList<object>? authorizationDetails, CancellationToken cancellationToken = default)
    {
        if (session is null || string.IsNullOrEmpty(session.Tokens.RefreshToken))
        {
            return null;
        }
        var request = new RefreshTokenRequest(session.Tokens.RefreshToken, _clientId, Client is null ? ClientSecret : null) { Client = Client, AuthorizationDetails = authorizationDetails };
        var refreshed = await TokenClient.Auth.RefreshTokenAsync(request, cancellationToken).ConfigureAwait(false);
        if (string.IsNullOrEmpty(refreshed.RefreshToken))
        {
            refreshed = refreshed with { RefreshToken = session.Tokens.RefreshToken };
        }
        // LumoAuth may answer a refresh without an ID token: keep the sign-in's one for the sign-out (id_token_hint).
        if (string.IsNullOrEmpty(refreshed.IdToken))
        {
            refreshed = refreshed with { IdToken = session.Tokens.IdToken };
        }
        return new SignedIn(session.User, refreshed, Expiry(refreshed));
    }

    /// <summary>Best-effort server-side revocation of a session's refresh token, for sign-out. Never throws.</summary>
    public async Task RevokeAsync(SignedIn? session, CancellationToken cancellationToken = default)
    {
        if (session is null || string.IsNullOrEmpty(session.Tokens.RefreshToken))
        {
            return;
        }
        try
        {
            var revoke = Client is null
                ? RevokeRequest.ForRefreshToken(session.Tokens.RefreshToken, _clientId, ClientSecret)
                : new RevokeRequest(session.Tokens.RefreshToken) { TokenTypeHint = RevokeRequest.HintRefreshToken, Client = Client };
            await _lumo.Auth.RevokeAsync(revoke, cancellationToken).ConfigureAwait(false);
        }
        catch (LumoAuthException)
        {
            // A failure here must not strand the user in a session they asked to end.
        }
    }

    /// <summary>
    /// A client authenticated as the signed-in user, so authorization checks run under their identity. With
    /// <see cref="Dpop"/> and a DPoP-bound token it sends the token with the DPoP scheme and a proof.
    /// </summary>
    public LumoAuthClient ClientFor(SignedIn session)
    {
        ArgumentNullException.ThrowIfNull(session);
        var bound = Dpop is not null && string.Equals(session.Tokens.TokenType, Jose.DpopProofSigner.Scheme, StringComparison.OrdinalIgnoreCase);
        return bound ? _lumo.WithAccessToken(session.Tokens.AccessToken, Dpop) : _lumo.WithAccessToken(session.Tokens.AccessToken);
    }

    /// <summary>Blocks open redirects through a return-to parameter: only same-origin absolute paths pass.</summary>
    public static string SanitizeReturnTo(string? value, string fallback)
    {
        // Browsers read a backslash as a slash and drop tabs and line breaks, so "/\evil.com" and "/<tab>/evil.com"
        // both lead to evil.com.
        if (value is null || !value.StartsWith('/') || value.StartsWith("//", StringComparison.Ordinal)
            || value.Any(c => c == '\\' || char.IsControl(c)))
        {
            return fallback;
        }
        return value;
    }

    private static DateTimeOffset? Expiry(TokenResponse tokens) => tokens.ExpiresIn > 0 ? DateTimeOffset.UtcNow.AddSeconds(tokens.ExpiresIn) : null;
}

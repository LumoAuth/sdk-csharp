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

    /// <summary>Defaults to <c>openid profile email</c>.</summary>
    public string Scope { get; init; } = AuthorizationUrlRequest.DefaultScope;

    /// <summary>Starts a login: generates PKCE and state and builds the authorization URL. <paramref name="returnTo"/> is sanitised against open redirects.</summary>
    public PendingLogin Start(string? returnTo = null)
    {
        var pkce = Pkce.Generate();
        var state = Pkce.RandomToken(32);
        var url = _lumo.Auth.AuthorizationUrl(new AuthorizationUrlRequest(_clientId, _redirectUri)
        {
            Scope = string.IsNullOrWhiteSpace(Scope) ? AuthorizationUrlRequest.DefaultScope : Scope,
            State = state,
            CodeChallenge = pkce.Challenge,
        });
        return new PendingLogin(state, pkce.Verifier, _redirectUri, SanitizeReturnTo(returnTo, "/"), url);
    }

    /// <summary>
    /// Completes a login from the callback's query parameters: checks the error and state
    /// parameters, exchanges the code, and fetches the user's claims.
    /// </summary>
    /// <exception cref="LumoAuthAuthenticationException">the provider reported an error or the state does not match</exception>
    public async Task<SignedIn> CompleteAsync(PendingLogin? pending, IReadOnlyDictionary<string, string?> callbackParams, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(callbackParams);
        if (pending is null)
        {
            throw LumoAuthAuthenticationException.Local("no login in progress");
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
        var tokens = await _lumo.Auth.ExchangeCodeAsync(new CodeExchangeRequest(code, pending.RedirectUri, _clientId)
        {
            ClientSecret = ClientSecret,
            CodeVerifier = pending.CodeVerifier,
        }, cancellationToken).ConfigureAwait(false);
        var user = await _lumo.Auth.UserInfoAsync(tokens.AccessToken, cancellationToken).ConfigureAwait(false);
        return new SignedIn(user, tokens, Expiry(tokens));
    }

    /// <summary>Renews an expired session's access token with its refresh token; null when there is nothing to refresh.</summary>
    public async Task<SignedIn?> RefreshAsync(SignedIn? session, CancellationToken cancellationToken = default)
    {
        if (session is null || string.IsNullOrEmpty(session.Tokens.RefreshToken))
        {
            return null;
        }
        var refreshed = await _lumo.Auth.RefreshTokenAsync(new RefreshTokenRequest(session.Tokens.RefreshToken, _clientId, ClientSecret), cancellationToken).ConfigureAwait(false);
        if (string.IsNullOrEmpty(refreshed.RefreshToken))
        {
            refreshed = refreshed with { RefreshToken = session.Tokens.RefreshToken };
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
            await _lumo.Auth.RevokeAsync(RevokeRequest.ForRefreshToken(session.Tokens.RefreshToken, _clientId, ClientSecret), cancellationToken).ConfigureAwait(false);
        }
        catch (LumoAuthException)
        {
            // A failure here must not strand the user in a session they asked to end.
        }
    }

    /// <summary>A client authenticated as the signed-in user, so authorization checks run under their identity.</summary>
    public LumoAuthClient ClientFor(SignedIn session)
    {
        ArgumentNullException.ThrowIfNull(session);
        return _lumo.WithAccessToken(session.Tokens.AccessToken);
    }

    /// <summary>Blocks open redirects through a return-to parameter: only same-origin absolute paths pass.</summary>
    public static string SanitizeReturnTo(string? value, string fallback)
    {
        if (value is null || !value.StartsWith('/') || value.StartsWith("//", StringComparison.Ordinal) || value.StartsWith("/\\", StringComparison.Ordinal))
        {
            return fallback;
        }
        return value;
    }

    private static DateTimeOffset? Expiry(TokenResponse tokens) => tokens.ExpiresIn > 0 ? DateTimeOffset.UtcNow.AddSeconds(tokens.ExpiresIn) : null;
}

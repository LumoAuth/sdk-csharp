using System.Collections.Concurrent;
using System.Text.Json;
using LumoAuth.Errors;
using LumoAuth.Internal;
using LumoAuth.Models;
using LumoAuth.Resources;
using LumoAuth.Web;

namespace LumoAuth;

/// <summary>
/// Manages RFC 8693 token exchange for agents acting on behalf of users: the Chain of Agency. It
/// tracks one delegation per session ID through the full lifecycle:
/// <list type="number">
///   <item><b>User consent</b>: the person signs in to an APPLICATION of the organization and consents
///     (<see cref="ConsentUrl"/> then <c>HandleConsentCallbackAsync</c>, with a <see cref="ConsentApplication"/>),
///     or you register a token of the person that you already hold (<see cref="SetUserToken"/>). An agent never starts
///     a sign-in: LumoAuth refuses an agent's client ID at the authorization endpoint.</item>
///   <item><b>Token exchange</b>: <see cref="ExchangeAsync"/> combines the user's token (subject)
///     with the agent's (actor) into a delegated token carrying an <c>act</c> claim.</item>
///   <item><b>Delegated requests</b>: <see cref="RequestAsync{T}(string, string, string, object?, CancellationToken)"/> calls APIs as "agent acting for user".</item>
///   <item><b>Nested delegation</b>: <see cref="DelegateToSubAgentAsync"/> adds a link to the chain.</item>
///   <item><b>Revocation</b>: <see cref="RevokeAsync"/> ends the person's grant as the application.</item>
/// </list>
/// <code>
/// var chain = new DelegationChain(agent, new ConsentApplication(appClientId, "https://app.example.com/callback", appClientSecret));
/// string url = chain.ConsentUrl("session-1", ["documents:read"]);
/// // ... the person signs in and consents; your callback receives `code` and `state` ...
/// await chain.HandleConsentCallbackAsync("session-1", code, state);
/// var docs = await chain.RequestAsync&lt;JsonElement?&gt;("session-1", "GET", "/orgs/acme/api/v1/documents");
/// </code>
/// A <c>DelegationChain</c> is safe for concurrent use.
/// </summary>
public sealed class DelegationChain
{
    /// <summary>
    /// A session's delegated token and the scopes that it was asked with, so that its renewal asks for the same ones.
    /// It is stored only while the session still holds the person's tokens that it was made from: after a revocation or
    /// a new user token, an exchange that was under way adds nothing.
    /// </summary>
    private sealed record DelegatedToken(string AccessToken, IReadOnlyList<string>? Scopes, DateTimeOffset? RenewAt)
    {
        public bool Current => RenewAt is not { } at || DateTimeOffset.UtcNow < at;

        public override string ToString() => $"DelegatedToken {{ AccessToken = present, RenewAt = {RenewAt} }}";
    }

    private sealed record UserTokens(string AccessToken, string? RefreshToken, DateTimeOffset? ExpiresAt, IReadOnlyList<string> Scopes)
    {
        public static UserTokens Of(TokenResponse token)
        {
            var expiresIn = token.ExpiresIn > 0 ? TimeSpan.FromSeconds(token.ExpiresIn) : TimeSpan.FromHours(1);
            return new UserTokens(token.AccessToken, token.RefreshToken, DateTimeOffset.UtcNow + expiresIn, token.Scopes);
        }

        public bool Expired => ExpiresAt is { } at && DateTimeOffset.UtcNow > at;

        public override string ToString()
            => $"UserTokens {{ AccessToken = {ModelHelpers.Presence(AccessToken)}, RefreshToken = {ModelHelpers.Presence(RefreshToken)}, ExpiresAt = {ExpiresAt}, Scopes = [{string.Join(", ", Scopes ?? Array.Empty<string>())}] }}";
    }

    /// <summary>A consent that <see cref="ConsentUrl"/> started: the PKCE verifier and the state of its URL.</summary>
    private sealed record PendingConsent(string Verifier, string State)
    {
        public override string ToString() => "PendingConsent { Verifier = present, State = present }";
    }

    private readonly IConfidentialClient _agent;
    private readonly ConsentApplication? _application;
    private readonly ConcurrentDictionary<string, PendingConsent> _pendingConsents = new(StringComparer.Ordinal);
    private readonly LumoAuthClient _client;
    private readonly DelegationResource _resource;
    private readonly ConcurrentDictionary<string, UserTokens> _userTokens = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, DelegatedToken> _delegatedTokens = new(StringComparer.Ordinal);

    /// <summary>Held for each change of a session's tokens, so that a check and the write after it are one step.</summary>
    private readonly object _sessions = new();

    /// <summary>The consent of a session that is being redeemed now. A revocation removes it, and the answer is then dropped.</summary>
    private readonly ConcurrentDictionary<string, object> _redemptions = new(StringComparer.Ordinal);

    /// <summary>
    /// A chain over an authenticated agent, for tokens of the person that you register with <see cref="SetUserToken"/>.
    /// Without an application there is no consent flow and no renewal, and <see cref="RevokeAsync"/> only forgets
    /// local state.
    /// </summary>
    public DelegationChain(IConfidentialClient agent) : this(agent, (ConsentApplication?)null)
    {
    }

    /// <summary>
    /// The earlier chain over an agent and a redirect URI. It cannot run the consent flow: it built the authorization
    /// URL with the agent's client ID, which LumoAuth refuses ("Unknown Application"), and it redeemed the code with the
    /// agent's credentials. <see cref="ConsentUrl"/> now throws <see cref="LumoAuthConfigException"/> for it, and
    /// <see cref="RevokeAsync"/> only forgets local state.
    /// </summary>
    [Obsolete("An agent cannot start a sign-in. Use new DelegationChain(agent, new ConsentApplication(...)) with the person's application, or new DelegationChain(agent) with SetUserToken.")]
    public DelegationChain(IConfidentialClient agent, string? redirectUri) : this(agent, (ConsentApplication?)null)
    {
    }

    /// <summary>
    /// A chain over an authenticated agent whose consent flow runs through <paramref name="application"/>: the person
    /// signs in to it and consents, and the application redeems the code, renews the person's token and revokes the
    /// grant. The agent's own credentials play no part in that.
    /// </summary>
    public DelegationChain(IConfidentialClient agent, ConsentApplication? application)
    {
        _agent = agent ?? throw new LumoAuthConfigException("an agent is required");
        (agent as LumoAgent)?.RequireOAuthCredential("DelegationChain");
        _application = application;
        _client = new LumoAuthClient(new LumoAuthOptions
        {
            BaseUrl = agent.BaseUrl,
            OrgId = agent.OrgId,
            CustomDomain = agent.CustomDomain,
            CredentialOptional = true,
            IgnoreEnvironmentApiKey = true,
            HttpClient = (agent as LumoAgent)?.Client.Transport.HttpClient,
        });
        _resource = _client.Delegation;
    }

    // ── Step 1: user consent ──────────────────────────────────────────

    /// <summary>
    /// The URL where the person signs in to the application and lets the agent act for them: the application's client
    /// ID and redirect URI, <c>openid</c>, the agent's <paramref name="scopes"/> (each must be a capability of the agent
    /// and one of the application's allowed scopes), <c>offline_access</c> unless the application says otherwise, PKCE
    /// (S256) and a random <c>state</c> (or yours). <paramref name="sessionId"/> correlates the consent with the later exchange.
    /// </summary>
    /// <exception cref="LumoAuthConfigException">the chain has no <see cref="ConsentApplication"/></exception>
    public string ConsentUrl(string sessionId, IEnumerable<string>? scopes = null, string? state = null)
    {
        RequireSession(sessionId);
        var app = RequireApplication("the consent flow");
        var effectiveState = string.IsNullOrWhiteSpace(state) ? Pkce.RandomToken(24) : state;
        var pkce = Pkce.Generate();
        _pendingConsents[sessionId] = new PendingConsent(pkce.Verifier, effectiveState);
        var requested = new List<string> { "openid" };
        foreach (var scope in scopes ?? Array.Empty<string>())
        {
            if (!string.IsNullOrWhiteSpace(scope) && !requested.Contains(scope, StringComparer.Ordinal))
            {
                requested.Add(scope);
            }
        }
        if (app.OfflineAccess && !requested.Contains("offline_access", StringComparer.Ordinal))
        {
            requested.Add("offline_access");
        }
        return _client.Auth.AuthorizationUrl(new AuthorizationUrlRequest(app.ClientId, app.RedirectUri)
        {
            Scope = string.Join(' ', requested),
            State = effectiveState,
            CodeChallenge = pkce.Challenge,
            CodeChallengeMethod = "S256",
            Prompt = "consent",
        });
    }

    /// <summary>
    /// Redeems the code from the consent callback as the application (its client ID, its secret when it is
    /// confidential, and the PKCE verifier of <see cref="ConsentUrl"/>) and stores the person's tokens under the
    /// session. Pass the callback's <c>state</c> to the other overload to have it checked against the consent URL's.
    /// </summary>
    public Task HandleConsentCallbackAsync(string sessionId, string authorizationCode, CancellationToken cancellationToken = default)
        => RedeemAsync(sessionId, authorizationCode, null, false, cancellationToken);

    /// <summary><see cref="HandleConsentCallbackAsync(string, string, CancellationToken)"/> that first checks the callback's <c>state</c>.</summary>
    public Task HandleConsentCallbackAsync(string sessionId, string authorizationCode, string state, CancellationToken cancellationToken = default)
        => RedeemAsync(sessionId, authorizationCode, state, true, cancellationToken);

    private async Task RedeemAsync(string sessionId, string authorizationCode, string? state, bool checkState, CancellationToken cancellationToken)
    {
        RequireSession(sessionId);
        var app = RequireApplication("the consent callback");
        if (string.IsNullOrWhiteSpace(authorizationCode))
        {
            throw new LumoAuthValidationException("an authorization code is required");
        }
        if (!_pendingConsents.TryGetValue(sessionId, out var pending))
        {
            throw new LumoAuthValidationException($"no consent was started for session \"{sessionId}\" - call ConsentUrl first");
        }
        if (checkState && (state is null || !System.Security.Cryptography.CryptographicOperations.FixedTimeEquals(
                System.Text.Encoding.UTF8.GetBytes(state), System.Text.Encoding.UTF8.GetBytes(pending.State))))
        {
            throw new LumoAuthValidationException("the state of the consent callback does not match the consent URL");
        }
        // The consent counts once. Of two callbacks at the same time, the second one finds nothing.
        if (!_pendingConsents.TryRemove(new KeyValuePair<string, PendingConsent>(sessionId, pending)))
        {
            throw new LumoAuthValidationException($"the consent of session \"{sessionId}\" was used already - call ConsentUrl again");
        }
        var redemption = new object();
        _redemptions[sessionId] = redemption;
        TokenResponse token;
        try
        {
            token = await _resource.ExchangeCodeAsync(new CodeExchangeRequest(authorizationCode, app.RedirectUri, app.ClientId)
            {
                ClientSecret = app.ClientSecret,
                CodeVerifier = pending.Verifier,
            }, cancellationToken).ConfigureAwait(false);
        }
        catch
        {
            _redemptions.TryRemove(new KeyValuePair<string, object>(sessionId, redemption));
            throw;
        }
        lock (_sessions)
        {
            if (_redemptions.TryRemove(new KeyValuePair<string, object>(sessionId, redemption)))
            {
                _userTokens[sessionId] = UserTokens.Of(token);
                _delegatedTokens.TryRemove(sessionId, out _);
                return;
            }
        }
        // The session was revoked, or it got another user token, while the code was redeemed. The new grant must not stay.
        if (!string.IsNullOrEmpty(token.RefreshToken))
        {
            await _resource.RevokeAsync(RevokeRequest.ForRefreshToken(token.RefreshToken, app.ClientId, app.ClientSecret), cancellationToken).ConfigureAwait(false);
        }
        throw new LumoAuthValidationException($"session \"{sessionId}\" was revoked or got another user token while its consent was redeemed, so the new tokens were dropped");
    }

    /// <summary>
    /// Registers a user access token you already hold, skipping the consent redirect. Without a
    /// refresh token the SDK cannot renew it, so the delegation lasts only as long as the token does.
    /// </summary>
    public void SetUserToken(string sessionId, string accessToken)
    {
        RequireSession(sessionId);
        if (string.IsNullOrWhiteSpace(accessToken))
        {
            throw new LumoAuthValidationException("an access token is required");
        }
        lock (_sessions)
        {
            _redemptions.TryRemove(sessionId, out _);
            _userTokens[sessionId] = new UserTokens(accessToken, null, null, Array.Empty<string>());
            _delegatedTokens.TryRemove(sessionId, out _);
        }
    }

    // ── Step 2: token exchange ────────────────────────────────────────

    /// <summary>
    /// Produces a delegated token for a session, combining the user's token (subject) with the
    /// agent's (actor). The result is cached; scopes may only narrow what the user consented to.
    /// </summary>
    public async Task<string> ExchangeAsync(string sessionId, IEnumerable<string>? scopes = null, CancellationToken cancellationToken = default)
    {
        var wanted = scopes?.ToArray();
        while (true)
        {
            // Throws when the session has no user token, also when it was revoked during the exchange below.
            var user = await EnsureUserTokenAsync(sessionId, cancellationToken).ConfigureAwait(false);
            var agentToken = await _agent.GetAccessTokenAsync(cancellationToken).ConfigureAwait(false);
            TokenResponse response;
            try
            {
                response = await _resource.ExchangeAsync(user.AccessToken, agentToken, wanted, cancellationToken).ConfigureAwait(false);
            }
            catch (LumoAuthApiException e)
            {
                throw Annotate(e, "token exchange failed");
            }
            lock (_sessions)
            {
                if (_userTokens.TryGetValue(sessionId, out var held) && ReferenceEquals(held, user))
                {
                    _delegatedTokens[sessionId] = new DelegatedToken(response.AccessToken, wanted, RenewAt(response.ExpiresIn));
                    return response.AccessToken;
                }
            }
        }
    }

    /// <summary>
    /// <see cref="ExchangeAsync"/> for one API: the delegated token's <c>aud</c> is <paramref name="resource"/>, the
    /// absolute https URL of that API (RFC 8707), so that the API accepts it. Without a resource the token is bound to
    /// this agent. The token is not kept for the session: <see cref="DelegatedTokenAsync"/> and the request helpers keep
    /// using the session's token for this agent.
    /// </summary>
    public async Task<string> ExchangeForResourceAsync(string sessionId, string resource, IEnumerable<string>? scopes = null, CancellationToken cancellationToken = default)
    {
        RequireResource(resource);
        var user = await EnsureUserTokenAsync(sessionId, cancellationToken).ConfigureAwait(false);
        var agentToken = await _agent.GetAccessTokenAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            return (await _resource.ExchangeForResourceAsync(user.AccessToken, agentToken, resource, scopes, cancellationToken).ConfigureAwait(false)).AccessToken;
        }
        catch (LumoAuthApiException e)
        {
            throw Annotate(e, "token exchange failed");
        }
    }

    /// <summary>
    /// The cached delegated token for a session, performing the exchange if there isn't one yet or if the one there is
    /// about to expire. A renewal asks for the scopes of the token that it replaces.
    /// </summary>
    public async Task<string> DelegatedTokenAsync(string sessionId, CancellationToken cancellationToken = default)
    {
        return _delegatedTokens.TryGetValue(sessionId, out var token) && token.Current
            ? token.AccessToken
            : await ExchangeAsync(sessionId, token?.Scopes, cancellationToken).ConfigureAwait(false);
    }

    // ── Step 3: delegated requests ────────────────────────────────────

    /// <summary>
    /// Makes a request to LumoAuth with a session's delegated token and decodes the JSON response. A URL with another
    /// origin throws <see cref="LumoAuthValidationException"/>, and nothing is sent: for another API, use the overload that
    /// takes the allowed origins.
    /// </summary>
    public Task<T?> RequestAsync<T>(string sessionId, string method, string path, object? body = null, CancellationToken cancellationToken = default) where T : class
        => RequestAsync<T>(sessionId, method, path, body, Array.Empty<string>(), cancellationToken);

    /// <summary>
    /// <see cref="RequestAsync{T}(string, string, string, object?, CancellationToken)"/> for an API outside LumoAuth. The
    /// token goes to LumoAuth and to <paramref name="allowedOrigins"/>, such as <c>https://api.example.com</c>. An entry is
    /// an exact origin without a path: <c>https</c>, or <c>http</c> on this machine. Write the list in your code, and never
    /// build it from the URL of the call.
    /// </summary>
    public async Task<T?> RequestAsync<T>(string sessionId, string method, string url, object? body, IReadOnlyCollection<string> allowedOrigins, CancellationToken cancellationToken = default) where T : class
    {
        SafeValues.RequireTokenDestination(url, _client.Transport.BaseUrl, allowedOrigins);
        var token = await DelegatedTokenAsync(sessionId, cancellationToken).ConfigureAwait(false);
        return await _client.Transport.SendAsync<T>(method, url, RequestWith(body, token), cancellationToken).ConfigureAwait(false);
    }

    /// <summary><see cref="RequestAsync{T}(string, string, string, object?, CancellationToken)"/> returning the decoded JSON element.</summary>
    public Task<JsonElement?> RequestJsonAsync(string sessionId, string method, string path, object? body = null, CancellationToken cancellationToken = default)
        => RequestJsonAsync(sessionId, method, path, body, Array.Empty<string>(), cancellationToken);

    /// <summary><see cref="RequestAsync{T}(string, string, string, object?, IReadOnlyCollection{string}, CancellationToken)"/> returning the decoded JSON element.</summary>
    public async Task<JsonElement?> RequestJsonAsync(string sessionId, string method, string url, object? body, IReadOnlyCollection<string> allowedOrigins, CancellationToken cancellationToken = default)
    {
        SafeValues.RequireTokenDestination(url, _client.Transport.BaseUrl, allowedOrigins);
        var token = await DelegatedTokenAsync(sessionId, cancellationToken).ConfigureAwait(false);
        return await _client.Transport.SendElementAsync(method, url, RequestWith(body, token), cancellationToken).ConfigureAwait(false);
    }

    /// <summary><see cref="RequestAsync{T}(string, string, string, object?, CancellationToken)"/> without response handling. The caller disposes the response.</summary>
    public Task<HttpResponseMessage> RequestRawAsync(string sessionId, string method, string path, object? body = null, CancellationToken cancellationToken = default)
        => RequestRawAsync(sessionId, method, path, body, Array.Empty<string>(), cancellationToken);

    /// <summary><see cref="RequestAsync{T}(string, string, string, object?, IReadOnlyCollection{string}, CancellationToken)"/> without response handling. The caller disposes the response.</summary>
    public async Task<HttpResponseMessage> RequestRawAsync(string sessionId, string method, string url, object? body, IReadOnlyCollection<string> allowedOrigins, CancellationToken cancellationToken = default)
    {
        SafeValues.RequireTokenDestination(url, _client.Transport.BaseUrl, allowedOrigins);
        var token = await DelegatedTokenAsync(sessionId, cancellationToken).ConfigureAwait(false);
        return await _client.Transport.SendRawAsync(method, url, RequestWith(body, token), cancellationToken).ConfigureAwait(false);
    }

    // ── Step 4: nested delegation ─────────────────────────────────────

    /// <summary>
    /// Mints a token for the chain user → this agent → sub-agent. Each hop may only narrow scopes,
    /// and LumoAuth caps the chain at <see cref="DelegationResource.MaxDelegationDepth"/> actors.
    /// <paramref name="subAgentToken"/> is the sub-agent's own client-credentials token.
    /// </summary>
    public async Task<string> DelegateToSubAgentAsync(string sessionId, string subAgentToken, IEnumerable<string>? scopes = null, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(subAgentToken))
        {
            throw new LumoAuthValidationException("the sub-agent's own access token is required");
        }
        var ourToken = await DelegatedTokenAsync(sessionId, cancellationToken).ConfigureAwait(false);
        try
        {
            return (await _resource.ExchangeAsync(ourToken, subAgentToken, scopes, cancellationToken).ConfigureAwait(false)).AccessToken;
        }
        catch (LumoAuthApiException e)
        {
            throw Annotate(e, "nested delegation failed");
        }
    }

    /// <summary>
    /// <see cref="DelegateToSubAgentAsync"/> for one API: the token for the chain user → this agent → sub-agent has
    /// <c>aud</c> = <paramref name="resource"/>, the absolute https URL of the API that the sub-agent calls (RFC 8707).
    /// </summary>
    public async Task<string> DelegateToSubAgentForResourceAsync(string sessionId, string subAgentToken, string resource, IEnumerable<string>? scopes = null, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(subAgentToken))
        {
            throw new LumoAuthValidationException("the sub-agent's own access token is required");
        }
        RequireResource(resource);
        var ourToken = await DelegatedTokenAsync(sessionId, cancellationToken).ConfigureAwait(false);
        try
        {
            return (await _resource.ExchangeForResourceAsync(ourToken, subAgentToken, resource, scopes, cancellationToken).ConfigureAwait(false)).AccessToken;
        }
        catch (LumoAuthApiException e)
        {
            throw Annotate(e, "nested delegation failed");
        }
    }

    private static void RequireResource(string resource)
    {
        if (string.IsNullOrWhiteSpace(resource))
        {
            throw new LumoAuthValidationException("a resource (the https URL of the API) is required; use ExchangeAsync for a token bound to the agent");
        }
    }

    // ── Introspection ─────────────────────────────────────────────────

    /// <summary>The actors recorded in a delegated JWT, outermost first. Decoded without signature verification.</summary>
    public static IReadOnlyList<string> ActorChain(string token) => DelegationResource.ParseActorChain(token);

    /// <summary>The session IDs holding user tokens.</summary>
    public IReadOnlyList<string> ActiveSessions => _userTokens.Keys.ToArray();

    /// <summary>Whether a delegated token is cached for a session and has not expired.</summary>
    public bool HasDelegation(string sessionId) => _delegatedTokens.TryGetValue(sessionId, out var token) && token.Current;

    // ── Step 5: revocation ────────────────────────────────────────────

    /// <summary>
    /// Ends a delegation. With a <see cref="ConsentApplication"/> and a refresh token of the person (the consent flow
    /// with <c>offline_access</c>), it revokes that refresh token at LumoAuth as the application, which ends the whole
    /// grant: the person's tokens and every delegated token that the agent got from them. Otherwise (a chain without an
    /// application, or a token registered with <see cref="SetUserToken"/>) it <b>only forgets the local state</b>: the
    /// tokens stay valid at LumoAuth until they expire, because an agent's own credentials cannot revoke the
    /// application's tokens. <see cref="RevokesAtServer"/> says which. Local state is cleared even if the server call fails.
    /// </summary>
    public async Task RevokeAsync(string sessionId, CancellationToken cancellationToken = default)
    {
        UserTokens? user;
        lock (_sessions)
        {
            _redemptions.TryRemove(sessionId, out _);
            _userTokens.TryRemove(sessionId, out user);
            _delegatedTokens.TryRemove(sessionId, out _);
            _pendingConsents.TryRemove(sessionId, out _);
        }
        if (_application is null || user is null || string.IsNullOrEmpty(user.RefreshToken))
        {
            return;
        }
        await _resource.RevokeAsync(RevokeRequest.ForRefreshToken(user.RefreshToken, _application.ClientId, _application.ClientSecret), cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Whether <see cref="RevokeAsync"/> ends the grant at LumoAuth for this session (the chain has an application and
    /// holds the person's refresh token), rather than only forgetting the local state.
    /// </summary>
    public bool RevokesAtServer(string sessionId)
        => _application is not null && _userTokens.TryGetValue(sessionId, out var user) && !string.IsNullOrEmpty(user.RefreshToken);

    /// <summary>Revokes every active session, rethrowing the first failure after attempting the rest.</summary>
    public async Task RevokeAllAsync(CancellationToken cancellationToken = default)
    {
        LumoAuthException? first = null;
        foreach (var sessionId in ActiveSessions)
        {
            try
            {
                await RevokeAsync(sessionId, cancellationToken).ConfigureAwait(false);
            }
            catch (LumoAuthException e)
            {
                first ??= e;
            }
        }
        if (first is not null)
        {
            throw first;
        }
    }

    // ── Internal ──────────────────────────────────────────────────────

    private async Task<UserTokens> EnsureUserTokenAsync(string sessionId, CancellationToken cancellationToken)
    {
        if (!_userTokens.TryGetValue(sessionId, out var user))
        {
            throw new LumoAuthConfigException($"no user token for session \"{sessionId}\" - complete the consent flow (ConsentUrl → HandleConsentCallbackAsync) or register one with SetUserToken");
        }
        if (_application is null || !user.Expired || string.IsNullOrEmpty(user.RefreshToken))
        {
            // Not expired, or nothing to refresh with (the application renews the person's token, never the agent):
            // let the server decide.
            return user;
        }
        var token = await _resource.RefreshUserTokenAsync(new RefreshTokenRequest(user.RefreshToken, _application.ClientId, _application.ClientSecret), cancellationToken).ConfigureAwait(false);
        var refreshed = UserTokens.Of(token);
        if (string.IsNullOrEmpty(refreshed.RefreshToken))
        {
            refreshed = refreshed with { RefreshToken = user.RefreshToken };
        }
        lock (_sessions)
        {
            if (_userTokens.TryUpdate(sessionId, refreshed, user))
            {
                // The derived token is stale now. Its scopes stay, for the exchange that replaces it.
                if (_delegatedTokens.TryGetValue(sessionId, out var derived))
                {
                    _delegatedTokens[sessionId] = derived with { RenewAt = DateTimeOffset.MinValue };
                }
                return refreshed;
            }
        }
        // Another call renewed the token first, or the session changed or was revoked: read what it holds now.
        return await EnsureUserTokenAsync(sessionId, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>A minute before the token expires, or at half of a short lifetime; null when LumoAuth names no lifetime.</summary>
    private static DateTimeOffset? RenewAt(int expiresIn)
        => expiresIn <= 0 ? null : DateTimeOffset.UtcNow + TimeSpan.FromSeconds(expiresIn > 120 ? expiresIn - 60 : expiresIn / 2.0);

    private static ApiRequest RequestWith(object? body, string bearer)
    {
        // The delegated token is for the API that the caller names, and RequireTokenDestination checked it. Nothing else of the client goes there.
        var request = body is null ? ApiRequest.Empty() : ApiRequest.Json(body);
        return request.Header("Authorization", "Bearer " + bearer).ForOtherServers();
    }

    private ConsentApplication RequireApplication(string what)
        => _application ?? throw new LumoAuthConfigException(what + " needs the person's application: create the chain with "
            + "new DelegationChain(agent, new ConsentApplication(...)). An agent's own client ID cannot start a sign-in.");

    private static void RequireSession(string? sessionId)
    {
        if (string.IsNullOrWhiteSpace(sessionId))
        {
            throw new LumoAuthValidationException("a session ID is required");
        }
    }

    /// <summary>
    /// Adds delegation context to an exchange failure, naming the depth limit when that is what the server rejected:
    /// LumoAuth answers 400 <c>invalid_request</c> "Delegation chain too deep: act nesting depth 6 exceeds the maximum
    /// of 5" (the older <c>delegation_depth_exceeded</c> code is still recognised).
    /// </summary>
    private static LumoAuthException Annotate(LumoAuthApiException e, string prefix)
    {
        if (e.BodyField("error") == "delegation_depth_exceeded")
        {
            var maxDepth = Json.GetInt(e.Body, "max_depth");
            return new LumoAuthValidationException($"delegation chain too deep (maximum depth: {(maxDepth > 0 ? maxDepth : DelegationResource.MaxDelegationDepth)})", e);
        }
        if (e.BodyField("error") == "invalid_request" && e.BodyField("error_description") is { } description
            && description.StartsWith("Delegation chain too deep", StringComparison.OrdinalIgnoreCase))
        {
            var match = System.Text.RegularExpressions.Regex.Match(description, @"maximum of (\d+)");
            var maxDepth = match.Success ? int.Parse(match.Groups[1].Value, System.Globalization.CultureInfo.InvariantCulture) : DelegationResource.MaxDelegationDepth;
            return new LumoAuthValidationException($"delegation chain too deep (maximum depth: {maxDepth}): {description}", e);
        }
        return LumoAuthApiException.Create(e.StatusCode, e.Code, prefix + ": " + e.Message, e.Body, (e as LumoAuthRateLimitException)?.RetryAfter);
    }
}

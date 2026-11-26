using System.Collections.Concurrent;
using System.Text.Json;
using LumoAuth.Errors;
using LumoAuth.Internal;
using LumoAuth.Models;
using LumoAuth.Resources;

namespace LumoAuth;

/// <summary>
/// Manages RFC 8693 token exchange for agents acting on behalf of users: the Chain of Agency. It
/// tracks one delegation per session ID through the full lifecycle:
/// <list type="number">
///   <item><b>User consent</b>: <see cref="ConsentUrl"/> then <see cref="HandleConsentCallbackAsync"/>
///     (or <see cref="SetUserToken"/> for a token you already hold).</item>
///   <item><b>Token exchange</b>: <see cref="ExchangeAsync"/> combines the user's token (subject)
///     with the agent's (actor) into a delegated token carrying an <c>act</c> claim.</item>
///   <item><b>Delegated requests</b>: <see cref="RequestAsync{T}"/> calls APIs as "agent acting for user".</item>
///   <item><b>Nested delegation</b>: <see cref="DelegateToSubAgentAsync"/> adds a link to the chain.</item>
///   <item><b>Revocation</b>: <see cref="RevokeAsync"/> invalidates a session's tokens.</item>
/// </list>
/// <code>
/// var chain = new DelegationChain(agent, "https://agent.example.com/callback");
/// string url = chain.ConsentUrl("session-1", ["documents:read"]);
/// // ... the user completes consent, your callback receives `code` ...
/// await chain.HandleConsentCallbackAsync("session-1", code);
/// var docs = await chain.RequestAsync&lt;JsonElement?&gt;("session-1", "GET", "/orgs/acme/api/v1/documents");
/// </code>
/// A <c>DelegationChain</c> is safe for concurrent use.
/// </summary>
public sealed class DelegationChain
{
    private sealed record UserTokens(string AccessToken, string? RefreshToken, DateTimeOffset? ExpiresAt, IReadOnlyList<string> Scopes)
    {
        public static UserTokens Of(TokenResponse token)
        {
            var expiresIn = token.ExpiresIn > 0 ? TimeSpan.FromSeconds(token.ExpiresIn) : TimeSpan.FromHours(1);
            return new UserTokens(token.AccessToken, token.RefreshToken, DateTimeOffset.UtcNow + expiresIn, token.Scopes);
        }

        public bool Expired => ExpiresAt is { } at && DateTimeOffset.UtcNow > at;
    }

    private readonly IConfidentialClient _agent;
    private readonly string? _redirectUri;
    private readonly LumoAuthClient _client;
    private readonly DelegationResource _resource;
    private readonly ConcurrentDictionary<string, UserTokens> _userTokens = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, string> _delegatedTokens = new(StringComparer.Ordinal);

    /// <summary>
    /// A chain over an authenticated agent. <paramref name="redirectUri"/> is the OAuth callback the
    /// consent flow returns to; it may be null when tokens are registered directly with <see cref="SetUserToken"/>.
    /// </summary>
    public DelegationChain(IConfidentialClient agent, string? redirectUri = null)
    {
        _agent = agent ?? throw new LumoAuthConfigException("an agent is required");
        _redirectUri = redirectUri;
        _client = new LumoAuthClient(new LumoAuthOptions
        {
            BaseUrl = agent.BaseUrl,
            OrgId = agent.OrgId,
            CustomDomain = agent.CustomDomain,
            CredentialOptional = true,
            HttpClient = (agent as LumoAgent)?.Client.Transport.HttpClient,
        });
        _resource = _client.Delegation;
    }

    // ── Step 1: user consent ──────────────────────────────────────────

    /// <summary>
    /// The URL where the user grants the agent permission to act on their behalf.
    /// <paramref name="sessionId"/> correlates the consent with the later exchange; the OAuth state
    /// defaults to <c>session:&lt;sessionId&gt;</c>.
    /// </summary>
    public string ConsentUrl(string sessionId, IEnumerable<string>? scopes = null, string? state = null)
    {
        RequireSession(sessionId);
        if (string.IsNullOrWhiteSpace(_redirectUri))
        {
            throw new LumoAuthConfigException("a redirect URI is required for the consent flow - pass it to the constructor");
        }
        var effectiveState = string.IsNullOrWhiteSpace(state) ? "session:" + sessionId : state;
        return _resource.ConsentUrl(new ConsentUrlRequest(_agent.ClientId, _redirectUri)
        {
            Scopes = scopes?.ToArray() ?? Array.Empty<string>(),
            State = effectiveState,
        });
    }

    /// <summary>Exchanges the authorization code from the consent callback for the user's tokens and stores them under the session.</summary>
    public async Task HandleConsentCallbackAsync(string sessionId, string authorizationCode, CancellationToken cancellationToken = default)
    {
        RequireSession(sessionId);
        if (string.IsNullOrWhiteSpace(authorizationCode))
        {
            throw new LumoAuthValidationException("an authorization code is required");
        }
        var token = await _resource.ExchangeCodeAsync(new CodeExchangeRequest(authorizationCode, _redirectUri ?? "", _agent.ClientId)
        {
            ClientSecret = _agent.ClientSecret,
        }, cancellationToken).ConfigureAwait(false);
        _userTokens[sessionId] = UserTokens.Of(token);
        _delegatedTokens.TryRemove(sessionId, out _);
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
        _userTokens[sessionId] = new UserTokens(accessToken, null, null, Array.Empty<string>());
        _delegatedTokens.TryRemove(sessionId, out _);
    }

    // ── Step 2: token exchange ────────────────────────────────────────

    /// <summary>
    /// Produces a delegated token for a session, combining the user's token (subject) with the
    /// agent's (actor). The result is cached; scopes may only narrow what the user consented to.
    /// </summary>
    public async Task<string> ExchangeAsync(string sessionId, IEnumerable<string>? scopes = null, CancellationToken cancellationToken = default)
    {
        var user = await EnsureUserTokenAsync(sessionId, cancellationToken).ConfigureAwait(false);
        var agentToken = await _agent.GetAccessTokenAsync(cancellationToken).ConfigureAwait(false);
        TokenResponse response;
        try
        {
            response = await _resource.ExchangeAsync(user.AccessToken, agentToken, scopes, cancellationToken).ConfigureAwait(false);
        }
        catch (LumoAuthApiException e)
        {
            throw Annotate(e, "token exchange failed");
        }
        _delegatedTokens[sessionId] = response.AccessToken;
        return response.AccessToken;
    }

    /// <summary>The cached delegated token for a session, performing the exchange if there isn't one yet.</summary>
    public async Task<string> DelegatedTokenAsync(string sessionId, CancellationToken cancellationToken = default)
    {
        return _delegatedTokens.TryGetValue(sessionId, out var token) ? token : await ExchangeAsync(sessionId, null, cancellationToken).ConfigureAwait(false);
    }

    // ── Step 3: delegated requests ────────────────────────────────────

    /// <summary>Makes a request with a session's delegated token and decodes the JSON response.</summary>
    public async Task<T?> RequestAsync<T>(string sessionId, string method, string path, object? body = null, CancellationToken cancellationToken = default) where T : class
    {
        var token = await DelegatedTokenAsync(sessionId, cancellationToken).ConfigureAwait(false);
        return await _client.Transport.SendAsync<T>(method, path, RequestWith(body, token), cancellationToken).ConfigureAwait(false);
    }

    /// <summary><see cref="RequestAsync{T}"/> returning the decoded JSON element.</summary>
    public async Task<JsonElement?> RequestJsonAsync(string sessionId, string method, string path, object? body = null, CancellationToken cancellationToken = default)
    {
        var token = await DelegatedTokenAsync(sessionId, cancellationToken).ConfigureAwait(false);
        return await _client.Transport.SendElementAsync(method, path, RequestWith(body, token), cancellationToken).ConfigureAwait(false);
    }

    /// <summary><see cref="RequestAsync{T}"/> without response handling. The caller disposes the response.</summary>
    public async Task<HttpResponseMessage> RequestRawAsync(string sessionId, string method, string path, object? body = null, CancellationToken cancellationToken = default)
    {
        var token = await DelegatedTokenAsync(sessionId, cancellationToken).ConfigureAwait(false);
        return await _client.Transport.SendRawAsync(method, path, RequestWith(body, token), cancellationToken).ConfigureAwait(false);
    }

    // ── Step 4: nested delegation ─────────────────────────────────────

    /// <summary>
    /// Mints a token for the chain user → this agent → sub-agent. Each hop may only narrow scopes,
    /// and LumoAuth caps the chain at <see cref="DelegationResource.MaxDelegationDepth"/>.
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

    // ── Introspection ─────────────────────────────────────────────────

    /// <summary>The actors recorded in a delegated JWT, outermost first. Decoded without signature verification.</summary>
    public static IReadOnlyList<string> ActorChain(string token) => DelegationResource.ParseActorChain(token);

    /// <summary>The session IDs holding user tokens.</summary>
    public IReadOnlyList<string> ActiveSessions => _userTokens.Keys.ToArray();

    /// <summary>Whether a delegated token is cached for a session.</summary>
    public bool HasDelegation(string sessionId) => _delegatedTokens.ContainsKey(sessionId);

    // ── Step 5: revocation ────────────────────────────────────────────

    /// <summary>
    /// Ends a delegation: revokes the user's refresh token at the server, which invalidates every
    /// derived token, and drops the local state. Local state is cleared even if the server call
    /// fails, so a revoked session never keeps serving requests from cache.
    /// </summary>
    public async Task RevokeAsync(string sessionId, CancellationToken cancellationToken = default)
    {
        _userTokens.TryRemove(sessionId, out var user);
        _delegatedTokens.TryRemove(sessionId, out _);
        if (user is null || string.IsNullOrEmpty(user.RefreshToken))
        {
            return;
        }
        await _resource.RevokeAsync(RevokeRequest.ForRefreshToken(user.RefreshToken, _agent.ClientId, _agent.ClientSecret), cancellationToken).ConfigureAwait(false);
    }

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
        if (!user.Expired || string.IsNullOrEmpty(user.RefreshToken))
        {
            // Not expired, or expired with nothing to refresh from: let the server decide.
            return user;
        }
        var token = await _resource.RefreshUserTokenAsync(new RefreshTokenRequest(user.RefreshToken, _agent.ClientId, _agent.ClientSecret), cancellationToken).ConfigureAwait(false);
        var refreshed = UserTokens.Of(token);
        if (string.IsNullOrEmpty(refreshed.RefreshToken))
        {
            refreshed = refreshed with { RefreshToken = user.RefreshToken };
        }
        _userTokens[sessionId] = refreshed;
        _delegatedTokens.TryRemove(sessionId, out _); // the derived token is stale now
        return refreshed;
    }

    private static ApiRequest RequestWith(object? body, string bearer)
    {
        var request = body is null ? ApiRequest.Empty() : ApiRequest.Json(body);
        return request.Header("Authorization", "Bearer " + bearer);
    }

    private static void RequireSession(string? sessionId)
    {
        if (string.IsNullOrWhiteSpace(sessionId))
        {
            throw new LumoAuthValidationException("a session ID is required");
        }
    }

    /// <summary>Adds delegation context to an exchange failure, naming the depth limit when that is what the server rejected.</summary>
    private static LumoAuthException Annotate(LumoAuthApiException e, string prefix)
    {
        if (e.BodyField("error") == "delegation_depth_exceeded")
        {
            var maxDepth = Json.GetInt(e.Body, "max_depth");
            return new LumoAuthValidationException($"delegation chain too deep (maximum depth: {(maxDepth > 0 ? maxDepth : DelegationResource.MaxDelegationDepth)})", e);
        }
        return LumoAuthApiException.Create(e.StatusCode, e.Code, prefix + ": " + e.Message, e.Body, (e as LumoAuthRateLimitException)?.RetryAfter);
    }
}

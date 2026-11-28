using LumoAuth.Errors;
using LumoAuth.Internal;
using LumoAuth.Models;

namespace LumoAuth.Resources;

/// <summary>
/// The org-scoped OAuth 2.1 endpoints: authorize, token, userinfo, revoke. Token-endpoint grants
/// authenticate through the form body and never carry the client's default credential.
/// </summary>
public sealed class AuthResource
{
    public const string GrantTypeTokenExchange = "urn:ietf:params:oauth:grant-type:token-exchange";
    /// <summary>RFC 8693 token type: an opaque or at+jwt access token issued by the organization (the default).</summary>
    public const string TokenTypeAccessToken = "urn:ietf:params:oauth:token-type:access_token";
    /// <summary>RFC 8693 token type: an at+jwt access token, or an external workload identity token presented by a registered agent.</summary>
    public const string TokenTypeJwt = "urn:ietf:params:oauth:token-type:jwt";
    /// <summary>RFC 8693 token type: an OpenID Connect ID token issued by the organization to the exchanging client.</summary>
    public const string TokenTypeIdToken = "urn:ietf:params:oauth:token-type:id_token";
    /// <summary>
    /// RFC 8693 token type: a refresh token issued to the exchanging client. Refused as the subject when an agent
    /// acts on a user's behalf (the actor token is an agent access token): 400 invalid_request.
    /// </summary>
    public const string TokenTypeRefreshToken = "urn:ietf:params:oauth:token-type:refresh_token";

    private readonly HttpTransport _http;

    public AuthResource(HttpTransport http)
    {
        _http = http;
    }

    /// <summary>The URL to redirect a user to in order to start the authorization-code flow.</summary>
    public string AuthorizationUrl(AuthorizationUrlRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (string.IsNullOrWhiteSpace(request.ClientId))
        {
            throw new LumoAuthValidationException("clientId is required to build an authorization URL");
        }
        if (string.IsNullOrWhiteSpace(request.RedirectUri))
        {
            throw new LumoAuthValidationException("redirectUri is required to build an authorization URL");
        }
        var route = _http.Resolve(Routes.OAuthAuthorize);
        var query = new List<KeyValuePair<string, string?>>
        {
            new("response_type", string.IsNullOrWhiteSpace(request.ResponseType) ? "code" : request.ResponseType),
            new("client_id", request.ClientId),
            new("redirect_uri", request.RedirectUri),
            new("scope", string.IsNullOrWhiteSpace(request.Scope) ? AuthorizationUrlRequest.DefaultScope : request.Scope),
        };
        if (!string.IsNullOrWhiteSpace(request.State))
        {
            query.Add(new("state", request.State));
        }
        if (!string.IsNullOrWhiteSpace(request.CodeChallenge))
        {
            query.Add(new("code_challenge", request.CodeChallenge));
            query.Add(new("code_challenge_method", string.IsNullOrWhiteSpace(request.CodeChallengeMethod) ? "S256" : request.CodeChallengeMethod));
        }
        if (!string.IsNullOrWhiteSpace(request.Prompt))
        {
            query.Add(new("prompt", request.Prompt));
        }
        if (!string.IsNullOrWhiteSpace(request.AccessType))
        {
            query.Add(new("access_type", request.AccessType));
        }
        foreach (var (name, value) in request.Extra)
        {
            query.RemoveAll(pair => pair.Key == name);
            query.Add(new(name, value));
        }
        return _http.BaseUrl + route.Path + "?" + HttpTransport.FormEncode(query);
    }

    /// <summary>Trades an authorization code for tokens.</summary>
    public Task<TokenResponse> ExchangeCodeAsync(CodeExchangeRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (string.IsNullOrWhiteSpace(request.Code))
        {
            throw new LumoAuthValidationException("code is required to exchange an authorization code");
        }
        var form = new Dictionary<string, string?>(StringComparer.Ordinal)
        {
            ["grant_type"] = "authorization_code",
            ["code"] = request.Code,
            ["redirect_uri"] = request.RedirectUri,
            ["client_id"] = request.ClientId,
        };
        PutIfPresent(form, "client_secret", request.ClientSecret);
        PutIfPresent(form, "code_verifier", request.CodeVerifier);
        return TokenRequestAsync(form, cancellationToken);
    }

    /// <summary>Exchanges a refresh token for a new access token.</summary>
    public Task<TokenResponse> RefreshTokenAsync(RefreshTokenRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (string.IsNullOrWhiteSpace(request.RefreshToken))
        {
            throw new LumoAuthValidationException("refreshToken is required");
        }
        var form = new Dictionary<string, string?>(StringComparer.Ordinal)
        {
            ["grant_type"] = "refresh_token",
            ["refresh_token"] = request.RefreshToken,
            ["client_id"] = request.ClientId,
        };
        PutIfPresent(form, "client_secret", request.ClientSecret);
        if (request.Scopes.Count > 0)
        {
            form["scope"] = ModelHelpers.JoinScopes(request.Scopes);
        }
        return TokenRequestAsync(form, cancellationToken);
    }

    /// <summary>The machine-to-machine client-credentials grant. No scopes means the client's defaults.</summary>
    public Task<TokenResponse> ClientCredentialsAsync(string clientId, string clientSecret, IEnumerable<string>? scopes = null, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(clientId) || string.IsNullOrWhiteSpace(clientSecret))
        {
            throw new LumoAuthValidationException("clientId and clientSecret are both required for the client-credentials grant");
        }
        var form = new Dictionary<string, string?>(StringComparer.Ordinal)
        {
            ["grant_type"] = "client_credentials",
            ["client_id"] = clientId,
            ["client_secret"] = clientSecret,
        };
        var scopeList = scopes?.ToArray() ?? Array.Empty<string>();
        if (scopeList.Length > 0)
        {
            form["scope"] = ModelHelpers.JoinScopes(scopeList);
        }
        return TokenRequestAsync(form, cancellationToken);
    }

    /// <summary>
    /// An RFC 8693 exchange: the primitive behind delegation and MCP token binding. The subject
    /// must still be an active principal: a deactivated or blocked user, or a suspended agent, gets
    /// <c>invalid_grant</c>. A JIT task token is never accepted as the subject.
    /// <para>An agent that acts for a user sends its <see cref="TokenExchangeRequest.ActorToken"/>, which
    /// authenticates it. A confidential application that exchanges a token of its own also authenticates
    /// itself: set <see cref="TokenExchangeRequest.Client"/>.</para>
    /// </summary>
    public Task<TokenResponse> TokenExchangeAsync(TokenExchangeRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (string.IsNullOrWhiteSpace(request.SubjectToken))
        {
            throw new LumoAuthValidationException("subjectToken is required for a token exchange");
        }
        var form = new Dictionary<string, string?>(StringComparer.Ordinal)
        {
            ["grant_type"] = GrantTypeTokenExchange,
            ["subject_token"] = request.SubjectToken,
            ["subject_token_type"] = string.IsNullOrWhiteSpace(request.SubjectTokenType) ? TokenTypeAccessToken : request.SubjectTokenType,
        };
        if (!string.IsNullOrWhiteSpace(request.ActorToken))
        {
            form["actor_token"] = request.ActorToken;
            form["actor_token_type"] = string.IsNullOrWhiteSpace(request.ActorTokenType) ? TokenTypeAccessToken : request.ActorTokenType;
        }
        PutIfPresent(form, "audience", request.Audience);
        PutIfPresent(form, "resource", request.Resource);
        if (request.Scopes.Count > 0)
        {
            form["scope"] = ModelHelpers.JoinScopes(request.Scopes);
        }
        var apiRequest = ApiRequest.Empty();
        request.Client?.ApplyTo(form, apiRequest);
        return TokenRequestAsync(form, cancellationToken, apiRequest);
    }

    /// <summary>Invalidates an access or refresh token. Revoking a refresh token also invalidates the tokens derived from it.</summary>
    public async Task RevokeAsync(RevokeRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (string.IsNullOrWhiteSpace(request.Token))
        {
            throw new LumoAuthValidationException("token is required to revoke");
        }
        var form = new Dictionary<string, string?>(StringComparer.Ordinal) { ["token"] = request.Token };
        PutIfPresent(form, "token_type_hint", request.TokenTypeHint);
        PutIfPresent(form, "client_id", request.ClientId);
        PutIfPresent(form, "client_secret", request.ClientSecret);
        // The revocation endpoint authenticates through the form body.
        await _http.CallElementAsync(Routes.OAuthRevoke, null, ApiRequest.Empty().WithForm(form).NoAuth(), cancellationToken).ConfigureAwait(false);
    }

    /// <summary>The OIDC UserInfo claims for an access token, or for the client's own credential when null.</summary>
    public async Task<UserInfo> UserInfoAsync(string? accessToken = null, CancellationToken cancellationToken = default)
    {
        var request = ApiRequest.Empty();
        if (!string.IsNullOrWhiteSpace(accessToken))
        {
            request.Header("Authorization", "Bearer " + accessToken);
        }
        return await _http.CallAsync<UserInfo>(Routes.OAuthUserinfo, null, request, cancellationToken).ConfigureAwait(false)
               ?? throw new LumoAuthValidationException("the userinfo endpoint returned no body");
    }

    private async Task<TokenResponse> TokenRequestAsync(Dictionary<string, string?> form, CancellationToken cancellationToken, ApiRequest? request = null)
    {
        var token = await _http.CallAsync<TokenResponse>(Routes.OAuthToken, null, (request ?? ApiRequest.Empty()).WithForm(form).NoAuth(), cancellationToken).ConfigureAwait(false);
        if (token is null || string.IsNullOrWhiteSpace(token.AccessToken))
        {
            throw new LumoAuthValidationException("the token endpoint returned no access_token");
        }
        return token;
    }

    private static void PutIfPresent(Dictionary<string, string?> form, string key, string? value)
    {
        if (!string.IsNullOrWhiteSpace(value))
        {
            form[key] = value;
        }
    }
}

using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using LumoAuth.Errors;
using LumoAuth.Internal;
using LumoAuth.Jose;
using LumoAuth.Models;
using LumoAuth.Tokens;

namespace LumoAuth.Resources;

/// <summary>
/// The org-scoped OAuth 2.1 and OpenID Connect endpoints: authorize (also with pushed and signed requests), token
/// (code, refresh, client credentials, token exchange, device and CIBA polling), device authorization, CIBA,
/// introspection, revocation, dynamic client registration and UserInfo. Token-endpoint calls authenticate with the
/// form body or a <see cref="ClientAuthentication"/> and never carry the client's default credential. With a DPoP
/// signer in the options, they carry a proof, so the tokens are bound to its key.
/// </summary>
public sealed partial class AuthResource
{
    public const string GrantTypeTokenExchange = "urn:ietf:params:oauth:grant-type:token-exchange";
    /// <summary>RFC 8628 device authorization grant.</summary>
    public const string GrantTypeDeviceCode = "urn:ietf:params:oauth:grant-type:device_code";
    /// <summary>OpenID CIBA grant.</summary>
    public const string GrantTypeCiba = "urn:openid:params:grant-type:ciba";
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

    /// <summary>
    /// RFC 7523 JWT bearer grant: the <c>grant_type</c> that presents a Workload Authorization Grant at a token endpoint
    /// (<see cref="RedeemWorkloadGrantAsync(string, string, IEnumerable{string}?, string?, CancellationToken)"/>).
    /// </summary>
    public const string JwtBearerGrant = "urn:ietf:params:oauth:grant-type:jwt-bearer";
    /// <summary>
    /// RFC 8693 token type of a Workload Authorization Grant (draft-carleton-workload-authz-grant-02): the
    /// <c>requested_token_type</c> that asks LumoAuth for a grant, and the <c>issued_token_type</c> of the answer. It is
    /// never a subject or actor token type.
    /// </summary>
    public const string WorkloadGrantTokenType = "urn:ietf:params:oauth:token-type:wag";
    /// <summary>The <c>typ</c> header of a Workload Authorization Grant.</summary>
    public const string WorkloadGrantAssertionType = "oauth-wag+jwt";
    /// <summary>
    /// The value that an authorization server lists in its metadata member <c>authorization_grant_profiles_supported</c>
    /// when it accepts Workload Authorization Grants.
    /// </summary>
    public const string WorkloadGrantProfile = "urn:ietf:params:oauth:grant-profile:wag";

    /// <summary>The <c>typ</c> of a signed request object (RFC 9101).</summary>
    public const string RequestObjectTyp = "oauth-authz-req+jwt";

    /// <summary>The longest lifetime of a request object that <see cref="CreateRequestObject"/> signs.</summary>
    public static readonly TimeSpan MaxRequestObjectLifetime = TimeSpan.FromMinutes(10);

    /// <summary>What RFC 8628 §3.5 adds to the interval on <c>slow_down</c>.</summary>
    public static readonly TimeSpan SlowDownIncrement = TimeSpan.FromSeconds(5);

    /// <summary>
    /// RFC 8693 token type of a transaction token (draft-ietf-oauth-transaction-tokens): the
    /// <c>requested_token_type</c> and the <c>issued_token_type</c> of <see cref="RequestTransactionTokenAsync"/>.
    /// </summary>
    public const string TransactionTokenType = "urn:ietf:params:oauth:token-type:txn_token";

    /// <summary>The <c>typ</c> header of a transaction token.</summary>
    public const string TransactionTokenTyp = "txn_token+jwt";

    /// <summary>
    /// RFC 8693 token type of an identity assertion (ID-JAG, draft-ietf-oauth-identity-assertion-authz-grant): the
    /// <c>requested_token_type</c> and the <c>issued_token_type</c> of <see cref="RequestIdentityAssertionAsync"/>.
    /// </summary>
    public const string IdentityAssertionTokenType = "urn:ietf:params:oauth:token-type:id-jag";

    /// <summary>The <c>typ</c> header of an identity assertion.</summary>
    public const string IdentityAssertionTyp = "oauth-id-jag+jwt";

    /// <summary>The value that an authorization server lists in <c>authorization_grant_profiles_supported</c> when it accepts identity assertions.</summary>
    public const string IdentityAssertionGrantProfile = "urn:ietf:params:oauth:grant-profile:id-jag";

    private readonly HttpTransport _http;
    private readonly string? _clientId;
    private readonly string? _clientSecret;
    private IssuerKeySet? _keys;

    public AuthResource(HttpTransport http, string? clientId, string? clientSecret) : this(http)
    {
        _clientId = string.IsNullOrWhiteSpace(clientId) ? null : clientId;
        _clientSecret = string.IsNullOrWhiteSpace(clientSecret) ? null : clientSecret;
    }

    public AuthResource(HttpTransport http)
    {
        _http = http;
    }

    // ── Authorization URLs ─────────────────────────────────────────────

    /// <summary>The URL to redirect a user to in order to start the authorization-code flow.</summary>
    public string AuthorizationUrl(AuthorizationUrlRequest request)
    {
        var route = _http.Resolve(Routes.OAuthAuthorize);
        return _http.BaseUrl + route.Path + "?" + HttpTransport.FormEncode(AuthorizationParameters(request));
    }

    /// <summary>
    /// The authorization URL for a pushed request (RFC 9126 §4): only <c>client_id</c> and the <c>request_uri</c> that
    /// <see cref="PushAuthorizationRequestAsync(AuthorizationUrlRequest, ClientAuthentication?, CancellationToken)"/> returned.
    /// </summary>
    public string AuthorizationUrl(string clientId, string requestUri)
    {
        if (string.IsNullOrWhiteSpace(clientId) || string.IsNullOrWhiteSpace(requestUri))
        {
            throw new LumoAuthValidationException("clientId and requestUri are required to build an authorization URL for a pushed request");
        }
        var route = _http.Resolve(Routes.OAuthAuthorize);
        return _http.BaseUrl + route.Path + "?" + HttpTransport.FormEncode(new[]
        {
            new KeyValuePair<string, string?>("client_id", clientId),
            new KeyValuePair<string, string?>("request_uri", requestUri),
        });
    }

    /// <summary>
    /// Pushes the parameters of an authorization request to LumoAuth (RFC 9126), so that they never pass through the
    /// browser. Then send the user to <c>AuthorizationUrl(clientId, pushed.RequestUri)</c>. Needed when the application
    /// has "Require PAR" on, and for FAPI. A confidential client authenticates with <paramref name="client"/>; a public
    /// client sends its client ID only (leave <paramref name="client"/> null).
    /// <code>
    /// var pushed = await lumo.Auth.PushAuthorizationRequestAsync(
    ///     new AuthorizationUrlRequest(clientId, redirectUri) { State = state, CodeChallenge = pkce.Challenge },
    ///     ClientAuthentication.SecretBasic(clientId, clientSecret));
    /// return Results.Redirect(lumo.Auth.AuthorizationUrl(clientId, pushed.RequestUri));
    /// </code>
    /// </summary>
    public async Task<PushedAuthorization> PushAuthorizationRequestAsync(AuthorizationUrlRequest request, ClientAuthentication? client = null, CancellationToken cancellationToken = default)
    {
        var form = AuthorizationParameters(request).ToDictionary(p => p.Key, p => p.Value, StringComparer.Ordinal);
        return await PushAsync(request.ClientId, form, client, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Pushes a signed request object (JAR, RFC 9101) from <see cref="CreateRequestObject"/>: the body carries
    /// <c>client_id</c> and <c>request</c> only.
    /// </summary>
    public async Task<PushedAuthorization> PushAuthorizationRequestAsync(string clientId, string requestObject, ClientAuthentication? client = null, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(clientId) || string.IsNullOrWhiteSpace(requestObject))
        {
            throw new LumoAuthValidationException("clientId and a signed request object are required to push a request object");
        }
        var form = new Dictionary<string, string?>(StringComparer.Ordinal) { ["client_id"] = clientId, ["request"] = requestObject };
        return await PushAsync(clientId, form, client, cancellationToken).ConfigureAwait(false);
    }

    private async Task<PushedAuthorization> PushAsync(string clientId, Dictionary<string, string?> form, ClientAuthentication? client, CancellationToken cancellationToken)
    {
        var apiRequest = ApiRequest.Empty();
        ApplyClient(form, apiRequest, client, clientId);
        // A DPoP proof binds the code to the key (RFC 9449 §10).
        var pushed = await _http.CallAsync<PushedAuthorization>(Routes.OAuthPar, null, apiRequest.WithForm(form).NoAuth().WithDpopProof(), cancellationToken).ConfigureAwait(false);
        if (pushed is null || string.IsNullOrWhiteSpace(pushed.RequestUri))
        {
            throw new LumoAuthValidationException("the PAR endpoint returned no request_uri");
        }
        return pushed;
    }

    /// <summary>
    /// Signs a request object (JAR, RFC 9101): a JWT with header <c>typ: oauth-authz-req+jwt</c>, <c>alg</c> and <c>kid</c>
    /// of the key, whose claims are the authorization parameters plus <c>iss</c> = the client ID, <c>aud</c> = the
    /// organization's issuer, <c>iat</c>, <c>nbf</c>, <c>exp</c> (5 minutes by default, at most 10) and <c>jti</c>. Send it
    /// with <see cref="PushAuthorizationRequestAsync(string, string, ClientAuthentication?, CancellationToken)"/>, or as the
    /// <c>request</c> parameter of an authorization URL (<c>Extra</c>). Register the key's public JWK on the application.
    /// </summary>
    /// <exception cref="LumoAuthValidationException">the request lacks a client ID or a redirect URI, or the lifetime is out of range</exception>
    public string CreateRequestObject(AuthorizationUrlRequest request, RequestObjectOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(options.Key);
        if (options.Lifetime < TimeSpan.FromSeconds(1) || options.Lifetime > MaxRequestObjectLifetime)
        {
            throw new LumoAuthValidationException("the request object lifetime must be 1 second to 10 minutes");
        }
        var claims = new Dictionary<string, object?>(StringComparer.Ordinal);
        foreach (var (name, value) in AuthorizationParameters(request))
        {
            claims[name] = value;
        }
        // Inside a request object, authorization_details is a JSON array, not its text (RFC 9396 §3).
        if (claims.TryGetValue(AuthorizationDetails.Parameter, out var detailsText) && detailsText is string text)
        {
            claims[AuthorizationDetails.Parameter] = Json.Parse(System.Text.Encoding.UTF8.GetBytes(text), AuthorizationDetails.Parameter);
        }
        var now = (options.TimeProvider ?? TimeProvider.System).GetUtcNow().ToUnixTimeSeconds();
        claims["iss"] = request.ClientId;
        claims["aud"] = string.IsNullOrWhiteSpace(options.Audience) ? _http.Issuer : options.Audience;
        claims["iat"] = now;
        claims["nbf"] = now;
        claims["exp"] = now + (long)options.Lifetime.TotalSeconds;
        claims["jti"] = Jws.NewJti();
        return options.Key.CreateJwt(new Dictionary<string, object?> { ["typ"] = RequestObjectTyp }, claims);
    }

    /// <summary>
    /// Verifies a signed authorization response (JARM): the <c>response</c> parameter of a callback for a request with
    /// <c>response_mode=jwt</c> (or <c>query.jwt</c>, <c>fragment.jwt</c>, <c>form_post.jwt</c>). It checks the signature
    /// against the issuer's keys from discovery (an asymmetric algorithm; <c>none</c> and HMAC are refused), <c>iss</c> =
    /// the organization's issuer, <c>aud</c> = <see cref="AuthorizationResponseOptions.ClientId"/>, <c>exp</c>, and the
    /// state when <see cref="AuthorizationResponseOptions.ExpectedState"/> is set. Only then use its code.
    /// </summary>
    /// <exception cref="LumoAuthTokenException">the response is not acceptable; <see cref="LumoAuthTokenException.Reason"/> says why</exception>
    public async Task<AuthorizationResponse> VerifyAuthorizationResponseAsync(string response, AuthorizationResponseOptions options, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (string.IsNullOrWhiteSpace(options.ClientId))
        {
            throw new LumoAuthConfigException("the client ID is required to verify an authorization response");
        }
        if (string.IsNullOrWhiteSpace(response))
        {
            throw new LumoAuthTokenException("no authorization response", LumoAuthTokenException.Reasons.Missing);
        }
        Jws.Parts parts;
        try
        {
            parts = Jws.Decode(response);
        }
        catch (LumoAuthValidationException e)
        {
            throw new LumoAuthTokenException("the authorization response is " + e.Message, LumoAuthTokenException.Reasons.Malformed, innerException: e);
        }
        var alg = parts.Algorithm;
        if (alg is null || !Jws.AsymmetricAlgorithms.Contains(alg))
        {
            throw new LumoAuthTokenException($"the authorization response's alg {alg ?? "(none)"} is not allowed", LumoAuthTokenException.Reasons.BadAlgorithm);
        }
        var keys = options.Jwks is { } pinned ? new IssuerKeySet(_http.Issuer, keys: pinned) : (_keys ??= IssuerKeySet.For(_http));
        var key = await keys.FindAsync(parts.KeyId, cancellationToken).ConfigureAwait(false)
                  ?? throw new LumoAuthTokenException($"no signing key with kid \"{parts.KeyId}\" in the issuer's keys", LumoAuthTokenException.Reasons.UnknownKey);
        if (!Jws.Verify(parts, key))
        {
            throw new LumoAuthTokenException("the authorization response's signature is invalid", LumoAuthTokenException.Reasons.BadSignature);
        }
        var claims = parts.Payload;
        var iss = Json.GetString(claims, "iss");
        if (iss is null || iss.TrimEnd('/') != _http.Issuer.TrimEnd('/'))
        {
            throw new LumoAuthTokenException("the authorization response comes from another issuer", LumoAuthTokenException.Reasons.WrongIssuer);
        }
        if (!Jws.Audiences(claims).Contains(options.ClientId))
        {
            throw new LumoAuthTokenException("the authorization response is for another client", LumoAuthTokenException.Reasons.WrongAudience);
        }
        var now = (options.TimeProvider ?? TimeProvider.System).GetUtcNow().ToUnixTimeSeconds();
        if (Jws.NumberClaim(claims, "exp") is not { } exp || now - (long)options.ClockSkew.TotalSeconds >= exp)
        {
            throw new LumoAuthTokenException("the authorization response has expired", LumoAuthTokenException.Reasons.Expired);
        }
        var code = Json.GetString(claims, "code");
        var error = Json.GetString(claims, "error");
        if (code is null && error is null)
        {
            // An ID token also names the issuer and the client: only an authorization response carries code or error.
            throw new LumoAuthTokenException("the JWT is not an authorization response (no code and no error)", LumoAuthTokenException.Reasons.MissingClaim);
        }
        var state = Json.GetString(claims, "state");
        if (options.ExpectedState is { } expected
            && (state is null || !CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(state), Encoding.UTF8.GetBytes(expected))))
        {
            throw new LumoAuthTokenException("the state of the authorization response does not match", LumoAuthTokenException.Reasons.WrongState);
        }
        return new AuthorizationResponse(code, state, iss, error, Json.GetString(claims, "error_description"), claims);
    }

    // ── Token endpoint ─────────────────────────────────────────────────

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
        var apiRequest = ApiRequest.Empty();
        if (request.Client is { } client)
        {
            ApplyClient(form, apiRequest, client, request.ClientId);
        }
        else
        {
            PutIfPresent(form, "client_secret", request.ClientSecret);
        }
        PutIfPresent(form, "code_verifier", request.CodeVerifier);
        PutTokenRequestDetails(form, request.AuthorizationDetails);
        return TokenRequestAsync(form, cancellationToken, apiRequest);
    }

    /// <summary>
    /// <c>authorization_details</c> of a token request (RFC 9396 §6): null asks for the whole grant (nothing is sent),
    /// an empty list for none (<c>[]</c>), a list for that part of the grant.
    /// </summary>
    private static void PutTokenRequestDetails(Dictionary<string, string?> form, IReadOnlyList<object>? details)
    {
        if (details is not null)
        {
            form[Models.AuthorizationDetails.Parameter] = Models.AuthorizationDetails.ToParameter(details) ?? "[]";
        }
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
        var apiRequest = ApiRequest.Empty();
        if (request.Client is { } client)
        {
            ApplyClient(form, apiRequest, client, request.ClientId);
        }
        else
        {
            PutIfPresent(form, "client_secret", request.ClientSecret);
        }
        if (request.Scopes.Count > 0)
        {
            form["scope"] = ModelHelpers.JoinScopes(request.Scopes);
        }
        PutTokenRequestDetails(form, request.AuthorizationDetails);
        return TokenRequestAsync(form, cancellationToken, apiRequest);
    }

    /// <summary>The machine-to-machine client-credentials grant. No scopes means the client's defaults.</summary>
    public Task<TokenResponse> ClientCredentialsAsync(string clientId, string clientSecret, IEnumerable<string>? scopes = null, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(clientId) || string.IsNullOrWhiteSpace(clientSecret))
        {
            throw new LumoAuthValidationException("clientId and clientSecret are both required for the client-credentials grant");
        }
        return ClientCredentialsAsync(ClientAuthentication.SecretPost(clientId, clientSecret), scopes, cancellationToken);
    }

    /// <summary>
    /// The client-credentials grant with any client authentication, for example <c>private_key_jwt</c> with a
    /// <see cref="ClientAssertionSigner"/>: <c>ClientAuthentication.PrivateKeyJwt(clientId, signer)</c>.
    /// </summary>
    public Task<TokenResponse> ClientCredentialsAsync(ClientAuthentication client, IEnumerable<string>? scopes = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(client);
        var form = new Dictionary<string, string?>(StringComparer.Ordinal) { ["grant_type"] = "client_credentials" };
        var apiRequest = ApiRequest.Empty();
        ApplyClient(form, apiRequest, client, null);
        var scopeList = scopes?.ToArray() ?? Array.Empty<string>();
        if (scopeList.Length > 0)
        {
            form["scope"] = ModelHelpers.JoinScopes(scopeList);
        }
        return TokenRequestAsync(form, cancellationToken, apiRequest);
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
        RefuseAgentApiKey(request.SubjectToken, "a subject token");
        RefuseAgentApiKey(request.ActorToken, "an actor token");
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
        if (request.Client is { } client)
        {
            apiRequest.WithClientAuthentication(client, () => _http.Issuer);
        }
        return TokenRequestAsync(form, cancellationToken, apiRequest);
    }

    // ── Transaction tokens ─────────────────────────────────────────────

    [GeneratedRegex(@"^[\x21-\x7E]{1,64}\z")]
    private static partial Regex PurposePattern();

    /// <summary>
    /// An agent API key (<c>agk_…</c>) is the credential of LumoAuth's own API. It is never a subject token or an
    /// actor token, from whatever place the value comes. The message does not hold the value.
    /// </summary>
    private static void RefuseAgentApiKey(string? token, string role)
    {
        if (token is not null && token.TrimStart().StartsWith(LumoAgent.ApiKeyPrefix, StringComparison.Ordinal))
        {
            throw new LumoAuthConfigException(
                $"an agent API key cannot be {role}: this call needs an OAuth access token. Give the agent a client secret, a private key or an enrollment for it");
        }
    }

    /// <summary>
    /// The application of a call: the given client authentication, else the client ID and secret of the client's
    /// options. Without either, the call fails before any request.
    /// </summary>
    private ClientAuthentication ApplicationOf(ClientAuthentication? client, string call)
    {
        if (client is not null)
        {
            return client;
        }
        if (_clientId is null || _clientSecret is null)
        {
            throw new LumoAuthConfigException(
                $"{call} needs the credential of an application: set ClientId and ClientSecret in the options "
                + $"({LumoAuthEnvironment.ClientId} and {LumoAuthEnvironment.ClientSecret}), or pass a ClientAuthentication");
        }
        return ClientAuthentication.SecretPost(_clientId, _clientSecret);
    }

    /// <summary>
    /// Exchanges the token of an incoming request for a transaction token (draft-ietf-oauth-transaction-tokens). The
    /// entry service of a call chain makes this call. The transaction token is a signed JWT that lasts 300 seconds
    /// and carries the user, the scope, the purpose and the requesting workload to the services behind the entry
    /// service. They check it with <see cref="Tokens.TransactionTokenVerifier"/>.
    /// <code>
    /// TransactionToken txn = await lumo.Auth.RequestTransactionTokenAsync(incomingAccessToken, purpose: "schedule-meeting", scopes: ["calendar:read"]);
    /// request.Headers.Add("Txn-Token", txn.Token);
    /// </code>
    /// <para>LumoAuth sets the audience and the lifetime, so the call has no argument for them. A transaction token is
    /// not an access token: send it in a header of its own, never as a bearer token.</para>
    /// </summary>
    /// <param name="subjectToken">The token of the incoming request.</param>
    /// <param name="purpose">What the transaction is for, such as <c>schedule-meeting</c>: 1 to 64 printable ASCII characters without a space.</param>
    /// <param name="scopes">Fewer scopes than the subject token holds. Without them the transaction token carries the scope of the subject token.</param>
    /// <param name="subjectTokenType"><see cref="TokenTypeAccessToken"/> (the default), <see cref="TokenTypeIdToken"/> or <see cref="TokenTypeJwt"/>.</param>
    /// <param name="client">The application that makes the call. Default: <c>ClientId</c> and <c>ClientSecret</c> of the client's options.</param>
    /// <param name="cancellationToken">Cancels the request.</param>
    /// <exception cref="LumoAuthValidationException">An empty subject token, a refresh token as subject or a malformed purpose (no request is sent), or an answer that is not a transaction token.</exception>
    /// <exception cref="LumoAuthConfigException">No application credential is configured or given (no request is sent).</exception>
    /// <exception cref="LumoAuthApiException"><c>invalid_request</c> (transaction tokens are not switched on), <c>unauthorized_client</c> (the application has no token exchange), <c>invalid_scope</c>.</exception>
    public async Task<TransactionToken> RequestTransactionTokenAsync(
        string subjectToken, string? purpose = null, IEnumerable<string>? scopes = null, string? subjectTokenType = null,
        ClientAuthentication? client = null, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(subjectToken))
        {
            throw new LumoAuthValidationException("subjectToken is required: the token of the incoming request");
        }
        var type = string.IsNullOrWhiteSpace(subjectTokenType) ? TokenTypeAccessToken : subjectTokenType;
        if (type is not (TokenTypeAccessToken or TokenTypeIdToken or TokenTypeJwt))
        {
            throw new LumoAuthValidationException("subjectTokenType is TokenTypeAccessToken, TokenTypeIdToken or TokenTypeJwt: a refresh token cannot become a transaction token");
        }
        if (purpose is not null && !PurposePattern().IsMatch(purpose))
        {
            throw new LumoAuthValidationException("purpose is 1 to 64 printable ASCII characters without a space, for example \"schedule-meeting\"");
        }
        RefuseAgentApiKey(subjectToken, "a subject token");
        var application = ApplicationOf(client, "RequestTransactionTokenAsync");
        var form = new Dictionary<string, string?>(StringComparer.Ordinal)
        {
            ["grant_type"] = GrantTypeTokenExchange,
            ["subject_token"] = subjectToken,
            ["subject_token_type"] = type,
            ["requested_token_type"] = TransactionTokenType,
        };
        PutIfPresent(form, "purpose", purpose);
        if (GrantScope(scopes) is { Length: > 0 } scope)
        {
            // The scope narrows through azd, whose only member is "scope".
            form["azd"] = Json.EncodeToString(new Dictionary<string, string>(StringComparer.Ordinal) { ["scope"] = scope });
        }
        var apiRequest = ApiRequest.Empty().WithClientAuthentication(application, () => _http.Issuer).WithForm(form).NoAuth().WithoutDefaultHeaders().WithDpopProof();
        var answer = await _http.CallElementAsync(Routes.OAuthToken, null, apiRequest, cancellationToken).ConfigureAwait(false);
        var token = Json.GetString(answer, "access_token");
        if (string.IsNullOrWhiteSpace(token) || Json.GetString(answer, "issued_token_type") != TransactionTokenType)
        {
            throw new LumoAuthValidationException("unexpected answer to a transaction token request: no token of type " + TransactionTokenType);
        }
        return new TransactionToken(token, WholeSeconds(Json.GetProperty(answer, "expires_in")), TransactionTokenType);
    }

    // ── Identity assertions (Cross App Access, ID-JAG) ─────────────────

    /// <summary>
    /// Exchanges a user's ID token for an identity assertion (ID-JAG) that names the authorization server of another
    /// application. The application presents the assertion there with
    /// <see cref="RedeemIdentityAssertionAsync(string, IEnumerable{string}?, ClientAuthentication?, CancellationToken)"/>
    /// and gets an access token, and the user sees no second consent screen.
    /// <code>
    /// IdentityAssertion assertion = await lumo.Auth.RequestIdentityAssertionAsync(idToken, "https://auth.wiki-app.example.com", scopes: ["mcp:read"]);
    /// </code>
    /// <para>An assertion works once and lasts five minutes. The SDK never keeps one.</para>
    /// </summary>
    /// <param name="idToken">The user's ID token, issued to this application.</param>
    /// <param name="audience">
    /// The issuer of the other authorization server, exactly as its discovery document publishes it. The SDK sends it
    /// as given, and a trailing slash counts.
    /// </param>
    /// <param name="scopes">The scopes to ask for, in your order.</param>
    /// <param name="resource">The API or MCP server that the access token will be for (RFC 8707).</param>
    /// <param name="client">The application that makes the call. Default: <c>ClientId</c> and <c>ClientSecret</c> of the client's options.</param>
    /// <param name="cancellationToken">Cancels the request.</param>
    /// <exception cref="LumoAuthValidationException">An empty ID token or audience (no request is sent), or an answer that is not an assertion.</exception>
    /// <exception cref="LumoAuthConfigException">No application credential is configured or given (no request is sent).</exception>
    /// <exception cref="LumoAuthApiException"><c>invalid_target</c> (no policy for the audience), <c>invalid_scope</c>, <c>invalid_grant</c>, <c>unauthorized_client</c> or <c>access_denied</c>.</exception>
    public async Task<IdentityAssertion> RequestIdentityAssertionAsync(
        string idToken, string audience, IEnumerable<string>? scopes = null, string? resource = null,
        ClientAuthentication? client = null, CancellationToken cancellationToken = default)
    {
        RefuseAgentApiKey(idToken, "a subject token");
        if (string.IsNullOrWhiteSpace(idToken))
        {
            throw new LumoAuthValidationException("idToken is required: the user's ID token");
        }
        if (string.IsNullOrWhiteSpace(audience))
        {
            throw new LumoAuthValidationException("audience is required: the issuer of the other application's authorization server");
        }
        var application = ApplicationOf(client, "RequestIdentityAssertionAsync");
        // The audience goes out as the caller wrote it. The subject is always an ID token.
        var form = new Dictionary<string, string?>(StringComparer.Ordinal)
        {
            ["grant_type"] = GrantTypeTokenExchange,
            ["requested_token_type"] = IdentityAssertionTokenType,
            ["subject_token"] = idToken,
            ["subject_token_type"] = TokenTypeIdToken,
            ["audience"] = audience,
        };
        PutIfPresent(form, "scope", GrantScope(scopes));
        PutIfPresent(form, "resource", resource);
        var apiRequest = ApiRequest.Empty().WithClientAuthentication(application, () => _http.Issuer).WithForm(form).NoAuth().WithoutDefaultHeaders();
        var answer = await _http.CallElementAsync(Routes.OAuthToken, null, apiRequest, cancellationToken).ConfigureAwait(false);
        var assertion = Json.GetString(answer, "access_token");
        if (string.IsNullOrWhiteSpace(assertion) || Json.GetString(answer, "issued_token_type") != IdentityAssertionTokenType)
        {
            throw new LumoAuthValidationException("unexpected answer to an identity assertion request: no assertion of type " + IdentityAssertionTokenType);
        }
        return new IdentityAssertion(assertion, WholeSeconds(Json.GetProperty(answer, "expires_in")), Json.GetString(answer, "scope"), audience);
    }

    /// <summary>
    /// Presents an identity assertion at the token endpoint of the organization that this client is configured for,
    /// and returns the access token. The application authenticates with its credential at this organization. With a
    /// DPoP signer in the client's options the access token is bound to the key. The answer has no refresh token: when
    /// the access token expires, request a new assertion and redeem it.
    /// <para>An assertion works once. The SDK does not repeat the call after an error.</para>
    /// </summary>
    /// <param name="assertion">The assertion.</param>
    /// <param name="scopes">Fewer scopes than the assertion carries.</param>
    /// <param name="client">The application at this organization. Default: <c>ClientId</c> and <c>ClientSecret</c> of the client's options.</param>
    /// <param name="cancellationToken">Cancels the request.</param>
    /// <exception cref="LumoAuthValidationException">An empty assertion (no request is sent), or an answer without an access token.</exception>
    /// <exception cref="LumoAuthConfigException">No application credential is configured or given (no request is sent).</exception>
    /// <exception cref="LumoAuthApiException"><c>invalid_grant</c> (a replayed or expired assertion, an unknown issuer, or a user who cannot be matched), <c>invalid_scope</c>, <c>unauthorized_client</c> or <c>access_denied</c>.</exception>
    public async Task<TokenResponse> RedeemIdentityAssertionAsync(string assertion, IEnumerable<string>? scopes = null, ClientAuthentication? client = null, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(assertion))
        {
            throw new LumoAuthValidationException("assertion is required: the identity assertion");
        }
        var application = ApplicationOf(client, "RedeemIdentityAssertionAsync");
        // The assertion carries the audience and the resource: the form names neither.
        var form = new Dictionary<string, string?>(StringComparer.Ordinal)
        {
            ["grant_type"] = JwtBearerGrant,
            ["assertion"] = assertion,
        };
        PutIfPresent(form, "scope", GrantScope(scopes));
        var apiRequest = ApiRequest.Empty().WithClientAuthentication(application, () => _http.Issuer).WithoutDefaultHeaders();
        return await TokenRequestAsync(form, cancellationToken, apiRequest).ConfigureAwait(false);
    }

    /// <summary>
    /// <see cref="RedeemIdentityAssertionAsync(string, IEnumerable{string}?, ClientAuthentication?, CancellationToken)"/>
    /// with the <see cref="IdentityAssertion"/> that <see cref="RequestIdentityAssertionAsync"/> returned.
    /// </summary>
    public Task<TokenResponse> RedeemIdentityAssertionAsync(IdentityAssertion assertion, IEnumerable<string>? scopes = null, ClientAuthentication? client = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(assertion);
        return RedeemIdentityAssertionAsync(assertion.Assertion, scopes, client, cancellationToken);
    }

    // ── Workload Authorization Grant ───────────────────────────────────

    /// <summary>
    /// Asks LumoAuth for a Workload Authorization Grant for an agent (draft-carleton-workload-authz-grant-02). The
    /// organization is the agent's platform and LumoAuth its Workload Identity Provider: the answer is a short-lived
    /// signed statement that names the agent at one other authorization server. The agent presents it there with
    /// <see cref="RedeemWorkloadGrantAsync(WorkloadGrant, string, IEnumerable{string}?, string?, CancellationToken)"/>
    /// and gets an access token from that server.
    /// <code>
    /// WorkloadGrant grant = await lumo.Auth.RequestWorkloadGrantAsync(agentToken, "https://auth.tickets.example");
    /// </code>
    /// <para>The subject token is the credential of this call: the SDK sends no client authentication, no API key and
    /// no bearer token with it. With a DPoP signer in the client's options the request carries a proof, as a
    /// DPoP-bound agent token needs. <see cref="LumoAgent.RequestWorkloadGrantAsync"/> does all of this with the
    /// agent's own token.</para>
    /// <para>The SDK never keeps a grant: each call asks LumoAuth for a new one.</para>
    /// </summary>
    /// <param name="subjectToken">The agent's own access token.</param>
    /// <param name="audience">
    /// The issuer identifier of the other authorization server, exactly as it is listed in the portal under
    /// Agents › Agent platforms. The SDK sends it as given, and a trailing slash counts.
    /// </param>
    /// <param name="scopes">Some of the scopes that are listed for that server, in your order. Without them the grant carries all of them.</param>
    /// <param name="subjectTokenType">What <paramref name="subjectToken"/> is: <see cref="TokenTypeAccessToken"/> (the default) or <see cref="TokenTypeJwt"/>.</param>
    /// <param name="cancellationToken">Cancels the request.</param>
    /// <exception cref="LumoAuthValidationException">an empty token or audience (no request is sent), or an answer that is not a grant</exception>
    /// <exception cref="LumoAuthApiException">
    /// LumoAuth refused: <c>invalid_target</c> (the server is not listed, or the agent is not named for it),
    /// <c>invalid_scope</c>, <c>invalid_grant</c> or <c>budget_exceeded</c>
    /// </exception>
    public Task<WorkloadGrant> RequestWorkloadGrantAsync(string subjectToken, string audience, IEnumerable<string>? scopes = null, string? subjectTokenType = null, CancellationToken cancellationToken = default)
        => RequestWorkloadGrantCoreAsync(subjectToken, audience, scopes, subjectTokenType, withDpopProof: true, cancellationToken);

    /// <summary>
    /// <see cref="RequestWorkloadGrantAsync"/> with a choice about the DPoP proof: <see cref="LumoAgent"/> sends one
    /// only when its own token is DPoP-bound.
    /// </summary>
    internal async Task<WorkloadGrant> RequestWorkloadGrantCoreAsync(string subjectToken, string audience, IEnumerable<string>? scopes, string? subjectTokenType, bool withDpopProof, CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(subjectToken))
        {
            throw new LumoAuthValidationException("subjectToken is required: the agent's own access token");
        }
        if (string.IsNullOrWhiteSpace(audience))
        {
            throw new LumoAuthValidationException("audience is required: the issuer identifier of the authorization server");
        }
        RefuseAgentApiKey(subjectToken, "a subject token");
        // The audience goes out as the caller wrote it: LumoAuth compares it as an exact string with the listed one.
        var form = new Dictionary<string, string?>(StringComparer.Ordinal)
        {
            ["grant_type"] = GrantTypeTokenExchange,
            ["requested_token_type"] = WorkloadGrantTokenType,
            ["audience"] = audience,
            ["subject_token"] = subjectToken,
            ["subject_token_type"] = string.IsNullOrWhiteSpace(subjectTokenType) ? TokenTypeAccessToken : subjectTokenType,
        };
        PutIfPresent(form, "scope", GrantScope(scopes));
        // The subject token is the only credential: no client authentication, and no credential of the client.
        var apiRequest = ApiRequest.Empty().WithForm(form).NoAuth().WithoutDefaultHeaders();
        if (withDpopProof)
        {
            apiRequest.WithDpopProof();
        }
        var answer = await _http.CallElementAsync(Routes.OAuthToken, null, apiRequest, cancellationToken).ConfigureAwait(false);
        // Only a non-empty access_token of the grant type is a grant; any other 2xx answer is refused.
        var grant = Json.GetString(answer, "access_token");
        if (grant is null || Json.GetString(answer, "issued_token_type") != WorkloadGrantTokenType)
        {
            throw new LumoAuthValidationException("unexpected answer to a Workload Authorization Grant request: no grant of type " + WorkloadGrantTokenType);
        }
        return new WorkloadGrant(grant, WholeSeconds(Json.GetProperty(answer, "expires_in")), Json.GetString(answer, "scope"), audience);
    }

    /// <summary>A JSON number as whole seconds; null for anything else.</summary>
    private static int? WholeSeconds(JsonElement? value)
    {
        if (value is not { ValueKind: JsonValueKind.Number } number)
        {
            return null;
        }
        if (number.TryGetInt32(out var whole))
        {
            return whole;
        }
        return number.TryGetDouble(out var real) && real is >= int.MinValue and <= int.MaxValue ? (int)real : null;
    }

    /// <summary>
    /// Presents a Workload Authorization Grant at a token endpoint and gets an access token for one resource
    /// (draft-carleton-workload-authz-grant-02, the RFC 7523 JWT bearer grant).
    /// <code>
    /// TokenResponse token = await lumo.Auth.RedeemWorkloadGrantAsync(
    ///     grant, "https://tickets.example/mcp", tokenEndpoint: "https://auth.tickets.example/oauth/token");
    /// </code>
    /// <para>Without <paramref name="tokenEndpoint"/> the grant goes to the token endpoint of the organization that
    /// this client is configured for: use that when the organization registered the agent's platform. With it, the
    /// grant goes to that URL and nowhere else: the token endpoint of the authorization server that the grant was
    /// requested for.</para>
    /// <para>The grant is the only credential of this call. The SDK sends no client ID, no client secret, no client
    /// assertion, no API key and no bearer token with it, also when the client is configured with them. The client's
    /// <see cref="LumoAuthOptions.DefaultHeaders"/> named <c>Authorization</c> and <c>X-API-Key</c> are left out, and a
    /// token endpoint that you name gets none of the default headers. With a DPoP signer in the client's options the
    /// request carries a proof for the token endpoint it goes to, so the access token is bound to the key
    /// (<see cref="TokenResponse.TokenType"/> is then <c>DPoP</c>).</para>
    /// <para>A grant works once, and the answer never holds a refresh token: when the access token expires, request a
    /// new grant and redeem it. The SDK sends the request once more only after a <c>use_dpop_nonce</c> answer.</para>
    /// <para>Redirects: the SDK does not follow a redirect of this call. The <see cref="HttpClient"/> that the SDK
    /// creates follows none, so a redirect answer is a <see cref="LumoAuthApiException"/> with the 3xx status. An
    /// <see cref="HttpClient"/> that you supply in <see cref="LumoAuthOptions.HttpClient"/> decides for itself: give
    /// it a handler with <c>AllowAutoRedirect = false</c>, so that a grant is never sent on to another address.</para>
    /// </summary>
    /// <param name="assertion">The grant: <see cref="WorkloadGrant.Grant"/> of <see cref="RequestWorkloadGrantAsync"/>, or a grant that the agent's platform signed.</param>
    /// <param name="resource">The one API or MCP server that the token is for (RFC 8707).</param>
    /// <param name="scopes">Narrows what the authorization server would give, in your order.</param>
    /// <param name="tokenEndpoint">
    /// The token endpoint of another authorization server: an absolute URL that starts with <c>https://</c> in lower
    /// case (<c>http://</c> only for <c>localhost</c>, <c>127.0.0.1</c> and <c>[::1]</c>), without a fragment, without
    /// user information (<c>user:password@</c>) and without white space. The SDK posts to the URL as given: it does
    /// not trim or rewrite it.
    /// </param>
    /// <param name="cancellationToken">Cancels the request.</param>
    /// <exception cref="LumoAuthValidationException">an empty grant or resource, or a token endpoint that is not an acceptable URL; no request is sent</exception>
    /// <exception cref="LumoAuthApiException">the authorization server refused the grant</exception>
    public async Task<TokenResponse> RedeemWorkloadGrantAsync(string assertion, string resource, IEnumerable<string>? scopes = null, string? tokenEndpoint = null, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(assertion))
        {
            throw new LumoAuthValidationException("assertion is required: the Workload Authorization Grant");
        }
        if (string.IsNullOrWhiteSpace(resource))
        {
            throw new LumoAuthValidationException("resource is required: the one API or MCP server the token is for");
        }
        var url = tokenEndpoint is null ? null : ExternalTokenEndpoint(tokenEndpoint);
        var form = new Dictionary<string, string?>(StringComparer.Ordinal)
        {
            ["grant_type"] = JwtBearerGrant,
            ["assertion"] = assertion,
            ["resource"] = resource,
        };
        PutIfPresent(form, "scope", GrantScope(scopes));
        // The grant is the only credential. Another authorization server gets none of the client's default headers.
        var apiRequest = ApiRequest.Empty().WithForm(form).NoAuth().WithDpopProof().WithoutDefaultHeaders(all: url is not null);
        if (url is not null)
        {
            apiRequest.ForOtherServers();
        }
        var token = url is null
            ? await _http.CallAsync<TokenResponse>(Routes.OAuthToken, null, apiRequest, cancellationToken).ConfigureAwait(false)
            // Another authorization server: this URL and no other. A redirect answer is an error, not a second request with the grant.
            : await _http.SendAsync<TokenResponse>("POST", url, apiRequest, cancellationToken).ConfigureAwait(false);
        if (token is null || string.IsNullOrWhiteSpace(token.AccessToken))
        {
            throw new LumoAuthValidationException("the token endpoint returned no access_token");
        }
        return token;
    }

    /// <summary>
    /// <see cref="RedeemWorkloadGrantAsync(string, string, IEnumerable{string}?, string?, CancellationToken)"/> with the
    /// <see cref="WorkloadGrant"/> that <see cref="RequestWorkloadGrantAsync"/> returned.
    /// </summary>
    public Task<TokenResponse> RedeemWorkloadGrantAsync(WorkloadGrant grant, string resource, IEnumerable<string>? scopes = null, string? tokenEndpoint = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(grant);
        return RedeemWorkloadGrantAsync(grant.Grant, resource, scopes, tokenEndpoint, cancellationToken);
    }

    /// <summary>The scopes of a grant call as one value, in the caller's order; null for none.</summary>
    private static string? GrantScope(IEnumerable<string>? scopes)
        => scopes is null ? null : string.Join(' ', scopes.Where(scope => !string.IsNullOrEmpty(scope)));

    /// <summary>
    /// Checks a token endpoint that the caller names for a grant. A grant is a credential, so it goes only to an
    /// absolute <c>https</c> URL (<c>http</c> for <c>localhost</c>, <c>127.0.0.1</c> and <c>[::1]</c>) without a
    /// fragment, without user information and without white space or control characters, with the scheme written in
    /// lower case. Returns the URL as given.
    /// </summary>
    internal static string ExternalTokenEndpoint(string url)
    {
        // The raw string first: Uri trims white space by itself, and the SDK sends the string as it is.
        if (string.IsNullOrEmpty(url)
            || url.Any(c => c <= ' ' || c == '\u007f' || char.IsWhiteSpace(c) || char.IsControl(c))
            || url.Contains('#')
            // The scheme in lower case, as written: the SDK refuses another spelling and never rewrites the URL.
            || !(url.StartsWith("https://", StringComparison.Ordinal) || url.StartsWith("http://", StringComparison.Ordinal))
            || !Uri.TryCreate(url, UriKind.Absolute, out var uri)
            || (uri.Scheme != Uri.UriSchemeHttps && uri.Scheme != Uri.UriSchemeHttp)
            || string.IsNullOrEmpty(uri.Host)
            || uri.UserInfo.Length > 0
            || Authority(url).Contains('@')
            || (uri.Scheme == Uri.UriSchemeHttp && uri.Host.ToLowerInvariant() is not ("localhost" or "127.0.0.1" or "[::1]")))
        {
            // The message does not quote the value: a URL with user information would put a password in a log.
            throw new LumoAuthValidationException(
                "tokenEndpoint must be an absolute https:// URL (the scheme in lower case) without a fragment and without "
                + "user information (http:// only for localhost, 127.0.0.1 and [::1])");
        }
        return url;
    }

    /// <summary>The part of a URL between <c>://</c> and the path or the query, as written.</summary>
    private static string Authority(string url)
    {
        var start = url.IndexOf("://", StringComparison.Ordinal);
        if (start < 0)
        {
            return "";
        }
        var rest = url[(start + 3)..];
        var end = rest.IndexOfAny(new[] { '/', '?', '#', '\\' });
        return end < 0 ? rest : rest[..end];
    }

    // ── Device authorization (RFC 8628) ────────────────────────────────

    /// <summary>
    /// Starts the device authorization grant (RFC 8628) for a CLI, a TV or an agent on a host without a browser. Show the
    /// user <see cref="DeviceAuthorization.UserCode"/> and <see cref="DeviceAuthorization.VerificationUri"/>, then call
    /// <see cref="PollDeviceTokenAsync(DeviceAuthorization, TokenPollOptions?, CancellationToken)"/>. The application must
    /// allow the device grant.
    /// <code>
    /// var device = await lumo.Auth.DeviceAuthorizationAsync(new DeviceAuthorizationRequest { ClientId = clientId, Scopes = ["openid", "offline_access"] });
    /// Console.WriteLine($"Open {device.VerificationUri} and enter {device.UserCode}");
    /// TokenResponse tokens = await lumo.Auth.PollDeviceTokenAsync(device, new TokenPollOptions { ClientId = clientId });
    /// </code>
    /// </summary>
    public async Task<DeviceAuthorization> DeviceAuthorizationAsync(DeviceAuthorizationRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        var form = new Dictionary<string, string?>(StringComparer.Ordinal);
        if (request.Scopes.Count > 0)
        {
            form["scope"] = ModelHelpers.JoinScopes(request.Scopes);
        }
        PutIfPresent(form, "resource", request.Resource);
        PutIfPresent(form, AuthorizationDetails.Parameter, AuthorizationDetails.ToParameter(request.AuthorizationDetails));
        var apiRequest = ApiRequest.Empty();
        ApplyClient(form, apiRequest, request.Client, request.ClientId);
        var device = await _http.CallAsync<DeviceAuthorization>(Routes.OAuthDeviceAuthorization, null, apiRequest.WithForm(form).NoAuth(), cancellationToken).ConfigureAwait(false);
        if (device is null || string.IsNullOrWhiteSpace(device.DeviceCode))
        {
            throw new LumoAuthValidationException("the device authorization endpoint returned no device_code");
        }
        return device;
    }

    /// <summary>
    /// Polls the token endpoint until the user approves the device (tokens), refuses (<see cref="LumoAuthApprovalDeniedException"/>)
    /// or the code expires (<see cref="LumoAuthApprovalTimeoutException"/>). It waits the server's interval before each
    /// request, 5 seconds more after each <c>slow_down</c>, and stops at the <c>expires_in</c> of the authorization.
    /// Other errors are the usual API exceptions.
    /// </summary>
    public Task<TokenResponse> PollDeviceTokenAsync(DeviceAuthorization authorization, TokenPollOptions? options = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(authorization);
        var effective = (options ?? new TokenPollOptions()) with
        {
            Interval = options?.Interval ?? TimeSpan.FromSeconds(authorization.Interval > 0 ? authorization.Interval : 5),
            ExpiresIn = options?.ExpiresIn ?? (authorization.ExpiresIn > 0 ? TimeSpan.FromSeconds(authorization.ExpiresIn) : null),
        };
        return PollDeviceTokenAsync(authorization.DeviceCode, effective, cancellationToken);
    }

    /// <summary><see cref="PollDeviceTokenAsync(DeviceAuthorization, TokenPollOptions?, CancellationToken)"/> with a stored device code.</summary>
    public Task<TokenResponse> PollDeviceTokenAsync(string deviceCode, TokenPollOptions options, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(deviceCode))
        {
            throw new LumoAuthValidationException("a device code is required");
        }
        ArgumentNullException.ThrowIfNull(options);
        return PollAsync(new Dictionary<string, string?>(StringComparer.Ordinal) { ["grant_type"] = GrantTypeDeviceCode, ["device_code"] = deviceCode }, options, cancellationToken);
    }

    // ── CIBA ───────────────────────────────────────────────────────────

    /// <summary>
    /// Asks a user to approve a sign-in on their own device (OpenID CIBA, poll mode): LumoAuth reaches the user by push
    /// or by email, and the application polls with <see cref="PollBackchannelTokenAsync(BackchannelAuthentication, TokenPollOptions, CancellationToken)"/>.
    /// The application must have CIBA turned on and authenticate as a confidential client. An unknown user gets an answer
    /// of the same shape; it then never completes.
    /// </summary>
    public async Task<BackchannelAuthentication> BackchannelAuthorizeAsync(BackchannelAuthenticationRequest request, ClientAuthentication client, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(client);
        OAuthFlowRules.RequireOneHint(request);
        if (request.Scopes.Count == 0)
        {
            throw new LumoAuthValidationException("a CIBA request needs scopes (openid at least)");
        }
        var form = new Dictionary<string, string?>(StringComparer.Ordinal) { ["scope"] = ModelHelpers.JoinScopes(request.Scopes) };
        PutIfPresent(form, "login_hint", request.LoginHint);
        PutIfPresent(form, "id_token_hint", request.IdTokenHint);
        PutIfPresent(form, "login_hint_token", request.LoginHintToken);
        PutIfPresent(form, "binding_message", request.BindingMessage);
        PutIfPresent(form, "acr_values", request.AcrValues);
        if (request.RequestedExpiry is { } expiry)
        {
            form["requested_expiry"] = expiry.ToString(System.Globalization.CultureInfo.InvariantCulture);
        }
        foreach (var (name, value) in request.Extra)
        {
            // LumoAuth's application CIBA does not read authorization_details (it belongs to an agent's approval request):
            // refuse it rather than send something that the person would never be asked to approve.
            if (string.Equals(name, AuthorizationDetails.Parameter, StringComparison.Ordinal))
            {
                throw new LumoAuthValidationException("an application's CIBA request does not take authorization_details: LumoAuth would ignore it. "
                    + "To ask a person to approve an agent's action, use LumoAgent.Approvals.RequireAsync");
            }
            form[name] = value;
        }
        var apiRequest = ApiRequest.Empty();
        ApplyClient(form, apiRequest, client, null);
        var answer = await _http.CallAsync<BackchannelAuthentication>(Routes.OAuthBackchannelAuthorize, null, apiRequest.WithForm(form).NoAuth(), cancellationToken).ConfigureAwait(false);
        if (answer is null || string.IsNullOrWhiteSpace(answer.AuthReqId))
        {
            throw new LumoAuthValidationException("the backchannel authentication endpoint returned no auth_req_id");
        }
        return answer;
    }

    /// <summary>
    /// Polls the token endpoint with the CIBA grant until the user approves (tokens), refuses
    /// (<see cref="LumoAuthApprovalDeniedException"/>) or the request expires (<see cref="LumoAuthApprovalTimeoutException"/>),
    /// with the same timing rules as the device grant. <paramref name="options"/> must name the same client.
    /// </summary>
    public Task<TokenResponse> PollBackchannelTokenAsync(BackchannelAuthentication authentication, TokenPollOptions options, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(authentication);
        ArgumentNullException.ThrowIfNull(options);
        var effective = options with
        {
            Interval = options.Interval ?? TimeSpan.FromSeconds(authentication.Interval is > 0 ? authentication.Interval.Value : 5),
            ExpiresIn = options.ExpiresIn ?? (authentication.ExpiresIn > 0 ? TimeSpan.FromSeconds(authentication.ExpiresIn) : null),
        };
        return PollBackchannelTokenAsync(authentication.AuthReqId, effective, cancellationToken);
    }

    /// <summary><see cref="PollBackchannelTokenAsync(BackchannelAuthentication, TokenPollOptions, CancellationToken)"/> with a stored <c>auth_req_id</c>.</summary>
    public Task<TokenResponse> PollBackchannelTokenAsync(string authReqId, TokenPollOptions options, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(authReqId))
        {
            throw new LumoAuthValidationException("an auth_req_id is required");
        }
        ArgumentNullException.ThrowIfNull(options);
        return PollAsync(new Dictionary<string, string?>(StringComparer.Ordinal) { ["grant_type"] = GrantTypeCiba, ["auth_req_id"] = authReqId }, options, cancellationToken);
    }

    /// <summary>The polling loop of the device and CIBA grants (RFC 8628 §3.4 and §3.5, CIBA Core §11).</summary>
    private async Task<TokenResponse> PollAsync(Dictionary<string, string?> grant, TokenPollOptions options, CancellationToken cancellationToken)
    {
        TraceContext.BeginCall(); // every poll carries one trace ID
        var time = options.TimeProvider ?? TimeProvider.System;
        var interval = options.Interval is { } given && given > TimeSpan.Zero ? given : TimeSpan.FromSeconds(5);
        DateTimeOffset? deadline = options.ExpiresIn is { } expiresIn ? time.GetUtcNow() + expiresIn : null;
        while (true)
        {
            if (deadline is { } end && time.GetUtcNow() + interval > end)
            {
                throw new LumoAuthApprovalTimeoutException("the user did not answer before the request expired", "deadline");
            }
            await Task.Delay(interval, time, cancellationToken).ConfigureAwait(false);
            var form = new Dictionary<string, string?>(grant, StringComparer.Ordinal);
            var apiRequest = ApiRequest.Empty();
            ApplyClient(form, apiRequest, options.Client, options.ClientId);
            try
            {
                return await TokenRequestAsync(form, cancellationToken, apiRequest).ConfigureAwait(false);
            }
            catch (LumoAuthApiException e) when (e.Code == "authorization_pending")
            {
                // Keep polling at the same interval.
            }
            catch (LumoAuthApiException e) when (e.Code == "slow_down")
            {
                interval += SlowDownIncrement;
            }
            catch (LumoAuthApiException e) when (e.Code == "access_denied")
            {
                throw new LumoAuthApprovalDeniedException(e.Message, e.Code, e);
            }
            catch (LumoAuthApiException e) when (e.Code == "expired_token")
            {
                throw new LumoAuthApprovalTimeoutException(e.Message, e.Code, e);
            }
        }
    }

    // ── Introspection, revocation, registration, UserInfo ─────────────

    /// <summary>
    /// Asks LumoAuth about a token (RFC 7662). <c>Active == false</c> is a normal result, never an exception: the token is
    /// unknown, expired, revoked, or not for this client. Only the client the token was issued to (or an API in its
    /// <c>aud</c>) gets <c>Active == true</c>. A public client cannot introspect.
    /// </summary>
    public async Task<TokenIntrospection> IntrospectAsync(string token, ClientAuthentication client, string? tokenTypeHint = null, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(token))
        {
            throw new LumoAuthValidationException("token is required to introspect");
        }
        ArgumentNullException.ThrowIfNull(client);
        var form = new Dictionary<string, string?>(StringComparer.Ordinal) { ["token"] = token };
        PutIfPresent(form, "token_type_hint", tokenTypeHint);
        var apiRequest = ApiRequest.Empty();
        ApplyClient(form, apiRequest, client, null);
        return await _http.CallAsync<TokenIntrospection>(Routes.OAuthIntrospect, null, apiRequest.WithForm(form).NoAuth(), cancellationToken).ConfigureAwait(false)
               ?? throw new LumoAuthValidationException("the introspection endpoint returned no body");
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
        var apiRequest = ApiRequest.Empty();
        if (request.Client is { } client)
        {
            ApplyClient(form, apiRequest, client, null);
        }
        else
        {
            PutIfPresent(form, "client_id", request.ClientId);
            PutIfPresent(form, "client_secret", request.ClientSecret);
        }
        // The revocation endpoint authenticates through the form body (or HTTP Basic, or a client assertion).
        await _http.CallElementAsync(Routes.OAuthRevoke, null, apiRequest.WithForm(form).NoAuth(), cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Registers a client (RFC 7591), for an MCP client or an agent that registers itself. With
    /// <paramref name="initialAccessToken"/> the request carries it as a bearer token; without one it carries this
    /// client's own credential (an API key with <c>admin:clients:register</c> registers without one), or nothing, where the
    /// organization allows open registration. Keep the <see cref="ClientRegistration.ClientSecret"/> and the
    /// <see cref="ClientRegistration.RegistrationAccessToken"/> in a secret store: they are shown once.
    /// </summary>
    public async Task<ClientRegistration> RegisterClientAsync(ClientMetadata metadata, string? initialAccessToken = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(metadata);
        var request = ApiRequest.Json(metadata.ToBody());
        SafeValues.RefuseBlank(initialAccessToken, nameof(initialAccessToken));
        if (initialAccessToken is not null)
        {
            request.Header("Authorization", "Bearer " + initialAccessToken);
        }
        var registration = await _http.CallAsync<ClientRegistration>(Routes.OAuthRegisterClient, null, request, cancellationToken).ConfigureAwait(false);
        if (registration is null || string.IsNullOrWhiteSpace(registration.ClientId))
        {
            throw new LumoAuthValidationException("the registration endpoint returned no client_id");
        }
        return registration;
    }

    /// <summary>Reads a registered client's stored metadata (RFC 7592) with the registration access token from <see cref="RegisterClientAsync"/>.</summary>
    public async Task<ClientRegistration> GetClientConfigurationAsync(string clientId, string registrationAccessToken, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(clientId) || string.IsNullOrWhiteSpace(registrationAccessToken))
        {
            throw new LumoAuthValidationException("clientId and the registration access token are required");
        }
        var parameters = new Dictionary<string, string>(StringComparer.Ordinal) { ["clientId"] = clientId };
        var request = ApiRequest.Empty().Header("Authorization", "Bearer " + registrationAccessToken);
        return await _http.CallAsync<ClientRegistration>(Routes.OAuthGetClientConfiguration, parameters, request, cancellationToken).ConfigureAwait(false)
               ?? throw new LumoAuthValidationException("the client configuration endpoint returned no body");
    }

    /// <summary>The OIDC UserInfo claims for an access token, or for the client's own credential when null.</summary>
    public async Task<UserInfo> UserInfoAsync(string? accessToken = null, CancellationToken cancellationToken = default)
    {
        SafeValues.RefuseBlank(accessToken, nameof(accessToken));
        var request = ApiRequest.Empty();
        if (accessToken is not null)
        {
            request.Header("Authorization", "Bearer " + accessToken);
        }
        return await _http.CallAsync<UserInfo>(Routes.OAuthUserinfo, null, request, cancellationToken).ConfigureAwait(false)
               ?? throw new LumoAuthValidationException("the userinfo endpoint returned no body");
    }

    // ── Client attestation ─────────────────────────────────────────────

    /// <summary>
    /// The two headers of OAuth attestation-based client authentication: <c>OAuth-Client-Attestation</c> (the attestation
    /// JWT as given) and <c>OAuth-Client-Attestation-PoP</c> (a new proof signed with <paramref name="instanceKey"/>,
    /// <c>aud</c> = the organization's issuer). For requests that the SDK does not send; the SDK's own calls take
    /// <see cref="ClientAuthentication.Attestation"/>. Make new headers for every request: each proof is accepted once.
    /// </summary>
    public IReadOnlyDictionary<string, string> ClientAttestationHeaders(string attestation, JwtSigningKey instanceKey, string? challenge = null, string? clientId = null)
    {
        ArgumentNullException.ThrowIfNull(instanceKey);
        var id = string.IsNullOrWhiteSpace(clientId) ? ClientAuthentication.SubjectOf(attestation) : clientId;
        return ClientAuthentication.AttestationHeaders(attestation, instanceKey, id, _http.Issuer, challenge, TimeProvider.System);
    }

    // ── Internals ──────────────────────────────────────────────────────

    /// <summary>The authorization parameters of a request, in the order of the URL, with Extra last (it wins).</summary>
    private static List<KeyValuePair<string, string?>> AuthorizationParameters(AuthorizationUrlRequest request)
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
        var query = new List<KeyValuePair<string, string?>>
        {
            new("response_type", string.IsNullOrWhiteSpace(request.ResponseType) ? "code" : request.ResponseType),
            new("client_id", request.ClientId),
            new("redirect_uri", request.RedirectUri),
            new("scope", string.IsNullOrWhiteSpace(request.Scope) ? AuthorizationUrlRequest.DefaultScope : request.Scope),
        };
        void Add(string name, string? value)
        {
            if (!string.IsNullOrWhiteSpace(value))
            {
                query.Add(new(name, value));
            }
        }
        Add("state", request.State);
        if (!string.IsNullOrWhiteSpace(request.CodeChallenge))
        {
            query.Add(new("code_challenge", request.CodeChallenge));
            query.Add(new("code_challenge_method", string.IsNullOrWhiteSpace(request.CodeChallengeMethod) ? "S256" : request.CodeChallengeMethod));
        }
        Add("prompt", request.Prompt);
        Add("access_type", request.AccessType);
        Add("response_mode", request.ResponseMode);
        Add("nonce", request.Nonce);
        Add("resource", request.Resource);
        Add(AuthorizationDetails.Parameter, AuthorizationDetails.ToParameter(request.AuthorizationDetails));
        foreach (var (name, value) in request.Extra)
        {
            query.RemoveAll(pair => pair.Key == name);
            query.Add(new(name, value));
        }
        return query;
    }

    /// <summary>
    /// Adds client authentication to a form: the given method, else <paramref name="clientId"/> as a public client. A
    /// method whose client ID differs from <paramref name="clientId"/> is refused before any request.
    /// </summary>
    private void ApplyClient(Dictionary<string, string?> form, ApiRequest apiRequest, ClientAuthentication? client, string? clientId)
    {
        if (client is null)
        {
            if (string.IsNullOrWhiteSpace(clientId))
            {
                throw new LumoAuthValidationException("a client ID or a client authentication is required");
            }
            form["client_id"] = clientId;
            return;
        }
        if (!string.IsNullOrWhiteSpace(clientId) && client.ClientId != clientId)
        {
            throw new LumoAuthValidationException($"the client authentication is for {client.ClientId}, not {clientId}");
        }
        if (client.Method == ClientAuthentication.AuthMethod.ClientSecretBasic)
        {
            // HTTP Basic names the client; the body carries no client_id (RFC 6749 §2.3.1).
            form.Remove("client_id");
        }
        // Applied by the transport for each attempt: a DPoP nonce retry signs a new assertion or attestation proof.
        apiRequest.WithClientAuthentication(client, () => _http.Issuer);
    }

    private async Task<TokenResponse> TokenRequestAsync(Dictionary<string, string?> form, CancellationToken cancellationToken, ApiRequest? request = null)
    {
        // With a DPoP signer the proof binds the issued token to its key.
        var token = await _http.CallAsync<TokenResponse>(Routes.OAuthToken, null, (request ?? ApiRequest.Empty()).WithForm(form).NoAuth().WithDpopProof(), cancellationToken).ConfigureAwait(false);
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

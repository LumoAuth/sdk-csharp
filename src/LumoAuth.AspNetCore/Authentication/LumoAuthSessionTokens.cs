using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using LumoAuth.Errors;
using LumoAuth.Internal;
using LumoAuth.Jose;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Http;
using Microsoft.Extensions.Options;

namespace LumoAuth.AspNetCore.Authentication;

/// <summary>Which OpenID Connect scheme the session tokens belong to. Set by <c>AddLumoAuthOpenIdConnect</c>.</summary>
internal sealed class LumoAuthSessionOptions
{
    public string OpenIdConnectScheme { get; set; } = LumoAuthDefaults.OpenIdConnectScheme;
}

/// <summary>
/// The tokens of the signed-in user's session (saved by the OpenID Connect sign-in with <c>SaveTokens</c>), kept fresh.
/// <code>
/// app.MapGet("/orders", async (LumoAuthSessionTokens tokens) => (await tokens.GetAccessTokenAsync()) is { } token ? … : Results.Challenge());
/// builder.Services.AddHttpClient("orders").AddLumoAuthUserToken("https://orders.example.com");   // the token, and DPoP proofs, for this server
/// </code>
/// <see cref="GetAccessTokenAsync"/> renews the access token a minute before it expires, with the application's client
/// authentication (secret or <c>private_key_jwt</c>) and, with <c>UseDpop</c>, a DPoP proof of the session's key. It
/// stores the new tokens in the session, and keeps the ID token when LumoAuth sends none, so the sign-out still
/// carries <c>id_token_hint</c>. Concurrent requests of one session share one refresh. Call it before the response
/// starts: it writes the session cookie.
/// </summary>
public sealed class LumoAuthSessionTokens
{
    /// <summary>How long before its expiry the access token is renewed.</summary>
    public static readonly TimeSpan RenewBefore = TimeSpan.FromSeconds(60);

    private readonly IHttpContextAccessor _accessor;
    private readonly LumoAuthSignIn _signIn;
    private readonly IOptionsMonitor<OpenIdConnectOptions> _oidc;
    private readonly IOptions<LumoAuthSessionOptions> _session;

    internal LumoAuthSessionTokens(IHttpContextAccessor accessor, LumoAuthSignIn signIn, IOptionsMonitor<OpenIdConnectOptions> oidc, IOptions<LumoAuthSessionOptions> session)
    {
        _accessor = accessor;
        _signIn = signIn;
        _oidc = oidc;
        _session = session;
    }

    /// <summary>The DPoP signer that the session's tokens are bound to, or null.</summary>
    public IDpopProofProvider? Dpop => _signIn.Dpop;

    /// <summary>
    /// A valid access token of the current user, renewed when it expires within a minute; null when nobody is signed in
    /// or the session holds no token. A refused refresh throws (the person must sign in again).
    /// </summary>
    public async Task<string?> GetAccessTokenAsync(CancellationToken cancellationToken = default)
    {
        var http = _accessor.HttpContext ?? throw new InvalidOperationException("LumoAuthSessionTokens needs an HTTP request");
        var scheme = await SessionSchemeAsync(http).ConfigureAwait(false);
        var result = await http.AuthenticateAsync(scheme).ConfigureAwait(false);
        if (!result.Succeeded || result.Properties is not { } properties || result.Principal is null)
        {
            return null;
        }
        var token = properties.GetTokenValue("access_token");
        if (string.IsNullOrEmpty(token))
        {
            return null;
        }
        var expiresAt = DateTimeOffset.TryParse(properties.GetTokenValue("expires_at"), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var at) ? at : (DateTimeOffset?)null;
        var refreshToken = properties.GetTokenValue("refresh_token");
        if (expiresAt is null || expiresAt.Value - DateTimeOffset.UtcNow > RenewBefore || string.IsNullOrEmpty(refreshToken))
        {
            return token;
        }
        var fresh = await _signIn.RefreshAsync(refreshToken, cancellationToken).ConfigureAwait(false);
        var values = properties.GetTokens().ToDictionary(t => t.Name, t => t.Value, StringComparer.Ordinal);
        values["access_token"] = fresh.AccessToken;
        if (!string.IsNullOrEmpty(fresh.RefreshToken))
        {
            values["refresh_token"] = fresh.RefreshToken;
        }
        // LumoAuth may answer a refresh without an ID token: the session keeps the one of the sign-in for the sign-out.
        if (!string.IsNullOrEmpty(fresh.IdToken))
        {
            values["id_token"] = fresh.IdToken;
        }
        if (!string.IsNullOrEmpty(fresh.TokenType))
        {
            values["token_type"] = fresh.TokenType;
        }
        values["expires_at"] = DateTimeOffset.UtcNow.AddSeconds(fresh.ExpiresIn > 0 ? fresh.ExpiresIn : 3600).ToString("o", CultureInfo.InvariantCulture);
        properties.StoreTokens(values.Select(v => new AuthenticationToken { Name = v.Key, Value = v.Value }));
        await http.SignInAsync(scheme, result.Principal, properties).ConfigureAwait(false);
        return fresh.AccessToken;
    }

    /// <summary>
    /// Puts the session's token on a request: <c>Authorization: DPoP</c> with a new proof (with <c>ath</c>, and
    /// <paramref name="nonce"/> or the remembered one) for a DPoP session, else <c>Authorization: Bearer</c>. False when the
    /// session holds no token.
    /// </summary>
    public async Task<bool> AuthorizeAsync(HttpRequestMessage request, string? nonce = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        var token = await GetAccessTokenAsync(cancellationToken).ConfigureAwait(false);
        if (token is null)
        {
            return false;
        }
        request.Headers.Remove("DPoP");
        if (_signIn.Dpop is { } dpop)
        {
            request.Headers.Authorization = new AuthenticationHeaderValue(DpopProofSigner.Scheme, token);
            request.Headers.TryAddWithoutValidation("DPoP", dpop.CreateProof(request.Method.Method, request.RequestUri!.ToString(), token, nonce));
        }
        else
        {
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        }
        return true;
    }

    /// <summary>
    /// Ends the session of this request: LumoAuth refused its refresh token, so the person must sign in again. Only the
    /// application's own session is removed. The sign-out still asks LumoAuth to revoke the tokens, and a failure of
    /// that request never keeps the session.
    /// </summary>
    internal async Task EndAsync(HttpContext http)
    {
        try
        {
            await http.SignOutAsync(await SessionSchemeAsync(http).ConfigureAwait(false)).ConfigureAwait(false);
        }
        catch (InvalidOperationException)
        {
            // No sign-in scheme holds a session: there is nothing to end.
        }
    }

    /// <summary>Whether a scheme is the one that holds the LumoAuth session.</summary>
    internal async Task<bool> IsSessionSchemeAsync(HttpContext http, string? scheme)
    {
        if (scheme is null)
        {
            return false;
        }
        try
        {
            return string.Equals(await SessionSchemeAsync(http).ConfigureAwait(false), scheme, StringComparison.Ordinal);
        }
        catch (InvalidOperationException)
        {
            return false; // no sign-in scheme
        }
    }

    private async Task<string> SessionSchemeAsync(HttpContext http)
    {
        var scheme = _oidc.Get(_session.Value.OpenIdConnectScheme).SignInScheme;
        if (!string.IsNullOrEmpty(scheme))
        {
            return scheme;
        }
        var schemes = http.RequestServices.GetRequiredService<IAuthenticationSchemeProvider>();
        return (await schemes.GetDefaultSignInSchemeAsync().ConfigureAwait(false))?.Name
               ?? throw new InvalidOperationException("no sign-in scheme holds the LumoAuth session");
    }
}

/// <summary>
/// Puts the signed-in user's LumoAuth token on the requests of an <see cref="HttpClient"/> (see
/// <c>AddLumoAuthUserToken()</c>): <see cref="LumoAuthSessionTokens.AuthorizeAsync"/>, and one more attempt with the
/// server's nonce after a 401 <c>use_dpop_nonce</c>. A request without a session goes out without a token. A request to
/// a server that the application did not name is refused, with and without a session.
/// </summary>
internal sealed class LumoAuthUserTokenHandler : DelegatingHandler
{
    private readonly IHttpContextAccessor _accessor;
    private readonly LumoAuthUserTokenOrigins _origins;
    private readonly Uri? _lumoAuth;

    public LumoAuthUserTokenHandler(IHttpContextAccessor accessor, LumoAuthUserTokenOrigins origins, LumoAuthClient? lumo)
    {
        _accessor = accessor;
        _origins = origins;
        _lumoAuth = lumo is null ? null : new Uri(lumo.BaseUrl);
    }

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        if (request.RequestUri is not { IsAbsoluteUri: true } target
            || !(_origins.Allows(target) || (_lumoAuth is not null && SafeValues.SameOrigin(_lumoAuth, target))))
        {
            var origin = request.RequestUri is { IsAbsoluteUri: true } uri ? SafeValues.Origin(uri) : "an unknown server";
            throw new LumoAuthValidationException(
                $"this HttpClient carries the signed-in user's LumoAuth token, and {origin} is not a server that it may go to. "
                + "Name the server: AddLumoAuthUserToken(\"https://orders.example.com\"), or set the BaseAddress in AddHttpClient. Use another HttpClient for other servers");
        }
        var tokens = _accessor.HttpContext?.RequestServices.GetService<LumoAuthSessionTokens>();
        if (tokens is null || !await tokens.AuthorizeAsync(request, null, cancellationToken).ConfigureAwait(false))
        {
            return await base.SendAsync(request, cancellationToken).ConfigureAwait(false);
        }
        if (request.Content is not null)
        {
            await request.Content.LoadIntoBufferAsync().ConfigureAwait(false);
        }
        var response = await base.SendAsync(request, cancellationToken).ConfigureAwait(false);
        if (tokens.Dpop is { } dpop && response.StatusCode == HttpStatusCode.Unauthorized
            && response.Headers.TryGetValues(DpopProofSigner.NonceHeader, out var values) && values.FirstOrDefault() is { Length: > 0 } nonce)
        {
            dpop.SetNonce(request.RequestUri!.ToString(), nonce);
            if (response.Headers.WwwAuthenticate.Any(h => h.ToString().Contains(DpopProofSigner.UseDpopNonce, StringComparison.OrdinalIgnoreCase)))
            {
                response.Dispose();
                await tokens.AuthorizeAsync(request, nonce, cancellationToken).ConfigureAwait(false);
                return await base.SendAsync(request, cancellationToken).ConfigureAwait(false);
            }
        }
        return response;
    }
}

/// <summary>Registration of <see cref="LumoAuthUserTokenHandler"/>.</summary>
public static class LumoAuthUserTokenHttpClientBuilderExtensions
{
    /// <summary>
    /// Sends the signed-in user's LumoAuth token (with DPoP proofs when the sign-in uses <c>UseDpop</c>) with the requests
    /// of this client, renewing it as needed. Needs <c>AddLumoAuthWebAppAuthentication</c> (or <c>AddLumoAuthOpenIdConnect</c>)
    /// with <c>SaveTokens</c>.
    /// <para>The token goes to the server of the client's <see cref="HttpClient.BaseAddress"/>, when
    /// <c>AddHttpClient</c> or <c>ConfigureHttpClient</c> sets it, and to LumoAuth. A request to any other server throws
    /// <see cref="LumoAuthValidationException"/> and is not sent: name such a server with the other overload. The client
    /// follows no redirect.</para>
    /// </summary>
    public static IHttpClientBuilder AddLumoAuthUserToken(this IHttpClientBuilder builder) => Add(builder, Array.Empty<string>());

    /// <summary>
    /// <see cref="AddLumoAuthUserToken(IHttpClientBuilder)"/> for a client that calls these servers too. An entry is an
    /// origin: the scheme, the host and the port count, and a path does not.
    /// </summary>
    /// <exception cref="LumoAuthConfigException">an entry is not an http(s) address</exception>
    public static IHttpClientBuilder AddLumoAuthUserToken(this IHttpClientBuilder builder, params string[] origins)
    {
        ArgumentNullException.ThrowIfNull(origins);
        return Add(builder, origins);
    }

    private static IHttpClientBuilder Add(IHttpClientBuilder builder, string[] origins)
    {
        ArgumentNullException.ThrowIfNull(builder);
        var allowed = new LumoAuthUserTokenOrigins(origins);
        builder.Services.AddHttpContextAccessor();
        // The last action of the client's configuration, so it sees the base address that the application set.
        builder.Services.PostConfigure<HttpClientFactoryOptions>(builder.Name, o => o.HttpClientActions.Add(client => allowed.Add(client.BaseAddress)));
        LumoAuthHttpClientSafety.RefuseRedirects(builder);
        LumoAuthHttpClientSafety.RedactHeaders(builder);
        return builder.AddHttpMessageHandler(sp => new LumoAuthUserTokenHandler(sp.GetRequiredService<IHttpContextAccessor>(), allowed, sp.GetService<LumoAuthClient>()));
    }
}

using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using LumoAuth.Errors;
using LumoAuth.Jose;
using LumoAuth.Models;
using Microsoft.Extensions.Options;

namespace LumoAuth.AspNetCore.Authentication;

/// <summary>
/// What the browser sign-in needs besides the handler's options: the application's client assertion signer, the DPoP
/// signer, the LumoAuth endpoints, and a client for the token calls of the integration (refresh, JARM keys). One per app.
/// </summary>
internal sealed class LumoAuthSignIn : IDisposable
{
    private readonly bool _ownsSigner;
    private readonly bool _ownsDpop;
    private readonly ConcurrentDictionary<string, Lazy<Task<TokenResponse>>> _refreshes = new(StringComparer.Ordinal);

    public LumoAuthSignIn(IOptions<LumoAuthOptions> lumo, IOptions<LumoAuthLoginOptions> login, IServiceProvider services)
    {
        Login = login.Value;
        Signer = Login.ClientAssertionSigner;
        if (Signer is null && !string.IsNullOrWhiteSpace(Login.PrivateKey))
        {
            Signer = ClientAssertionSigner.FromPem(Login.PrivateKey, Login.KeyId, Login.SigningAlgorithm);
            _ownsSigner = true;
        }
        Dpop = Login.Dpop;
        if (Dpop is null && Login.UseDpop)
        {
            Dpop = string.IsNullOrWhiteSpace(Login.DpopPrivateKey) ? DpopProofSigner.Generate() : DpopProofSigner.FromPem(Login.DpopPrivateKey);
            _ownsDpop = true;
        }
        if (Login.UseSignedRequestObject && Signer is null)
        {
            throw new LumoAuthConfigException("LumoAuth:Login:UseSignedRequestObject needs the application's key: set LumoAuth:Login:PrivateKey (or ClientAssertionSigner)");
        }
        if (Login.UseSignedRequestObject && !Login.UsePushedAuthorization)
        {
            throw new LumoAuthConfigException("LumoAuth:Login:UseSignedRequestObject needs LumoAuth:Login:UsePushedAuthorization: the signed request object is pushed");
        }
        var options = lumo.Value.Clone();
        options.CredentialOptional = true;
        options.Dpop = Dpop;
        options.HttpClient ??= LumoAuthServiceCollectionExtensions.ResolveHttpClient(services, options.SkipCertValidation);
        Client = new LumoAuthClient(options);
        string Endpoint(string route) => Client.BaseUrl + Client.Transport.Resolve(route).Path;
        TokenEndpoint = Endpoint(Routes.OAuthToken);
        ParEndpoint = Endpoint(Routes.OAuthPar);
        UserInfoEndpoint = Endpoint(Routes.OAuthUserinfo);
    }

    public LumoAuthLoginOptions Login { get; }

    /// <summary>The application's client assertion signer, or null for a client with a secret or a public client.</summary>
    public ClientAssertionSigner? Signer { get; }

    /// <summary>The DPoP signer of the sessions, or null.</summary>
    public IDpopProofProvider? Dpop { get; }

    /// <summary>A client for the integration's own calls: no credential, the DPoP signer, the app's HTTP client.</summary>
    public LumoAuthClient Client { get; }

    public string TokenEndpoint { get; }

    public string ParEndpoint { get; }

    public string UserInfoEndpoint { get; }

    /// <summary>Whether the handler's backchannel needs the integration's handler.</summary>
    public bool ChangesBackchannel => Signer is not null || Dpop is not null || Login.UseSignedRequestObject;

    /// <summary>How the application authenticates at the token endpoint.</summary>
    public ClientAuthentication ClientAuthentication()
    {
        var clientId = Login.ClientId!;
        if (Signer is not null)
        {
            return Models.ClientAuthentication.PrivateKeyJwt(clientId, Signer);
        }
        return string.IsNullOrWhiteSpace(Login.ClientSecret) ? Models.ClientAuthentication.PublicClient(clientId) : Models.ClientAuthentication.SecretPost(clientId, Login.ClientSecret);
    }

    /// <summary>
    /// Refreshes once per refresh token: concurrent requests of one session share the answer, so a rotating refresh token
    /// is never sent twice. The answer is kept for 30 seconds.
    /// </summary>
    public Task<TokenResponse> RefreshAsync(string refreshToken, CancellationToken cancellationToken)
    {
        var key = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(refreshToken)));
        var lazy = _refreshes.GetOrAdd(key, hash => new Lazy<Task<TokenResponse>>(async () =>
        {
            try
            {
                return await Client.Auth.RefreshTokenAsync(new RefreshTokenRequest(refreshToken, Login.ClientId!) { Client = ClientAuthentication() }, CancellationToken.None).ConfigureAwait(false);
            }
            finally
            {
                _ = ForgetLaterAsync(key);
            }
        }));
        return lazy.Value.WaitAsync(cancellationToken);
    }

    private async Task ForgetLaterAsync(string key)
    {
        await Task.Delay(TimeSpan.FromSeconds(30)).ConfigureAwait(false);
        _refreshes.TryRemove(key, out _);
    }

    public void Dispose()
    {
        Client.Dispose();
        if (_ownsSigner)
        {
            Signer?.Dispose();
        }
        if (_ownsDpop && Dpop is IDisposable disposable)
        {
            disposable.Dispose();
        }
    }
}

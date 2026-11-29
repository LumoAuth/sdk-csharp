namespace LumoAuth.AspNetCore;

/// <summary>
/// Browser sign-in settings, bound from the <c>LumoAuth:Login</c> configuration section. Setting
/// <see cref="ClientId"/> is what enables OpenID Connect login.
/// </summary>
public sealed class LumoAuthLoginOptions
{
    /// <summary>The web application's OAuth client ID. Required.</summary>
    public string? ClientId { get; set; }

    /// <summary>The client secret; omit for a public client, which relies on PKCE alone.</summary>
    public string? ClientSecret { get; set; }

    /// <summary>Requested scopes. Default: openid, profile, email.</summary>
    public List<string> Scopes { get; set; } = new() { "openid", "profile", "email" };

    /// <summary>Where LumoAuth sends the browser back after sign-in. Default: <c>/signin-lumoauth</c>. Register <c>{your-origin}{CallbackPath}</c> on the OAuth client.</summary>
    public string CallbackPath { get; set; } = "/signin-lumoauth";

    /// <summary>Where LumoAuth sends the browser back after sign-out. Default: <c>/signout-callback-lumoauth</c>.</summary>
    public string SignedOutCallbackPath { get; set; } = "/signout-callback-lumoauth";

    /// <summary>Where users land after signing out, when nothing else says. Default: <c>/</c>.</summary>
    public string SignedOutRedirectUri { get; set; } = "/";

    /// <summary>Also request the UserInfo endpoint after sign-in, so profile claims (roles, capabilities) are present. Default: true.</summary>
    public bool GetClaimsFromUserInfoEndpoint { get; set; } = true;

    /// <summary>Keep the access and refresh tokens in the authentication session, so checks can run as the user. Default: true.</summary>
    public bool SaveTokens { get; set; } = true;

    /// <summary>
    /// Push every authorization request to LumoAuth first (pushed authorization requests, RFC 9126), so that the browser
    /// carries only <c>client_id</c> and a <c>request_uri</c>. Turn it on when the application has "Require PAR" on, or for
    /// FAPI. Default: false.
    /// <para>When the OpenID Connect handler that the app loads has its own switch (ASP.NET Core 9 and newer:
    /// <c>OpenIdConnectOptions.PushedAuthorizationBehavior</c>), this option sets it to <c>Require</c> and the handler pushes;
    /// with the ASP.NET Core 8 handler, the integration pushes the request itself, with the client secret in the body
    /// (<c>client_secret_post</c>) or, for a public client, the client ID alone. Note that the ASP.NET Core 9 handler
    /// pushes by default whenever the discovery document names a PAR endpoint, which LumoAuth's does.</para>
    /// </summary>
    public bool UsePushedAuthorization { get; set; }

    /// <summary>
    /// The application's PEM private key (PKCS#8, SEC 1 or PKCS#1), for an application that authenticates with
    /// <c>private_key_jwt</c>: the code exchange, the refresh and the pushed request carry a new client assertion each,
    /// and no client secret. Register the public key on the application. <see cref="ClientAssertionSigner"/> wins over it.
    /// </summary>
    public string? PrivateKey { get; set; }

    /// <summary>The <c>kid</c> of the registered public key, for <see cref="PrivateKey"/>.</summary>
    public string? KeyId { get; set; }

    /// <summary>The JWS algorithm of <see cref="PrivateKey"/> (for an RSA key: RS256 by default, or PS256 and the others).</summary>
    public string? SigningAlgorithm { get; set; }

    /// <summary>The signer of the client assertions, instead of <see cref="PrivateKey"/>. Not bound from configuration.</summary>
    public Jose.ClientAssertionSigner? ClientAssertionSigner { get; set; }

    /// <summary>
    /// Send the pushed request as a request object signed with the application's key (JAR, RFC 9101), as FAPI 2 Message
    /// Signing needs. Needs <see cref="UsePushedAuthorization"/> and a key (<see cref="PrivateKey"/> or
    /// <see cref="ClientAssertionSigner"/>). Default: false.
    /// </summary>
    public bool UseSignedRequestObject { get; set; }

    /// <summary>
    /// The response mode. <c>jwt</c>, <c>query.jwt</c> or <c>form_post.jwt</c> ask LumoAuth to sign its answer (JARM): the
    /// integration verifies the signature, <c>iss</c>, <c>aud</c>, <c>exp</c> and the state before it uses the code, and
    /// refuses an unsigned answer. Default: <c>query</c>.
    /// </summary>
    public string? ResponseMode { get; set; }

    /// <summary>
    /// Bind the user's tokens to a key (DPoP, RFC 9449): the pushed request, the code exchange, the refresh, UserInfo and
    /// the calls with the session's token (<see cref="Authentication.LumoAuthSessionTokens"/>,
    /// <c>AddLumoAuthUserToken()</c>) carry proofs. Default: false.
    /// </summary>
    public bool UseDpop { get; set; }

    /// <summary>
    /// The PEM private key of the DPoP proofs. Without it the integration makes a key when it starts, and the tokens of
    /// the sessions are unusable after a restart; a web farm needs one shared key.
    /// </summary>
    public string? DpopPrivateKey { get; set; }

    /// <summary>The DPoP signer, instead of <see cref="DpopPrivateKey"/>. Not bound from configuration.</summary>
    public Jose.IDpopProofProvider? Dpop { get; set; }

    /// <summary>
    /// What every sign-in asks the user to approve (RFC 9396): objects with a <c>type</c>. Set it in code; for one
    /// sign-in, call <c>properties.SetAuthorizationDetails(...)</c> on the challenge's <c>AuthenticationProperties</c>.
    /// </summary>
    public List<object> AuthorizationDetails { get; set; } = new();
}

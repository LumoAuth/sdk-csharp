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
}

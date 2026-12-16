using LumoAuth.Models;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace LumoAuth.AspNetCore.Authentication;

/// <summary>
/// Revokes the session's tokens (RFC 7009) when the app signs the person out. The session cookie holds the app's only
/// copy: without this, a refresh token that nobody uses any more stays valid until it expires. It runs for every way out
/// of the session: a sign-out through the OpenID Connect scheme, one of the cookie alone, and LumoAuth's front-channel logout.
/// </summary>
internal static class SignOutRevocation
{
    /// <summary>The longest time that a sign-out waits for LumoAuth.</summary>
    internal static readonly TimeSpan Timeout = TimeSpan.FromSeconds(5);

    /// <summary>Where ASP.NET Core's remote sign-in writes the name of its scheme, in the properties of the session.</summary>
    private const string SignedInWith = ".AuthScheme";

    private static readonly object AlreadyRevoked = new();

    /// <summary>Revokes the tokens when a cookie session that <paramref name="openIdConnectScheme"/> started ends.</summary>
    internal static void RevokeWhenTheSessionEnds(CookieAuthenticationOptions options, string openIdConnectScheme)
    {
        var events = options.Events ??= new CookieAuthenticationEvents();
        var next = events.OnSigningOut;
        events.OnSigningOut = async context =>
        {
            await RevokeAsync(context.HttpContext, context.Scheme.Name, openIdConnectScheme).ConfigureAwait(false);
            await next(context).ConfigureAwait(false);
        };
    }

    /// <summary>
    /// Revokes the refresh token of the session (which also revokes the access tokens issued with it), else the access
    /// token. Best effort: a failure is logged and never stops the sign-out.
    /// </summary>
    internal static async Task RevokeAsync(HttpContext http, string sessionScheme, string openIdConnectScheme)
    {
        try
        {
            var session = await http.AuthenticateAsync(sessionScheme).ConfigureAwait(false);
            // Only tokens of this sign-in: another provider's token must never be sent to LumoAuth.
            if (session.Properties is not { } properties
                || !properties.Items.TryGetValue(SignedInWith, out var startedBy) || startedBy != openIdConnectScheme)
            {
                return;
            }
            var refreshToken = properties.GetTokenValue("refresh_token");
            var token = string.IsNullOrEmpty(refreshToken) ? properties.GetTokenValue("access_token") : refreshToken;
            // Signing out of both schemes comes here twice in one request.
            if (string.IsNullOrEmpty(token) || (http.Items.TryGetValue(AlreadyRevoked, out var revoked) && token.Equals(revoked as string, StringComparison.Ordinal)))
            {
                return;
            }
            http.Items[AlreadyRevoked] = token;
            var signIn = http.RequestServices.GetRequiredService<LumoAuthSignIn>();
            // Not the request's token: the person may leave the page before LumoAuth has answered.
            using var timeout = new CancellationTokenSource(Timeout);
            await signIn.Client.Auth.RevokeAsync(new RevokeRequest(token)
            {
                TokenTypeHint = string.IsNullOrEmpty(refreshToken) ? RevokeRequest.HintAccessToken : RevokeRequest.HintRefreshToken,
                Client = signIn.ClientAuthentication(),
            }, timeout.Token).ConfigureAwait(false);
        }
#pragma warning disable CA1031 // A person who signs out must be signed out, whatever LumoAuth answers.
        catch (Exception e)
#pragma warning restore CA1031
        {
            http.RequestServices.GetService<ILoggerFactory>()?.CreateLogger("LumoAuth.AspNetCore.SignOut")
                .LogInformation("The tokens of the session could not be revoked at sign-out: {Error}: {Message}", e.GetType().Name, e.Message);
        }
    }
}

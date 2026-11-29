using LumoAuth.Models;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;

namespace LumoAuth.AspNetCore.Authentication;

/// <summary>
/// <c>authorization_details</c> (RFC 9396) for the OpenID Connect sign-in: the login options' default, or the entries
/// of one challenge (<see cref="LumoAuthChallengeExtensions.SetAuthorizationDetails"/>). It goes into the authorization
/// request as JSON text, so it is pushed with the other parameters, and becomes a JSON array claim in a signed request
/// object.
/// </summary>
internal static class AuthorizationDetailsParameter
{
    /// <summary>The item of the challenge's properties that holds the entries of one sign-in, as JSON text.</summary>
    internal const string Item = ".lumoauth.authorization_details";

    internal static void Apply(OpenIdConnectOptions options, LumoAuthSignIn signIn)
    {
        var fallback = AuthorizationDetails.ToParameter(signIn.Login.AuthorizationDetails);
        var events = options.Events ??= new OpenIdConnectEvents();
        var next = events.OnRedirectToIdentityProvider;
        events.OnRedirectToIdentityProvider = async context =>
        {
            await next(context).ConfigureAwait(false);
            var json = context.Properties.Items.TryGetValue(Item, out var own) && !string.IsNullOrEmpty(own) ? own : fallback;
            if (!string.IsNullOrEmpty(json) && context.ProtocolMessage.RequestType == Microsoft.IdentityModel.Protocols.OpenIdConnect.OpenIdConnectRequestType.Authentication)
            {
                context.ProtocolMessage.SetParameter(AuthorizationDetails.Parameter, json);
            }
        };
    }
}

/// <summary>Options of one LumoAuth sign-in, set on the challenge's <see cref="AuthenticationProperties"/>.</summary>
public static class LumoAuthChallengeExtensions
{
    /// <summary>
    /// Asks the user to approve these entries (RFC 9396 <c>authorization_details</c>) in this sign-in, instead of the
    /// login options' default: <c>await context.ChallengeAsync(new AuthenticationProperties { RedirectUri = "/pay" }.SetAuthorizationDetails(details))</c>.
    /// </summary>
    /// <exception cref="Errors.LumoAuthValidationException">an entry is not an object with a non-empty string <c>type</c></exception>
    public static AuthenticationProperties SetAuthorizationDetails(this AuthenticationProperties properties, IReadOnlyList<object> authorizationDetails)
    {
        ArgumentNullException.ThrowIfNull(properties);
        var json = AuthorizationDetails.ToParameter(authorizationDetails);
        if (json is null)
        {
            properties.Items.Remove(AuthorizationDetailsParameter.Item);
        }
        else
        {
            properties.Items[AuthorizationDetailsParameter.Item] = json;
        }
        return properties;
    }
}

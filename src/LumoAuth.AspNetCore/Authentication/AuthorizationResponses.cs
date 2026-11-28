using LumoAuth.Errors;
using LumoAuth.Models;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;

namespace LumoAuth.AspNetCore.Authentication;

/// <summary>
/// Checks the authorization response before the handler uses its code.
/// <list type="bullet">
/// <item>With a <c>*.jwt</c> response mode (JARM), the callback must carry one signed <c>response</c>. Its signature
/// (against the issuer's keys), <c>iss</c>, <c>aud</c> = the client ID and <c>exp</c> are verified, and its
/// <c>code</c>, <c>state</c>, <c>iss</c> and <c>error</c> become the parameters of the callback. An unsigned answer is
/// refused, so a downgrade cannot slip a plain code in.</item>
/// <item>Otherwise an <c>iss</c> parameter (RFC 9207) must name the organization's issuer, which stops a mix-up with
/// another server.</item>
/// </list>
/// </summary>
internal static class AuthorizationResponses
{
    internal static void Apply(OpenIdConnectOptions options, LumoAuthSignIn signIn)
    {
        var signed = signIn.Login.ResponseMode?.EndsWith("jwt", StringComparison.OrdinalIgnoreCase) == true;
        var events = options.Events ??= new OpenIdConnectEvents();
        var next = events.OnMessageReceived;
        events.OnMessageReceived = async context =>
        {
            var message = context.ProtocolMessage;
            var response = message.GetParameter("response");
            if (signed || !string.IsNullOrEmpty(response))
            {
                if (string.IsNullOrEmpty(response))
                {
                    context.Fail("The authorization response is not signed, but LumoAuth:Login:ResponseMode asks for a signed one (JARM).");
                    return;
                }
                AuthorizationResponse verified;
                try
                {
                    verified = await signIn.Client.Auth.VerifyAuthorizationResponseAsync(response, new AuthorizationResponseOptions { ClientId = context.Options.ClientId! }, context.HttpContext.RequestAborted).ConfigureAwait(false);
                }
                catch (LumoAuthException e)
                {
                    context.Fail("The signed authorization response was refused: " + e.Message);
                    return;
                }
                message.Parameters.Remove("response");
                void Set(string name, string? value)
                {
                    if (!string.IsNullOrEmpty(value))
                    {
                        message.SetParameter(name, value);
                    }
                }
                Set("code", verified.Code);
                Set("state", verified.State);
                Set("iss", verified.Issuer);
                Set("error", verified.Error);
                Set("error_description", verified.ErrorDescription);
            }
            else if (message.GetParameter("iss") is { Length: > 0 } iss && iss.TrimEnd('/') != signIn.Client.Issuer.TrimEnd('/'))
            {
                context.Fail("The authorization response comes from another issuer (iss).");
                return;
            }
            await next(context).ConfigureAwait(false);
        };
    }
}

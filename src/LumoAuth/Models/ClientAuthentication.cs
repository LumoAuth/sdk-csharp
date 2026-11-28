using System.Text;
using LumoAuth.Errors;

namespace LumoAuth.Models;

/// <summary>
/// How an application authenticates itself at the token endpoint (RFC 6749 §2.3, RFC 7523 §2.2). A confidential
/// application needs it for a token exchange of its own; an agent that acts with its <c>ActorToken</c> does not.
/// <code>
/// ClientAuthentication.SecretBasic(clientId, clientSecret)          // Authorization: Basic (client_secret_basic)
/// ClientAuthentication.SecretPost(clientId, clientSecret)           // client_id and client_secret in the form
/// ClientAuthentication.PrivateKeyJwt(clientId, () => SignAssertion()) // a signed client assertion JWT
/// </code>
/// The SDK has no JWT signer of its own: for <c>private_key_jwt</c>, sign each assertion with your JOSE library
/// (<c>iss</c> and <c>sub</c> = the client ID, <c>aud</c> = the organization's issuer, a short <c>exp</c> and a new
/// <c>jti</c>). The function is called once per request, because LumoAuth accepts each <c>jti</c> once.
/// </summary>
public sealed class ClientAuthentication
{
    /// <summary>The token endpoint authentication methods.</summary>
    public enum AuthMethod
    {
        ClientSecretBasic,
        ClientSecretPost,
        PrivateKeyJwt,
    }

    /// <summary>RFC 7523 client assertion type.</summary>
    public const string AssertionTypeJwtBearer = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

    private readonly string? _clientSecret;
    private readonly Func<string>? _assertion;

    private ClientAuthentication(AuthMethod method, string clientId, string? clientSecret, Func<string>? assertion)
    {
        if (string.IsNullOrWhiteSpace(clientId))
        {
            throw new LumoAuthValidationException("clientId is required for client authentication");
        }
        if (method != AuthMethod.PrivateKeyJwt && string.IsNullOrWhiteSpace(clientSecret))
        {
            throw new LumoAuthValidationException($"clientSecret is required for {method}");
        }
        if (method == AuthMethod.PrivateKeyJwt && assertion is null)
        {
            throw new LumoAuthValidationException("an assertion function is required for private_key_jwt");
        }
        Method = method;
        ClientId = clientId;
        _clientSecret = clientSecret;
        _assertion = assertion;
    }

    /// <summary><c>client_secret_basic</c>: the client ID and secret in an <c>Authorization: Basic</c> header.</summary>
    public static ClientAuthentication SecretBasic(string clientId, string clientSecret) => new(AuthMethod.ClientSecretBasic, clientId, clientSecret, null);

    /// <summary><c>client_secret_post</c>: the client ID and secret as form fields.</summary>
    public static ClientAuthentication SecretPost(string clientId, string clientSecret) => new(AuthMethod.ClientSecretPost, clientId, clientSecret, null);

    /// <summary><c>private_key_jwt</c>: a client assertion that <paramref name="assertion"/> signs, one for each request.</summary>
    public static ClientAuthentication PrivateKeyJwt(string clientId, Func<string> assertion) => new(AuthMethod.PrivateKeyJwt, clientId, null, assertion);

    public AuthMethod Method { get; }

    public string ClientId { get; }

    /// <summary>Adds the authentication to a token request: form fields, and for <c>client_secret_basic</c> the <c>Authorization</c> header. SDK-internal.</summary>
    internal void ApplyTo(IDictionary<string, string?> form, Internal.ApiRequest request)
    {
        switch (Method)
        {
            case AuthMethod.ClientSecretBasic:
                // RFC 6749 2.3.1: the ID and the secret are form-encoded before they are joined.
                var pair = FormEncode(ClientId) + ":" + FormEncode(_clientSecret!);
                request.Header("Authorization", "Basic " + Convert.ToBase64String(Encoding.UTF8.GetBytes(pair)));
                break;
            case AuthMethod.ClientSecretPost:
                form["client_id"] = ClientId;
                form["client_secret"] = _clientSecret;
                break;
            case AuthMethod.PrivateKeyJwt:
                var jwt = _assertion!();
                if (string.IsNullOrWhiteSpace(jwt))
                {
                    throw new LumoAuthValidationException("the assertion function returned no client assertion");
                }
                form["client_id"] = ClientId;
                form["client_assertion_type"] = AssertionTypeJwtBearer;
                form["client_assertion"] = jwt;
                break;
        }
    }

    private static string FormEncode(string value) => System.Net.WebUtility.UrlEncode(value);

    /// <summary>Without the secret: it shows only as present or absent.</summary>
    public override string ToString() => $"ClientAuthentication {{ Method = {Method}, ClientId = {ClientId}, ClientSecret = {(_clientSecret is null ? "absent" : "present")} }}";
}

using System.Text;
using LumoAuth.Errors;
using LumoAuth.Jose;

namespace LumoAuth.Models;

/// <summary>
/// How an application authenticates itself at the token endpoint and the other client-authenticated endpoints (PAR,
/// introspection, device authorization, CIBA): RFC 6749 §2.3, RFC 7523 §2.2 and OAuth attestation-based client
/// authentication.
/// <code>
/// ClientAuthentication.SecretBasic(clientId, clientSecret)              // Authorization: Basic (client_secret_basic)
/// ClientAuthentication.SecretPost(clientId, clientSecret)               // client_id and client_secret in the form
/// ClientAuthentication.PrivateKeyJwt(clientId, signer)                  // a client assertion that the SDK signs (private_key_jwt)
/// ClientAuthentication.PrivateKeyJwt(clientId, () => SignAssertion())   // a client assertion that your code signs
/// ClientAuthentication.Attestation(attestationJwt, instanceKey)        // attest_jwt_client_auth
/// ClientAuthentication.PublicClient(clientId)                          // a public client: client_id only
/// </code>
/// An assertion and an attestation proof are signed for every attempt of a request (also the retry after a
/// <c>use_dpop_nonce</c> answer), because LumoAuth accepts each <c>jti</c> once. Their audience is the organization's
/// issuer identifier, which the SDK knows from its options.
/// </summary>
public sealed class ClientAuthentication
{
    /// <summary>The client authentication methods.</summary>
    public enum AuthMethod
    {
        ClientSecretBasic,
        ClientSecretPost,
        PrivateKeyJwt,

        /// <summary><c>attest_jwt_client_auth</c>: the OAuth-Client-Attestation and OAuth-Client-Attestation-PoP headers.</summary>
        AttestJwtClientAuth,

        /// <summary>A public client (<c>none</c>): only <c>client_id</c> goes along.</summary>
        None,
    }

    /// <summary>RFC 7523 client assertion type.</summary>
    public const string AssertionTypeJwtBearer = ClientAssertionSigner.AssertionType;

    /// <summary>The request header that carries the client attestation JWT.</summary>
    public const string AttestationHeader = "OAuth-Client-Attestation";

    /// <summary>The request header that carries the attestation proof of possession.</summary>
    public const string AttestationPopHeader = "OAuth-Client-Attestation-PoP";

    /// <summary>The <c>typ</c> of an attestation proof of possession.</summary>
    public const string AttestationPopTyp = "oauth-client-attestation-pop+jwt";

    private readonly string? _clientSecret;
    private readonly Func<string>? _assertion;
    private readonly ClientAssertionSigner? _signer;
    private readonly string? _audience;
    private readonly string? _attestation;
    private readonly JwtSigningKey? _instanceKey;
    private readonly string? _challenge;

    private ClientAuthentication(AuthMethod method, string clientId, string? clientSecret = null, Func<string>? assertion = null,
        ClientAssertionSigner? signer = null, string? audience = null, string? attestation = null, JwtSigningKey? instanceKey = null, string? challenge = null)
    {
        if (string.IsNullOrWhiteSpace(clientId))
        {
            throw new LumoAuthValidationException("clientId is required for client authentication");
        }
        if (method is AuthMethod.ClientSecretBasic or AuthMethod.ClientSecretPost && string.IsNullOrWhiteSpace(clientSecret))
        {
            throw new LumoAuthValidationException($"clientSecret is required for {method}");
        }
        if (method == AuthMethod.PrivateKeyJwt && assertion is null && signer is null)
        {
            throw new LumoAuthValidationException("an assertion function or a ClientAssertionSigner is required for private_key_jwt");
        }
        Method = method;
        ClientId = clientId;
        _clientSecret = clientSecret;
        _assertion = assertion;
        _signer = signer;
        _audience = string.IsNullOrWhiteSpace(audience) ? null : audience;
        _attestation = attestation;
        _instanceKey = instanceKey;
        _challenge = challenge;
    }

    /// <summary><c>client_secret_basic</c>: the client ID and secret in an <c>Authorization: Basic</c> header.</summary>
    public static ClientAuthentication SecretBasic(string clientId, string clientSecret) => new(AuthMethod.ClientSecretBasic, clientId, clientSecret);

    /// <summary><c>client_secret_post</c>: the client ID and secret as form fields.</summary>
    public static ClientAuthentication SecretPost(string clientId, string clientSecret) => new(AuthMethod.ClientSecretPost, clientId, clientSecret);

    /// <summary><c>private_key_jwt</c>: a client assertion that <paramref name="assertion"/> signs; it is called for every attempt of a request, so it must sign a new one each time.</summary>
    public static ClientAuthentication PrivateKeyJwt(string clientId, Func<string> assertion) => new(AuthMethod.PrivateKeyJwt, clientId, assertion: assertion);

    /// <summary>
    /// <c>private_key_jwt</c> with the SDK's signer: a new assertion for each request, <c>iss</c> = <c>sub</c> =
    /// <paramref name="clientId"/>, <c>aud</c> = <paramref name="audience"/>, or the organization's issuer when it is null.
    /// </summary>
    public static ClientAuthentication PrivateKeyJwt(string clientId, ClientAssertionSigner signer, string? audience = null)
        => new(AuthMethod.PrivateKeyJwt, clientId, signer: signer ?? throw new ArgumentNullException(nameof(signer)), audience: audience);

    /// <summary>
    /// OAuth attestation-based client authentication (<c>attest_jwt_client_auth</c>). <paramref name="attestation"/> is
    /// the client attestation JWT from your attester, sent as it is; <paramref name="instanceKey"/> is the key that the
    /// attestation names in <c>cnf.jwk</c> and signs a new proof of possession for each request. The client ID is the
    /// attestation's <c>sub</c> unless <paramref name="clientId"/> is given; it also goes in the form, as LumoAuth asks.
    /// </summary>
    /// <exception cref="LumoAuthValidationException">the attestation is not a JWT, or names no client</exception>
    public static ClientAuthentication Attestation(string attestation, JwtSigningKey instanceKey, string? clientId = null, string? challenge = null, string? audience = null)
    {
        ArgumentNullException.ThrowIfNull(instanceKey);
        var id = string.IsNullOrWhiteSpace(clientId) ? SubjectOf(attestation) : clientId;
        return new ClientAuthentication(AuthMethod.AttestJwtClientAuth, id, attestation: attestation, instanceKey: instanceKey, challenge: challenge, audience: audience);
    }

    /// <summary>A public client: <c>client_id</c> in the form, and no secret.</summary>
    public static ClientAuthentication PublicClient(string clientId) => new(AuthMethod.None, clientId);

    /// <summary>
    /// An agent of the API key identity type in a token request: the key (<c>agk_…</c>) is the <c>client_id</c>, and
    /// nothing else is sent. <c>ToString()</c> shows that a key is present, never the key.
    /// </summary>
    public static ClientAuthentication AgentApiKey(string apiKey) => new(AuthMethod.None, apiKey) { _clientIdIsSecret = true };

    private bool _clientIdIsSecret;

    public AuthMethod Method { get; }

    public string ClientId { get; }

    /// <summary>
    /// Adds the authentication to a request: form fields, and for <c>client_secret_basic</c> the <c>Authorization</c>
    /// header, for attestation the two attestation headers. <paramref name="issuer"/> gives the audience of an assertion
    /// or a proof when none was set. SDK-internal.
    /// </summary>
    internal void ApplyTo(IDictionary<string, string?> form, Internal.ApiRequest request, Func<string> issuer)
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
                var jwt = _signer is not null ? _signer.Create(ClientId, _audience ?? issuer()) : _assertion!();
                if (string.IsNullOrWhiteSpace(jwt))
                {
                    throw new LumoAuthValidationException("the assertion function returned no client assertion");
                }
                form["client_id"] = ClientId;
                form["client_assertion_type"] = AssertionTypeJwtBearer;
                form["client_assertion"] = jwt;
                break;
            case AuthMethod.AttestJwtClientAuth:
                foreach (var (name, value) in AttestationHeaders(_attestation!, _instanceKey!, ClientId, _audience ?? issuer(), _challenge, TimeProvider.System))
                {
                    request.Header(name, value);
                }
                form["client_id"] = ClientId;
                break;
            case AuthMethod.None:
                form["client_id"] = ClientId;
                break;
        }
    }

    /// <summary>
    /// The two attestation headers: the attestation as given, and a new proof of possession signed with the instance key
    /// (header <c>typ: oauth-client-attestation-pop+jwt</c>; claims <c>iss</c> = the client ID, <c>aud</c> = the issuer,
    /// <c>jti</c>, <c>iat</c>, <c>exp</c> 60 seconds later, and <c>challenge</c> when given).
    /// </summary>
    internal static IReadOnlyDictionary<string, string> AttestationHeaders(string attestation, JwtSigningKey instanceKey, string clientId, string audience,
        string? challenge, TimeProvider time)
    {
        if (string.IsNullOrWhiteSpace(attestation) || attestation.Split('.').Length != 3)
        {
            throw new LumoAuthValidationException("the client attestation must be the JWT that the attester issued");
        }
        var iat = time.GetUtcNow().ToUnixTimeSeconds();
        var claims = new Dictionary<string, object?>(StringComparer.Ordinal)
        {
            ["iss"] = clientId,
            ["aud"] = audience,
            ["jti"] = Jws.NewJti(),
            ["iat"] = iat,
            // LumoAuth requires exp on the proof, at most 10 minutes away.
            ["exp"] = iat + 60,
        };
        if (!string.IsNullOrEmpty(challenge))
        {
            claims["challenge"] = challenge;
        }
        // The proof is checked against the attestation's cnf.jwk, so it carries no kid.
        var pop = instanceKey.CreateJwt(new Dictionary<string, object?> { ["typ"] = AttestationPopTyp, ["kid"] = null }, claims);
        return new Dictionary<string, string>(StringComparer.Ordinal) { [AttestationHeader] = attestation, [AttestationPopHeader] = pop };
    }

    /// <summary>The <c>sub</c> of an attestation JWT (unverified; the server verifies it): the client ID it attests.</summary>
    internal static string SubjectOf(string attestation)
    {
        try
        {
            var sub = Internal.Json.GetString(Jws.Decode(attestation).Payload, "sub");
            return sub ?? throw new LumoAuthValidationException("the client attestation names no client (sub)");
        }
        catch (LumoAuthValidationException e) when (e.Message.StartsWith("not a compact JWS", StringComparison.Ordinal))
        {
            throw new LumoAuthValidationException("the client attestation must be the JWT that the attester issued", e);
        }
    }

    private static string FormEncode(string value) => System.Net.WebUtility.UrlEncode(value);

    /// <summary>Without the secret: it shows only as present or absent.</summary>
    public override string ToString() => $"ClientAuthentication {{ Method = {Method}, ClientId = {(_clientIdIsSecret ? "present" : ClientId)}, ClientSecret = {(_clientSecret is null ? "absent" : "present")} }}";
}

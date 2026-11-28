using LumoAuth.AAuth;
using LumoAuth.Errors;

namespace LumoAuth.Jose;

/// <summary>
/// Signs <c>private_key_jwt</c> client assertions (RFC 7523 §2.2, OpenID Connect Core §9) for an agent or an application
/// that authenticates with a key instead of a secret.
/// <code>
/// // An agent registered with the "Private key JWT" identity type:
/// using var agent = new LumoAgent(new LumoAgentOptions
/// {
///     ClientId = "agt_0123456789abcdef",
///     ClientAssertionSigner = ClientAssertionSigner.FromPem(privateKeyPem, keyId: "agent-2026-11"),
/// });
///
/// // An application:
/// var client = ClientAuthentication.PrivateKeyJwt(clientId, signer, lumo.Issuer);
/// </code>
/// Every assertion is what LumoAuth checks: header <c>alg</c>, <c>kid</c> (when set) and
/// <c>typ: client-authentication+jwt</c>; claims <c>iss</c> = <c>sub</c> = the client ID, <c>aud</c> = the organization's
/// issuer identifier alone (not the token endpoint URL), <c>iat</c> now, <c>exp</c> at most 10 minutes later (60 seconds by
/// default) and a random <c>jti</c>. LumoAuth accepts each <c>jti</c> once, so sign a new assertion for every request.
/// Register <see cref="Jwks"/> (the public key only) on the agent or the application.
/// </summary>
public sealed class ClientAssertionSigner : IDisposable
{
    /// <summary>The <c>client_assertion_type</c> of a JWT assertion.</summary>
    public const string AssertionType = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

    /// <summary>The <c>typ</c> header of a client assertion (RFC 10070).</summary>
    public const string AssertionTyp = "client-authentication+jwt";

    /// <summary>The longest validity that LumoAuth accepts for an assertion.</summary>
    public static readonly TimeSpan MaxLifetime = TimeSpan.FromMinutes(10);

    private readonly TimeProvider _time;

    /// <summary>A signer over a key; <paramref name="lifetime"/> is 1 second to 10 minutes (default 60 seconds).</summary>
    /// <exception cref="LumoAuthValidationException">the lifetime is out of range</exception>
    public ClientAssertionSigner(JwtSigningKey key, TimeSpan? lifetime = null, TimeProvider? timeProvider = null)
    {
        Key = key ?? throw new ArgumentNullException(nameof(key));
        Lifetime = lifetime ?? TimeSpan.FromSeconds(60);
        if (Lifetime < TimeSpan.FromSeconds(1) || Lifetime > MaxLifetime)
        {
            throw new LumoAuthValidationException("the assertion lifetime must be 1 second to 10 minutes");
        }
        _time = timeProvider ?? TimeProvider.System;
    }

    /// <summary>A signer with a new key: ES256 by default, or ES384, ES512, EdDSA, RS256 to RS512, PS256 to PS512.</summary>
    public static ClientAssertionSigner Generate(string algorithm = "ES256", string? keyId = null)
        => new(JwtSigningKey.Generate(algorithm, keyId));

    /// <summary>A signer over a PEM private key (see <see cref="JwtSigningKey.FromPem"/>).</summary>
    public static ClientAssertionSigner FromPem(string pem, string? keyId = null, string? algorithm = null, TimeSpan? lifetime = null)
        => new(JwtSigningKey.FromPem(pem, keyId, algorithm), lifetime);

    /// <summary>The signing key.</summary>
    public JwtSigningKey Key { get; }

    /// <summary>The JWS algorithm of the assertions.</summary>
    public string Algorithm => Key.Algorithm;

    /// <summary>The <c>kid</c> of every assertion header, or null.</summary>
    public string? KeyId => Key.KeyId;

    /// <summary>Time from <c>iat</c> to <c>exp</c>.</summary>
    public TimeSpan Lifetime { get; }

    /// <summary>The public key as a JWK with <c>kid</c>, <c>alg</c> and <c>use: "sig"</c>.</summary>
    public Jwk Jwk => Key.PublicJwk;

    /// <summary>The key set to register on the agent or the application.</summary>
    public Jwks Jwks => Key.Jwks;

    /// <summary>Signs one assertion for <paramref name="clientId"/> (the agent or application ID), addressed to <paramref name="audience"/> (the organization's issuer).</summary>
    /// <exception cref="LumoAuthValidationException">an argument is empty</exception>
    public string Create(string clientId, string audience)
    {
        if (string.IsNullOrWhiteSpace(clientId) || string.IsNullOrWhiteSpace(audience))
        {
            throw new LumoAuthValidationException("clientId and audience are required for a client assertion");
        }
        var iat = _time.GetUtcNow().ToUnixTimeSeconds();
        var claims = new Dictionary<string, object?>(StringComparer.Ordinal)
        {
            ["iss"] = clientId,
            ["sub"] = clientId,
            ["aud"] = audience,
            ["iat"] = iat,
            ["exp"] = iat + (long)Lifetime.TotalSeconds,
            ["jti"] = Jws.NewJti(),
        };
        return Key.CreateJwt(new Dictionary<string, object?> { ["typ"] = AssertionTyp }, claims);
    }

    /// <summary>The private key as PKCS#8 PEM, for your secret store.</summary>
    public string ExportPrivateKeyPem() => Key.ExportPrivateKeyPem();

    public override string ToString() => $"ClientAssertionSigner {{ Algorithm = {Algorithm}, KeyId = {KeyId}, Lifetime = {Lifetime} }}";

    public void Dispose() => Key.Dispose();
}

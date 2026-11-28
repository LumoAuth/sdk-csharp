using System.Security.Cryptography;
using System.Text;
using LumoAuth.AAuth;
using LumoAuth.Errors;
using LumoAuth.Internal;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Pkcs;
using Org.BouncyCastle.Security;

namespace LumoAuth.Jose;

/// <summary>
/// A private key that signs JSON Web Tokens (compact JWS, RFC 7515): client assertions, DPoP proofs, request objects
/// and attestation proofs. EC and RSA keys use the base class library; Ed25519 uses BouncyCastle, which the SDK
/// already depends on for AAuth.
/// <code>
/// using var key = JwtSigningKey.Generate("ES256", keyId: "app-2026-11");
/// string pem = key.ExportPrivateKeyPem();          // keep it in your secret store
/// Jwks publicKeys = key.Jwks;                      // register these on the application or agent
///
/// using var loaded = JwtSigningKey.FromPem(pem, keyId: "app-2026-11");
/// </code>
/// <para>Algorithms: <c>ES256</c>, <c>ES384</c>, <c>ES512</c> (P-256, P-384, P-521), <c>EdDSA</c> (Ed25519), and for an RSA
/// key of at least 2048 bits <c>RS256</c>, <c>RS384</c>, <c>RS512</c>, <c>PS256</c>, <c>PS384</c>, <c>PS512</c>. The key
/// never appears in <see cref="object.ToString"/>.</para>
/// </summary>
public sealed class JwtSigningKey : IDisposable
{
    /// <summary>Every algorithm a <see cref="JwtSigningKey"/> can sign with.</summary>
    public static readonly IReadOnlyList<string> SupportedAlgorithms = new[]
    {
        "ES256", "ES384", "ES512", "EdDSA", "RS256", "RS384", "RS512", "PS256", "PS384", "PS512",
    };

    private readonly ECDsa? _ec;
    private readonly RSA? _rsa;
    private readonly Ed25519PrivateKeyParameters? _ed;

    private JwtSigningKey(ECDsa? ec, RSA? rsa, Ed25519PrivateKeyParameters? ed, string algorithm, string? keyId)
    {
        _ec = ec;
        _rsa = rsa;
        _ed = ed;
        Algorithm = algorithm;
        KeyId = string.IsNullOrWhiteSpace(keyId) ? null : keyId;
        var jwk = PublicKeyJwk();
        PublicJwk = jwk with { Kid = KeyId, Alg = Algorithm, Use = "sig" };
        Thumbprint = jwk.Thumbprint();
    }

    /// <summary>The JWS algorithm of every signature (<c>alg</c>).</summary>
    public string Algorithm { get; }

    /// <summary>The <c>kid</c> that goes into the JOSE header, or null.</summary>
    public string? KeyId { get; }

    /// <summary>The JWK key type: <c>EC</c>, <c>RSA</c> or <c>OKP</c>.</summary>
    public string KeyType => _ec is not null ? "EC" : _rsa is not null ? "RSA" : "OKP";

    /// <summary>The public key as a JWK with <c>kid</c> (when set), <c>alg</c> and <c>use: "sig"</c>.</summary>
    public Jwk PublicJwk { get; }

    /// <summary>A key set with <see cref="PublicJwk"/> alone: what to register on an application or an agent.</summary>
    public Jwks Jwks => Jwks.Of(PublicJwk);

    /// <summary>The RFC 7638 thumbprint of the public key (the <c>jkt</c> of a key-bound token).</summary>
    public string Thumbprint { get; }

    /// <summary>
    /// Creates a new key: <c>ES256</c> (the default), <c>ES384</c>, <c>ES512</c>, <c>EdDSA</c>, or an RSA algorithm (a 2048-bit key).
    /// </summary>
    /// <exception cref="LumoAuthValidationException">the algorithm is not supported</exception>
    public static JwtSigningKey Generate(string algorithm = "ES256", string? keyId = null)
    {
        switch (algorithm)
        {
            case "ES256":
            case "ES384":
            case "ES512":
                return new JwtSigningKey(ECDsa.Create(CurveFor(algorithm)), null, null, algorithm, keyId);
            case "EdDSA":
            {
                var generator = new Ed25519KeyPairGenerator();
                generator.Init(new Ed25519KeyGenerationParameters(new SecureRandom()));
                return new JwtSigningKey(null, null, (Ed25519PrivateKeyParameters)generator.GenerateKeyPair().Private, algorithm, keyId);
            }
            default:
                if (IsRsaAlgorithm(algorithm))
                {
                    return new JwtSigningKey(null, RSA.Create(2048), null, algorithm, keyId);
                }
                throw new LumoAuthValidationException($"unsupported signing algorithm \"{algorithm}\"; use one of {string.Join(", ", SupportedAlgorithms)}");
        }
    }

    /// <summary>
    /// Loads a PEM private key: PKCS#8 (<c>PRIVATE KEY</c>: EC, RSA or Ed25519), SEC 1 (<c>EC PRIVATE KEY</c>) or PKCS#1
    /// (<c>RSA PRIVATE KEY</c>). Literal <c>\n</c> sequences (a key pasted into an environment variable) are accepted.
    /// Without <paramref name="algorithm"/> the key's natural algorithm is used: ES256/ES384/ES512 by curve, EdDSA,
    /// or RS256 for RSA.
    /// </summary>
    /// <exception cref="LumoAuthValidationException">the PEM cannot be read, or the algorithm does not fit the key</exception>
    public static JwtSigningKey FromPem(string pem, string? keyId = null, string? algorithm = null)
    {
        var block = AAuthKeys.DecodePem(pem);
        try
        {
            switch (block.Type)
            {
                case "EC PRIVATE KEY":
                {
                    var ec = ECDsa.Create();
                    ec.ImportECPrivateKey(block.Bytes, out _);
                    return FromECDsa(ec, keyId, algorithm);
                }
                case "RSA PRIVATE KEY":
                {
                    var rsa = RSA.Create();
                    rsa.ImportRSAPrivateKey(block.Bytes, out _);
                    return FromRsa(rsa, algorithm ?? "RS256", keyId);
                }
                case "PRIVATE KEY":
                {
                    AsymmetricKeyParameter parsed;
                    try
                    {
                        parsed = PrivateKeyFactory.CreateKey(block.Bytes);
                    }
                    catch (Exception e) when (e is IOException or ArgumentException or InvalidCastException or SecurityUtilityException)
                    {
                        throw new LumoAuthValidationException($"could not parse the private key: {e.Message}", e);
                    }
                    switch (parsed)
                    {
                        case Ed25519PrivateKeyParameters ed:
                            CheckAlgorithm(algorithm, "EdDSA");
                            return new JwtSigningKey(null, null, ed, "EdDSA", keyId);
                        case ECPrivateKeyParameters:
                        {
                            var ec = ECDsa.Create();
                            ec.ImportPkcs8PrivateKey(block.Bytes, out _);
                            return FromECDsa(ec, keyId, algorithm);
                        }
                        case RsaPrivateCrtKeyParameters:
                        {
                            var rsa = RSA.Create();
                            rsa.ImportPkcs8PrivateKey(block.Bytes, out _);
                            return FromRsa(rsa, algorithm ?? "RS256", keyId);
                        }
                        default:
                            throw new LumoAuthValidationException("the private key must be an EC (P-256, P-384, P-521), Ed25519 or RSA key");
                    }
                }
                default:
                    throw new LumoAuthValidationException($"could not parse the private key: unexpected PEM block \"{block.Type}\"");
            }
        }
        catch (CryptographicException e)
        {
            throw new LumoAuthValidationException($"could not parse the private key: {e.Message}", e);
        }
    }

    /// <summary>Wraps an EC key (P-256, P-384 or P-521) that the application holds; the key is disposed with this object.</summary>
    public static JwtSigningKey FromECDsa(ECDsa key, string? keyId = null, string? algorithm = null)
    {
        ArgumentNullException.ThrowIfNull(key);
        var natural = key.KeySize switch
        {
            256 => "ES256",
            384 => "ES384",
            521 => "ES512",
            _ => throw new LumoAuthValidationException($"EC keys must use P-256, P-384 or P-521 (got a {key.KeySize}-bit curve)"),
        };
        CheckAlgorithm(algorithm, natural);
        return new JwtSigningKey(key, null, null, natural, keyId);
    }

    /// <summary>Wraps an RSA key of at least 2048 bits that the application holds; the key is disposed with this object.</summary>
    public static JwtSigningKey FromRsa(RSA key, string algorithm = "RS256", string? keyId = null)
    {
        ArgumentNullException.ThrowIfNull(key);
        if (!IsRsaAlgorithm(algorithm))
        {
            throw new LumoAuthValidationException($"{algorithm} does not fit an RSA key; use RS256, RS384, RS512, PS256, PS384 or PS512");
        }
        if (key.KeySize < 2048)
        {
            throw new LumoAuthValidationException("RSA keys must be at least 2048 bits");
        }
        return new JwtSigningKey(null, key, null, algorithm, keyId);
    }

    /// <summary>Signs a JWS signing input (<c>BASE64URL(header).BASE64URL(payload)</c>) with <see cref="Algorithm"/>.</summary>
    public byte[] Sign(ReadOnlySpan<byte> signingInput)
    {
        if (_ed is not null)
        {
            var signer = new Ed25519Signer();
            signer.Init(true, _ed);
            var bytes = signingInput.ToArray();
            signer.BlockUpdate(bytes, 0, bytes.Length);
            return signer.GenerateSignature();
        }
        if (_ec is not null)
        {
            // JWS uses the fixed-width IEEE P1363 form, which is .NET's default.
            return _ec.SignData(signingInput, AAuthPublicKey.HashFor(Algorithm));
        }
        var padding = Algorithm.StartsWith("PS", StringComparison.Ordinal) ? RSASignaturePadding.Pss : RSASignaturePadding.Pkcs1;
        // For PSS, .NET uses a salt as long as the digest, as JWS requires.
        return _rsa!.SignData(signingInput.ToArray(), AAuthPublicKey.HashFor(Algorithm), padding);
    }

    /// <summary>
    /// Signs a compact JWS. The header gets <c>alg</c> and (when set) <c>kid</c> from this key unless
    /// <paramref name="header"/> names them; the claims are any JSON-serializable object.
    /// </summary>
    public string CreateJwt(IReadOnlyDictionary<string, object?> header, object claims)
    {
        ArgumentNullException.ThrowIfNull(header);
        ArgumentNullException.ThrowIfNull(claims);
        var fullHeader = new Dictionary<string, object?>(StringComparer.Ordinal) { ["alg"] = Algorithm };
        if (KeyId is not null)
        {
            fullHeader["kid"] = KeyId;
        }
        foreach (var (name, value) in header)
        {
            if (value is null)
            {
                fullHeader.Remove(name);
            }
            else
            {
                fullHeader[name] = value;
            }
        }
        if (!Equals(fullHeader["alg"], Algorithm))
        {
            throw new LumoAuthValidationException($"the header names alg {fullHeader["alg"]}, but this key signs with {Algorithm}");
        }
        var signingInput = Base64Url.Encode(Json.Encode(fullHeader)) + "." + Base64Url.Encode(Json.Encode(claims));
        return signingInput + "." + Base64Url.Encode(Sign(Encoding.ASCII.GetBytes(signingInput)));
    }

    /// <summary>The private key as PKCS#8 PEM, for your secret store. Treat the result as a secret.</summary>
    public string ExportPrivateKeyPem()
    {
        if (_ed is not null)
        {
            return AAuthKeys.Pem("PRIVATE KEY", PrivateKeyInfoFactory.CreatePrivateKeyInfo(_ed).GetDerEncoded());
        }
        return AAuthKeys.Pem("PRIVATE KEY", _ec is not null ? _ec.ExportPkcs8PrivateKey() : _rsa!.ExportPkcs8PrivateKey());
    }

    /// <summary>The algorithm, the key type and the key ID; never the key.</summary>
    public override string ToString() => $"JwtSigningKey {{ Algorithm = {Algorithm}, KeyType = {KeyType}, KeyId = {KeyId} }}";

    public void Dispose()
    {
        _ec?.Dispose();
        _rsa?.Dispose();
    }

    internal static bool IsRsaAlgorithm(string? algorithm)
        => algorithm is "RS256" or "RS384" or "RS512" or "PS256" or "PS384" or "PS512";

    private static ECCurve CurveFor(string algorithm) => algorithm switch
    {
        "ES256" => ECCurve.NamedCurves.nistP256,
        "ES384" => ECCurve.NamedCurves.nistP384,
        _ => ECCurve.NamedCurves.nistP521,
    };

    private static void CheckAlgorithm(string? requested, string natural)
    {
        if (!string.IsNullOrEmpty(requested) && requested != natural)
        {
            throw new LumoAuthValidationException($"{requested} does not fit this key; it signs with {natural}");
        }
    }

    private Jwk PublicKeyJwk()
    {
        if (_ed is not null)
        {
            return Jwk.Ed25519(_ed.GeneratePublicKey().GetEncoded());
        }
        if (_ec is not null)
        {
            var p = _ec.ExportParameters(false);
            var size = (_ec.KeySize + 7) / 8;
            var crv = size switch { 32 => "P-256", 48 => "P-384", _ => "P-521" };
            return new Jwk { Kty = "EC", Crv = crv, X = Base64Url.Encode(LeftPad(p.Q.X!, size)), Y = Base64Url.Encode(LeftPad(p.Q.Y!, size)) };
        }
        var rsa = _rsa!.ExportParameters(false);
        return new Jwk { Kty = "RSA", N = Base64Url.Encode(rsa.Modulus!), E = Base64Url.Encode(rsa.Exponent!) };
    }

    private static byte[] LeftPad(byte[] data, int size)
    {
        if (data.Length >= size)
        {
            return data;
        }
        var padded = new byte[size];
        Buffer.BlockCopy(data, 0, padded, size - data.Length, data.Length);
        return padded;
    }
}

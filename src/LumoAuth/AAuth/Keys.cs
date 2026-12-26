using System.Security.Cryptography;
using System.Text;
using LumoAuth.Errors;
using LumoAuth.Internal;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Pkcs;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.X509;

namespace LumoAuth.AAuth;

/// <summary>
/// A private key that can sign under the AAuth profile: Ed25519 (RFC 8032) or RSA-PSS-SHA512.
/// Load one with <see cref="FromPem"/>, or wrap a key from a store or HSM with <see cref="FromRsa"/>.
/// </summary>
public abstract class AAuthPrivateKey : IDisposable
{
    /// <summary>"Ed25519" or "RSA".</summary>
    public abstract string Algorithm { get; }

    /// <summary>The matching public key.</summary>
    public abstract AAuthPublicKey PublicKey { get; }

    /// <summary>Signs bytes under the AAuth profile (Ed25519 directly; RSA with PSS, SHA-512, MGF1-SHA512 and a 64-byte salt).</summary>
    public abstract byte[] Sign(ReadOnlySpan<byte> data);

    /// <summary>
    /// Parses a PEM private key for AAuth signing: an Ed25519 or RSA key in PKCS#8
    /// (<c>PRIVATE KEY</c>), or an RSA key in PKCS#1 (<c>RSA PRIVATE KEY</c>).
    /// </summary>
    public static AAuthPrivateKey FromPem(string pem)
    {
        var block = AAuthKeys.DecodePem(pem);
        switch (block.Type)
        {
            case "RSA PRIVATE KEY":
            {
                var rsa = RSA.Create();
                try
                {
                    rsa.ImportRSAPrivateKey(block.Bytes, out _);
                }
                catch (CryptographicException e)
                {
                    rsa.Dispose();
                    throw new LumoAuthValidationException($"could not parse the private key: {e.Message}", e);
                }
                return new RsaPrivateKey(rsa);
            }
            case "EC PRIVATE KEY":
                throw new LumoAuthValidationException("AAuth requires an Ed25519 or RSA private key");
            default:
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
                if (parsed is Ed25519PrivateKeyParameters ed)
                {
                    return new Ed25519PrivateKey(ed);
                }
                if (parsed is RsaPrivateCrtKeyParameters)
                {
                    var rsa = RSA.Create();
                    try
                    {
                        rsa.ImportPkcs8PrivateKey(block.Bytes, out _);
                    }
                    catch (CryptographicException e)
                    {
                        rsa.Dispose();
                        throw new LumoAuthValidationException($"could not parse the private key: {e.Message}", e);
                    }
                    return new RsaPrivateKey(rsa);
                }
                throw new LumoAuthValidationException("AAuth requires an Ed25519 or RSA private key");
            }
        }
    }

    /// <summary>Wraps an RSA key the application already holds (the SDK disposes it with the wrapper).</summary>
    public static AAuthPrivateKey FromRsa(RSA rsa) => new RsaPrivateKey(rsa ?? throw new ArgumentNullException(nameof(rsa)));

    /// <summary>An Ed25519 key from its 32-byte seed.</summary>
    public static AAuthPrivateKey FromEd25519Seed(ReadOnlySpan<byte> seed)
    {
        if (seed.Length != Ed25519PrivateKeyParameters.KeySize)
        {
            throw new LumoAuthValidationException($"an Ed25519 seed is {Ed25519PrivateKeyParameters.KeySize} bytes (got {seed.Length})");
        }
        return new Ed25519PrivateKey(new Ed25519PrivateKeyParameters(seed.ToArray()));
    }

    /// <summary>The key as PKCS#8 PEM.</summary>
    public abstract string ToPem();

    public virtual void Dispose()
    {
        GC.SuppressFinalize(this);
    }
}

/// <summary>A public key that verifies AAuth signatures and JWS tokens: Ed25519, RSA or EC (P-256/384/521).</summary>
public abstract class AAuthPublicKey : IDisposable
{
    /// <summary>"Ed25519", "RSA" or "EC".</summary>
    public abstract string Algorithm { get; }

    /// <summary>The JWK key type: "OKP", "RSA" or "EC".</summary>
    public abstract string KeyType { get; }

    /// <summary>Checks a signature produced under the AAuth profile (see <see cref="AAuthPrivateKey.Sign"/>).</summary>
    public abstract bool Verify(ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature);

    /// <summary>Checks a JWS signature for one of the asymmetric algorithms AAuth permits. HMAC and "none" are always rejected.</summary>
    public abstract bool VerifyJws(string alg, ReadOnlySpan<byte> signingInput, ReadOnlySpan<byte> signature);

    /// <summary>The key as a JWK (no kid or use).</summary>
    public abstract Jwk ToJwk();

    /// <summary>The key as SPKI PEM.</summary>
    public abstract string ToPem();

    private const int MinRsaBits = 2048;
    private const int MaxRsaBits = 8192;
    private const int MaxRsaExponentBits = 64;

    /// <summary>The length of a big-endian number without its leading zeros.</summary>
    private static long BitLength(ReadOnlySpan<byte> number)
    {
        var digits = number.TrimStart((byte)0);
        return digits.IsEmpty ? 0 : (digits.Length * 8L) - System.Numerics.BitOperations.LeadingZeroCount((uint)digits[0]) + 24;
    }

    /// <summary>Builds a verification key from a JWK (OKP/Ed25519, RSA with 2048 to 8192 bits, or EC).</summary>
    public static AAuthPublicKey FromJwk(Jwk jwk)
    {
        ArgumentNullException.ThrowIfNull(jwk);
        try
        {
            switch (jwk.Kty)
            {
                case "OKP":
                {
                    if (jwk.Crv != "Ed25519")
                    {
                        throw new LumoAuthValidationException($"unsupported OKP curve \"{jwk.Crv}\"");
                    }
                    var raw = Jwk.DecodeMember(jwk.X, "x");
                    if (raw.Length != Ed25519PublicKeyParameters.KeySize)
                    {
                        throw new LumoAuthValidationException($"Ed25519 public key must be 32 bytes (got {raw.Length})");
                    }
                    return new Ed25519PublicKey(new Ed25519PublicKeyParameters(raw));
                }
                case "RSA":
                {
                    var modulus = Jwk.DecodeMember(jwk.N, "n");
                    var exponent = Jwk.DecodeMember(jwk.E, "e");
                    // A short key can be broken, and a very large key or exponent makes one verification slow.
                    var bits = BitLength(modulus);
                    if (bits is < MinRsaBits or > MaxRsaBits || BitLength(exponent) > MaxRsaExponentBits)
                    {
                        throw new LumoAuthValidationException($"an RSA key must have {MinRsaBits} to {MaxRsaBits} bits and an exponent of at most {MaxRsaExponentBits} bits");
                    }
                    var rsa = RSA.Create();
                    rsa.ImportParameters(new RSAParameters { Modulus = modulus, Exponent = exponent });
                    return new RsaPublicKey(rsa);
                }
                case "EC":
                {
                    var ec = ECDsa.Create();
                    ec.ImportParameters(new ECParameters
                    {
                        Curve = Jwk.Curve(jwk.Crv),
                        Q = new ECPoint { X = Jwk.DecodeMember(jwk.X, "x"), Y = Jwk.DecodeMember(jwk.Y, "y") },
                    });
                    return new EcPublicKey(ec);
                }
                default:
                    throw new LumoAuthValidationException($"unsupported JWK key type \"{jwk.Kty}\"");
            }
        }
        catch (CryptographicException e)
        {
            throw new LumoAuthValidationException($"could not build a public key from the JWK: {e.Message}", e);
        }
    }

    /// <summary>Whether a JWS algorithm is usable with a key type: the check that stops an RSA key being swapped into an EdDSA slot.</summary>
    public static bool AlgMatchesKeyType(string? alg, string? kty)
    {
        if (alg is null || kty is null)
        {
            return false;
        }
        return kty switch
        {
            "RSA" => alg.StartsWith("RS", StringComparison.Ordinal) || alg.StartsWith("PS", StringComparison.Ordinal),
            "EC" => alg.StartsWith("ES", StringComparison.Ordinal),
            "OKP" => alg == "EdDSA",
            _ => false,
        };
    }

    public virtual void Dispose()
    {
        GC.SuppressFinalize(this);
    }

    internal static HashAlgorithmName HashFor(string alg) => alg[2..] switch
    {
        "256" => HashAlgorithmName.SHA256,
        "384" => HashAlgorithmName.SHA384,
        "512" => HashAlgorithmName.SHA512,
        _ => throw new ArgumentOutOfRangeException(nameof(alg)),
    };
}

internal sealed class Ed25519PrivateKey : AAuthPrivateKey
{
    private readonly Ed25519PrivateKeyParameters _key;

    public Ed25519PrivateKey(Ed25519PrivateKeyParameters key)
    {
        _key = key;
        PublicKey = new Ed25519PublicKey(key.GeneratePublicKey());
    }

    public override string Algorithm => "Ed25519";

    public override AAuthPublicKey PublicKey { get; }

    public override byte[] Sign(ReadOnlySpan<byte> data)
    {
        var signer = new Ed25519Signer();
        signer.Init(true, _key);
        var bytes = data.ToArray();
        signer.BlockUpdate(bytes, 0, bytes.Length);
        return signer.GenerateSignature();
    }

    public override string ToPem() => AAuthKeys.Pem("PRIVATE KEY", PrivateKeyInfoFactory.CreatePrivateKeyInfo(_key).GetDerEncoded());
}

internal sealed class Ed25519PublicKey : AAuthPublicKey
{
    private readonly Ed25519PublicKeyParameters _key;

    public Ed25519PublicKey(Ed25519PublicKeyParameters key)
    {
        _key = key;
    }

    public override string Algorithm => "Ed25519";

    public override string KeyType => "OKP";

    public byte[] RawBytes => _key.GetEncoded();

    public override bool Verify(ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature)
    {
        if (signature.Length != Org.BouncyCastle.Math.EC.Rfc8032.Ed25519.SignatureSize)
        {
            return false;
        }
        var verifier = new Ed25519Signer();
        verifier.Init(false, _key);
        var bytes = data.ToArray();
        verifier.BlockUpdate(bytes, 0, bytes.Length);
        return verifier.VerifySignature(signature.ToArray());
    }

    public override bool VerifyJws(string alg, ReadOnlySpan<byte> signingInput, ReadOnlySpan<byte> signature)
        => alg == "EdDSA" && Verify(signingInput, signature);

    public override Jwk ToJwk() => Jwk.Ed25519(RawBytes);

    public override string ToPem() => AAuthKeys.Pem("PUBLIC KEY", SubjectPublicKeyInfoFactory.CreateSubjectPublicKeyInfo(_key).GetDerEncoded());
}

internal sealed class RsaPrivateKey : AAuthPrivateKey
{
    private readonly RSA _rsa;

    public RsaPrivateKey(RSA rsa)
    {
        _rsa = rsa;
        var publicOnly = RSA.Create();
        publicOnly.ImportParameters(rsa.ExportParameters(false));
        PublicKey = new RsaPublicKey(publicOnly);
    }

    public override string Algorithm => "RSA";

    public override AAuthPublicKey PublicKey { get; }

    public override byte[] Sign(ReadOnlySpan<byte> data)
    {
        // RSA-PSS with SHA-512: .NET uses a salt the length of the digest (64 bytes), matching the profile.
        return _rsa.SignData(data.ToArray(), HashAlgorithmName.SHA512, RSASignaturePadding.Pss);
    }

    public override string ToPem() => AAuthKeys.Pem("PRIVATE KEY", _rsa.ExportPkcs8PrivateKey());

    public override void Dispose()
    {
        _rsa.Dispose();
        PublicKey.Dispose();
        base.Dispose();
    }
}

internal sealed class RsaPublicKey : AAuthPublicKey
{
    private readonly RSA _rsa;

    public RsaPublicKey(RSA rsa)
    {
        _rsa = rsa;
    }

    public override string Algorithm => "RSA";

    public override string KeyType => "RSA";

    public override bool Verify(ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature)
    {
        try
        {
            return _rsa.VerifyData(data, signature, HashAlgorithmName.SHA512, RSASignaturePadding.Pss);
        }
        catch (CryptographicException)
        {
            return false;
        }
    }

    public override bool VerifyJws(string alg, ReadOnlySpan<byte> signingInput, ReadOnlySpan<byte> signature)
    {
        try
        {
            return alg switch
            {
                "RS256" or "RS384" or "RS512" => _rsa.VerifyData(signingInput, signature, HashFor(alg), RSASignaturePadding.Pkcs1),
                "PS256" or "PS384" or "PS512" => _rsa.VerifyData(signingInput, signature, HashFor(alg), RSASignaturePadding.Pss),
                _ => false,
            };
        }
        catch (CryptographicException)
        {
            return false;
        }
    }

    public override Jwk ToJwk()
    {
        var p = _rsa.ExportParameters(false);
        return new Jwk { Kty = "RSA", N = Base64Url.Encode(p.Modulus!), E = Base64Url.Encode(p.Exponent!) };
    }

    public override string ToPem() => AAuthKeys.Pem("PUBLIC KEY", _rsa.ExportSubjectPublicKeyInfo());

    public override void Dispose()
    {
        _rsa.Dispose();
        base.Dispose();
    }
}

internal sealed class EcPublicKey : AAuthPublicKey
{
    private readonly ECDsa _ec;

    public EcPublicKey(ECDsa ec)
    {
        _ec = ec;
    }

    public override string Algorithm => "EC";

    public override string KeyType => "EC";

    /// <summary>EC keys verify JWS tokens only; the AAuth request-signing profile is Ed25519 or RSA.</summary>
    public override bool Verify(ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature) => false;

    public override bool VerifyJws(string alg, ReadOnlySpan<byte> signingInput, ReadOnlySpan<byte> signature)
    {
        try
        {
            return alg switch
            {
                // JWS uses the fixed-width IEEE P-1363 encoding, .NET's default for VerifyData.
                "ES256" or "ES384" or "ES512" => _ec.VerifyData(signingInput, signature, HashFor(alg)),
                _ => false,
            };
        }
        catch (CryptographicException)
        {
            return false;
        }
    }

    public override Jwk ToJwk()
    {
        var p = _ec.ExportParameters(false);
        var size = (_ec.KeySize + 7) / 8;
        var crv = size switch { 32 => "P-256", 48 => "P-384", 66 => "P-521", _ => throw new LumoAuthValidationException($"unsupported EC curve size {size}") };
        return new Jwk { Kty = "EC", Crv = crv, X = Base64Url.Encode(LeftPad(p.Q.X!, size)), Y = Base64Url.Encode(LeftPad(p.Q.Y!, size)) };
    }

    public override string ToPem() => AAuthKeys.Pem("PUBLIC KEY", _ec.ExportSubjectPublicKeyInfo());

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

    public override void Dispose()
    {
        _ec.Dispose();
        base.Dispose();
    }
}

/// <summary>
/// Key handling for the AAuth protocol: Ed25519 key generation, PEM loading, and JWK conversion.
/// Ed25519 comes from BouncyCastle (the BCL has no implementation); RSA and EC use the BCL.
/// </summary>
public static class AAuthKeys
{
    /// <summary>The key ID used when none is given, matching the other SDKs.</summary>
    public const string DefaultKid = "key-1";

    /// <summary>
    /// Creates an Ed25519 key pair for AAuth. Register <see cref="Keypair.Jwks"/> with LumoAuth and
    /// keep <see cref="Keypair.PrivateKeyPem"/> secret.
    /// </summary>
    public static Keypair GenerateKeypair(string? kid = null)
    {
        var keyId = string.IsNullOrWhiteSpace(kid) ? DefaultKid : kid;
        var generator = new Ed25519KeyPairGenerator();
        generator.Init(new Ed25519KeyGenerationParameters(new SecureRandom()));
        var pair = generator.GenerateKeyPair();
        var privateKey = new Ed25519PrivateKey((Ed25519PrivateKeyParameters)pair.Private);
        var jwk = privateKey.PublicKey.ToJwk() with { Use = "sig", Kid = keyId };
        return new Keypair(privateKey.ToPem(), privateKey.PublicKey.ToPem(), jwk, Jwks.Of(jwk));
    }

    /// <summary>Parses a PEM private key (see <see cref="AAuthPrivateKey.FromPem"/>).</summary>
    public static AAuthPrivateKey LoadPrivateKey(string pem) => AAuthPrivateKey.FromPem(pem);

    /// <summary>The public JWK for a PEM private key.</summary>
    public static Jwk PublicJwk(string privateKeyPem, string? kid = null)
    {
        using var key = AAuthPrivateKey.FromPem(privateKeyPem);
        return key.PublicKey.ToJwk() with { Kid = kid };
    }

    /// <summary>PEM-encodes DER bytes with 64-character lines.</summary>
    public static string Pem(string type, byte[] der)
    {
        var body = Convert.ToBase64String(der, Base64FormattingOptions.InsertLineBreaks).Replace("\r\n", "\n", StringComparison.Ordinal);
        return $"-----BEGIN {type}-----\n{body}\n-----END {type}-----\n";
    }

    internal sealed record PemBlock(string Type, byte[] Bytes);

    internal static PemBlock DecodePem(string? rawPem)
    {
        // Keys pasted into environment variables or appsettings often carry literal "\n" sequences.
        var pem = rawPem?.Replace("\\n", "\n", StringComparison.Ordinal);
        if (pem is null || !pem.Contains("-----BEGIN ", StringComparison.Ordinal))
        {
            throw new LumoAuthValidationException("could not parse the private key: no PEM block found");
        }
        var begin = pem.IndexOf("-----BEGIN ", StringComparison.Ordinal);
        var typeEnd = pem.IndexOf("-----", begin + 11, StringComparison.Ordinal);
        var end = typeEnd < 0 ? -1 : pem.IndexOf("-----END ", typeEnd, StringComparison.Ordinal);
        if (typeEnd < 0 || end < 0)
        {
            throw new LumoAuthValidationException("could not parse the private key: malformed PEM block");
        }
        var type = pem.Substring(begin + 11, typeEnd - begin - 11).Trim();
        var body = new StringBuilder();
        foreach (var c in pem.AsSpan(typeEnd + 5, end - typeEnd - 5))
        {
            if (!char.IsWhiteSpace(c))
            {
                body.Append(c);
            }
        }
        try
        {
            return new PemBlock(type, Convert.FromBase64String(body.ToString()));
        }
        catch (FormatException e)
        {
            throw new LumoAuthValidationException("could not parse the private key: invalid base64 in PEM block", e);
        }
    }
}

/// <summary>
/// A freshly generated AAuth signing key.
/// </summary>
/// <param name="PrivateKeyPem">the PKCS#8 private key; store it in a secret manager</param>
/// <param name="PublicKeyPem">the SPKI public key</param>
/// <param name="Jwk">the public key with use "sig" and the requested kid</param>
/// <param name="Jwks">a key set ready to publish at <c>/.well-known/jwks.json</c></param>
public sealed record Keypair(string PrivateKeyPem, string PublicKeyPem, Jwk Jwk, Jwks Jwks)
{
    private bool PrintMembers(StringBuilder builder)
    {
        builder.Append("PrivateKeyPem = ").Append(Models.ModelHelpers.Presence(PrivateKeyPem)).Append(", PublicKeyPem = ").Append(PublicKeyPem)
            .Append(", Jwk = ").Append(Jwk).Append(", Jwks = ").Append(Jwks);
        return true;
    }
}

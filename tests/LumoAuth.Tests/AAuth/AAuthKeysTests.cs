using LumoAuth.AAuth;
using LumoAuth.Errors;
using Xunit;

namespace LumoAuth.Tests.AAuth;

public class AAuthKeysTests
{
    [Fact]
    public void GeneratedKeypairRoundTripsThroughPem()
    {
        var pair = AAuthKeys.GenerateKeypair("k1");
        Assert.StartsWith("-----BEGIN PRIVATE KEY-----\n", pair.PrivateKeyPem);
        Assert.StartsWith("-----BEGIN PUBLIC KEY-----\n", pair.PublicKeyPem);
        Assert.Equal("sig", pair.Jwk.Use);
        Assert.Equal("k1", pair.Jwk.Kid);
        Assert.Equal(pair.Jwk, pair.Jwks.Find("k1"));
        Assert.Null(pair.Jwks.Find("k2"));
        using var reloaded = AAuthPrivateKey.FromPem(pair.PrivateKeyPem);
        Assert.Equal(pair.Jwk.X, reloaded.PublicKey.ToJwk().X);
        Assert.Equal(pair.PublicKeyPem, reloaded.PublicKey.ToPem());
        Assert.Equal(pair.PrivateKeyPem, reloaded.ToPem());
    }

    [Fact]
    public void PemToleratesLiteralNewlinesAndRejectsGarbage()
    {
        var pair = AAuthKeys.GenerateKeypair();
        var escaped = pair.PrivateKeyPem.Replace("\n", "\\n");
        using var key = AAuthPrivateKey.FromPem(escaped);
        Assert.Equal(pair.Jwk.X, key.PublicKey.ToJwk().X);
        Assert.Throws<LumoAuthValidationException>(() => AAuthPrivateKey.FromPem("not a key"));
        Assert.Throws<LumoAuthValidationException>(() => AAuthPrivateKey.FromPem("-----BEGIN PRIVATE KEY-----\n!!!!\n-----END PRIVATE KEY-----"));
        Assert.Throws<LumoAuthValidationException>(() => AAuthPrivateKey.FromPem("-----BEGIN EC PRIVATE KEY-----\nAA==\n-----END EC PRIVATE KEY-----"));
    }

    [Fact]
    public void ThumbprintMatchesRfc7638()
    {
        var jwk = new Jwk
        {
            Kty = "RSA",
            E = "AQAB",
            N = "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw",
            Kid = "2011-04-29",
        };
        Assert.Equal("NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs", jwk.Thumbprint());
        var okp = AAuthKeys.GenerateKeypair().Jwk;
        Assert.Equal(43, okp.Thumbprint().Length);
        Assert.Throws<LumoAuthValidationException>(() => new Jwk { Kty = "oct" }.Thumbprint());
    }

    [Fact]
    public void JwkConversionsForEveryKeyType()
    {
        using var rsa = System.Security.Cryptography.RSA.Create(2048);
        using var rsaKey = AAuthPrivateKey.FromRsa(rsa);
        var rsaJwk = rsaKey.PublicKey.ToJwk();
        Assert.Equal("RSA", rsaJwk.Kty);
        using var rsaPublic = rsaJwk.ToPublicKey();
        Assert.True(rsaPublic.Verify(new byte[] { 1, 2, 3 }, rsaKey.Sign(new byte[] { 1, 2, 3 })));

        using var ec = System.Security.Cryptography.ECDsa.Create(System.Security.Cryptography.ECCurve.NamedCurves.nistP256);
        var p = ec.ExportParameters(false);
        var ecJwk = new Jwk { Kty = "EC", Crv = "P-256", X = Internal.Base64Url.Encode(p.Q.X!), Y = Internal.Base64Url.Encode(p.Q.Y!) };
        using var ecPublic = ecJwk.ToPublicKey();
        var data = new byte[] { 9, 9, 9 };
        var signature = ec.SignData(data, System.Security.Cryptography.HashAlgorithmName.SHA256);
        Assert.True(ecPublic.VerifyJws("ES256", data, signature));
        Assert.False(ecPublic.VerifyJws("ES384", data, signature));
        Assert.False(ecPublic.Verify(data, signature));
        Assert.Equal(ecJwk, ecPublic.ToJwk());

        Assert.Throws<LumoAuthValidationException>(() => new Jwk { Kty = "OKP", Crv = "X25519", X = "AA" }.ToPublicKey());
        Assert.Throws<LumoAuthValidationException>(() => new Jwk { Kty = "EC", Crv = "P-999", X = "AA", Y = "AA" }.ToPublicKey());
        Assert.Throws<LumoAuthValidationException>(() => new Jwk { Kty = "RSA", N = "AA" }.ToPublicKey());
        Assert.True(AAuthPublicKey.AlgMatchesKeyType("PS256", "RSA"));
        Assert.False(AAuthPublicKey.AlgMatchesKeyType("EdDSA", "RSA"));
        Assert.False(AAuthPublicKey.AlgMatchesKeyType("HS256", "oct"));
    }
}

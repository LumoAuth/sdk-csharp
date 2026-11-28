using System.Security.Cryptography;
using System.Text;
using LumoAuth.AAuth;
using LumoAuth.Errors;
using LumoAuth.Internal;
using LumoAuth.Jose;
using LumoAuth.Tests.Support;
using Xunit;

namespace LumoAuth.Tests.Jose;

public class JoseSignersTests
{
    public static IEnumerable<object[]> Algorithms() => JwtSigningKey.SupportedAlgorithms.Select(a => new object[] { a });

    [Theory]
    [MemberData(nameof(Algorithms))]
    public void EveryAlgorithmSignsWhatTheVerifierOfTheSdkAccepts(string algorithm)
    {
        using var key = JwtSigningKey.Generate(algorithm, "k1");
        var jwt = key.CreateJwt(new Dictionary<string, object?> { ["typ"] = "JWT" }, new { sub = "x" });
        var parts = Jws.Decode(jwt);
        Assert.Equal(algorithm, parts.Algorithm);
        Assert.Equal("k1", parts.KeyId);
        Assert.True(Jws.Verify(parts, key.PublicJwk));
        // The same verification as the AAuth verifier uses, from the public JWK alone.
        using (var publicKey = AAuthPublicKey.FromJwk(key.PublicJwk))
        {
            Assert.True(publicKey.VerifyJws(algorithm, parts.SigningInput, parts.Signature));
        }
        // A changed payload does not verify.
        var tampered = Jws.Decode(jwt.Split('.')[0] + "." + Base64Url.Encode(Encoding.UTF8.GetBytes("{\"sub\":\"y\"}")) + "." + jwt.Split('.')[2]);
        Assert.False(Jws.Verify(tampered, key.PublicJwk));
        Assert.Equal("sig", key.PublicJwk.Use);
        Assert.Equal(algorithm, key.PublicJwk.Alg);
        Assert.Equal(key.PublicJwk.Thumbprint(), key.Thumbprint);
    }

    [Theory]
    [MemberData(nameof(Algorithms))]
    public void APemKeyComesBackAsTheSameKey(string algorithm)
    {
        using var key = JwtSigningKey.Generate(algorithm);
        var pem = key.ExportPrivateKeyPem();
        using var loaded = JwtSigningKey.FromPem(pem.Replace("\n", "\\n", StringComparison.Ordinal), "k2", JwtSigningKey.IsRsaAlgorithm(algorithm) ? algorithm : null);
        Assert.Equal(key.Thumbprint, loaded.Thumbprint);
        Assert.Equal(algorithm, loaded.Algorithm);
        Assert.Equal("k2", loaded.KeyId);
    }

    [Fact]
    public void Sec1AndPkcs1KeysLoadAndTheirNaturalAlgorithmIsUsed()
    {
        using var ec = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        using var fromSec1 = JwtSigningKey.FromPem(AAuthKeys.Pem("EC PRIVATE KEY", ec.ExportECPrivateKey()));
        Assert.Equal("ES384", fromSec1.Algorithm);
        using var rsa = RSA.Create(2048);
        using var fromPkcs1 = JwtSigningKey.FromPem(AAuthKeys.Pem("RSA PRIVATE KEY", rsa.ExportRSAPrivateKey()), algorithm: "PS256");
        Assert.Equal("PS256", fromPkcs1.Algorithm);
        Assert.Equal("RSA", fromPkcs1.KeyType);
    }

    [Fact]
    public void KeysThatDoNotFitAreRefused()
    {
        using var ec = JwtSigningKey.Generate("ES256");
        Assert.Throws<LumoAuthValidationException>(() => JwtSigningKey.FromPem(ec.ExportPrivateKeyPem(), algorithm: "ES384"));
        Assert.Throws<LumoAuthValidationException>(() => JwtSigningKey.FromPem(ec.ExportPrivateKeyPem(), algorithm: "RS256"));
        Assert.Throws<LumoAuthValidationException>(() => JwtSigningKey.Generate("HS256"));
        Assert.Throws<LumoAuthValidationException>(() => JwtSigningKey.Generate("none"));
        Assert.Throws<LumoAuthValidationException>(() => JwtSigningKey.FromRsa(RSA.Create(1024)));
        Assert.Throws<LumoAuthValidationException>(() => JwtSigningKey.FromRsa(RSA.Create(2048), "ES256"));
        Assert.Throws<LumoAuthValidationException>(() => JwtSigningKey.FromPem("not a key"));
        using var p256 = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        Assert.Throws<LumoAuthValidationException>(() => JwtSigningKey.FromECDsa(p256, algorithm: "ES512"));
    }

    [Fact]
    public void TheVerifierRefusesWhatDoesNotFit()
    {
        using var rsa = JwtSigningKey.Generate("RS256", "r");
        using var ec = JwtSigningKey.Generate("ES256", "e");
        var jwt = Jws.Decode(rsa.CreateJwt(new Dictionary<string, object?>(), new { a = 1 }));
        Assert.False(Jws.Verify(jwt, ec.PublicJwk));                                  // key type swap
        Assert.False(Jws.Verify(jwt, rsa.PublicJwk with { Alg = "RS512" }));            // the key names another alg
        Assert.False(Jws.Verify(jwt, rsa.PublicJwk with { Use = "enc" }));              // not a signature key
        Assert.False(Jws.Verify(jwt, rsa.PublicJwk, new[] { "ES256" }));                // not an allowed alg here
        var none = Jws.Decode(Jwt.Forge(new { alg = "none" }, new { a = 1 }));
        Assert.False(Jws.Verify(none, rsa.PublicJwk with { Alg = null }));
        var hmac = Jws.Decode(Jwt.Forge(new { alg = "HS256" }, new { a = 1 }));
        Assert.False(Jws.Verify(hmac, rsa.PublicJwk with { Alg = null }));
        Assert.Throws<LumoAuthValidationException>(() => Jws.Decode("a.b"));
        Assert.Throws<LumoAuthValidationException>(() => Jws.Decode("a.b.c.d.e"));
        Assert.Throws<LumoAuthValidationException>(() => Jws.Decode("e30.e30.***"));
    }

    [Fact]
    public void AClientAssertionIsWhatLumoAuthChecks()
    {
        var time = new ManualTimeProvider();
        using var signer = new ClientAssertionSigner(JwtSigningKey.Generate("ES256", "agent-2026-11"), TimeSpan.FromSeconds(90), time);
        var first = signer.Create("agt_0123456789abcdef", "https://lumo.test/orgs/acme/api/v1");
        var second = signer.Create("agt_0123456789abcdef", "https://lumo.test/orgs/acme/api/v1");
        var header = Jwt.Header(first);
        Assert.Equal("client-authentication+jwt", header.GetProperty("typ").GetString());
        Assert.Equal("ES256", header.GetProperty("alg").GetString());
        Assert.Equal("agent-2026-11", header.GetProperty("kid").GetString());
        var claims = Jwt.Claims(first);
        Assert.Equal("agt_0123456789abcdef", claims.GetProperty("iss").GetString());
        Assert.Equal("agt_0123456789abcdef", claims.GetProperty("sub").GetString());
        Assert.Equal("https://lumo.test/orgs/acme/api/v1", claims.GetProperty("aud").GetString());
        Assert.Equal(Jwt.Now(time), claims.GetProperty("iat").GetInt64());
        Assert.Equal(90, claims.GetProperty("exp").GetInt64() - claims.GetProperty("iat").GetInt64());
        Assert.Equal(32, claims.GetProperty("jti").GetString()!.Length);
        Assert.NotEqual(claims.GetProperty("jti").GetString(), Jwt.Claims(second).GetProperty("jti").GetString());
        Assert.True(Jws.Verify(Jws.Decode(first), signer.Jwk));
        Assert.Single(signer.Jwks.Keys);
        Assert.NotNull(signer.Jwks.Keys[0].X);
        Assert.Throws<LumoAuthValidationException>(() => new ClientAssertionSigner(JwtSigningKey.Generate(), TimeSpan.FromMinutes(11)));
        Assert.Throws<LumoAuthValidationException>(() => signer.Create("", "aud"));
        Assert.DoesNotContain("PRIVATE", signer.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain("PRIVATE", signer.Key.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public void ADpopProofIsWhatLumoAuthChecks()
    {
        var time = new ManualTimeProvider();
        using var dpop = new DpopProofSigner(JwtSigningKey.Generate("ES256", "ignored"), time);
        var proof = dpop.CreateProof("post", "https://Mcp.Example.com:443/mcp?x=1#frag", "the-token");
        var header = Jwt.Header(proof);
        Assert.Equal("dpop+jwt", header.GetProperty("typ").GetString());
        Assert.Equal("ES256", header.GetProperty("alg").GetString());
        Assert.False(header.TryGetProperty("kid", out _));
        var jwk = header.GetProperty("jwk");
        Assert.Equal(new[] { "crv", "kty", "x", "y" }, jwk.EnumerateObject().Select(p => p.Name).OrderBy(n => n, StringComparer.Ordinal));
        var claims = Jwt.Claims(proof);
        Assert.Equal("POST", claims.GetProperty("htm").GetString());
        Assert.Equal("https://mcp.example.com/mcp", claims.GetProperty("htu").GetString());
        Assert.Equal(Jwt.Now(time), claims.GetProperty("iat").GetInt64());
        Assert.Equal(Base64Url.Encode(SHA256.HashData(Encoding.ASCII.GetBytes("the-token"))), claims.GetProperty("ath").GetString());
        Assert.False(claims.TryGetProperty("nonce", out _));
        Assert.True(Jws.Verify(Jws.Decode(proof), dpop.Jwk));
        Assert.Equal(dpop.Jwk.Thumbprint(), dpop.Thumbprint);

        // The token endpoint: no ath. A nonce is remembered per origin.
        dpop.SetNonce("https://lumo.test/orgs/acme/api/v1/oauth/token", "n-1");
        var tokenProof = Jwt.Claims(dpop.CreateProof("POST", "https://lumo.test/orgs/acme/api/v1/oauth/token"));
        Assert.False(tokenProof.TryGetProperty("ath", out _));
        Assert.Equal("n-1", tokenProof.GetProperty("nonce").GetString());
        Assert.False(Jwt.Claims(dpop.CreateProof("GET", "https://other.test/x")).TryGetProperty("nonce", out _));
        Assert.Equal("n-2", Jwt.Claims(dpop.CreateProof("GET", "https://lumo.test/x", null, "n-2")).GetProperty("nonce").GetString());
        dpop.ClearNonces();
        Assert.Null(dpop.GetNonce("https://lumo.test/"));
        Assert.Throws<LumoAuthValidationException>(() => dpop.CreateProof("GET", "/relative"));
    }

    [Fact]
    public void AnEd25519DpopKeyWorks()
    {
        using var dpop = DpopProofSigner.Generate("EdDSA");
        var proof = dpop.CreateProof("GET", "https://api.example.com/x");
        Assert.Equal("EdDSA", Jwt.Header(proof).GetProperty("alg").GetString());
        Assert.Equal("OKP", Jwt.Header(proof).GetProperty("jwk").GetProperty("kty").GetString());
        Assert.True(Jws.Verify(Jws.Decode(proof), dpop.Jwk));
    }
}

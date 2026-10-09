using System.Text;
using LumoAuth.AAuth;
using LumoAuth.Tests.Support;
using Xunit;

namespace LumoAuth.Tests.AAuth;

/// <summary>
/// RFC 9421 conformance against the shared vector (<c>sdk-contract/vectors/aauth-rfc9421.json</c>).
/// Ed25519 is deterministic, so the signature must match byte for byte. The vector is embedded so
/// the suite is meaningful in a standalone checkout; when the contract is present the embedded copy
/// is asserted equal to it.
/// </summary>
public class AAuthSignerTests
{
    public const string PrivateKeyPem = "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f\n-----END PRIVATE KEY-----\n";
    public const string PublicJwkX = "A6EHv_POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg";
    const string Url = "https://auth.acme.test/orgs/acme-corp/api/v1/aauth/agent/token";
    const string Body = "{\"request_type\": \"auth\", \"resource_token\": \"RESOURCE_TOKEN_FIXED\", \"scope\": \"read write\"}";
    const long Created = 1750000000L;
    const string Nonce = "AAECAwQFBgcICQoLDA0ODw";
    const string AgentToken = "AGENT_TOKEN_FIXED";
    const string ContentDigest = "sha-256=:maoKTEBGVoe/uXlHmt4EeWj7K7xo71Ag/qIPObi3vPw=:";
    const string SignatureInput = "sig1=(\"@method\" \"@authority\" \"@path\" \"signature-key\" \"content-digest\" \"content-type\" \"authorization\");created=1750000000;nonce=\"AAECAwQFBgcICQoLDA0ODw\"";
    const string Signature = "sig1=:sr5ZGEA2-LkKN4RvFrpYxhaGPB-tf1STvf1W0bl_UAFt1Rjn_wKKCouOHsFamkDAf85UpwF_HOJXLs07-bynCw:";

    [SkippableFact]
    public void EmbeddedVectorMatchesTheContract()
    {
        Skip.If(ContractFiles.Dir() is null, "sdk-contract not found");
        var v = ContractFiles.Load("vectors/aauth-rfc9421.json");
        Assert.Equal(PrivateKeyPem, v.GetProperty("private_key_pem").GetString());
        Assert.Equal(PublicJwkX, v.GetProperty("public_jwk_x").GetString());
        Assert.Equal(Body, v.GetProperty("request").GetProperty("body").GetString());
        Assert.Equal(Signature, v.GetProperty("expected").GetProperty("signature").GetString());
        Assert.Equal(SignatureInput, v.GetProperty("expected").GetProperty("signature_input").GetString());
        Assert.Equal(v.GetProperty("covered_components").EnumerateArray().Select(c => c.GetString()), AAuthSigner.CoveredComponents);
    }

    [Fact]
    public void SignReproducesTheSharedSignatureByteForByte()
    {
        using var key = AAuthPrivateKey.FromPem(PrivateKeyPem);
        var headers = AAuthSigner.SignRequest(key, "POST", Url, new SignOptions { Body = Encoding.UTF8.GetBytes(Body), AgentToken = AgentToken, Created = Created, Nonce = Nonce });
        Assert.Equal(ContentDigest, headers["Content-Digest"]);
        Assert.Equal("application/json", headers["Content-Type"]);
        Assert.Equal(SignatureInput, headers["Signature-Input"]);
        Assert.Equal(Signature, headers["Signature"]);
        Assert.Equal("agent_token=" + AgentToken, headers["Agent-Auth"]);
        Assert.False(headers.ContainsKey("Signature-Key"));
    }

    [Fact]
    public void DerivedPublicKeyMatchesTheVector()
    {
        var jwk = AAuthKeys.PublicJwk(PrivateKeyPem, "key-1");
        Assert.Equal("OKP", jwk.Kty);
        Assert.Equal("Ed25519", jwk.Crv);
        Assert.Equal(PublicJwkX, jwk.X);
        Assert.Equal("key-1", jwk.Kid);
        using var key = AAuthPrivateKey.FromPem(PrivateKeyPem);
        using var publicKey = jwk.ToPublicKey();
        var signature = AAuthSigner.SignSignatureBase("hello", key);
        Assert.True(AAuthSigner.VerifySignatureBase("hello", signature, publicKey));
        Assert.False(AAuthSigner.VerifySignatureBase("hellox", signature, publicKey));
        Assert.False(AAuthSigner.VerifySignatureBase("hello", "not-base64url!!", publicKey));
    }

    [Fact]
    public void QueryIsCoveredOnlyWhenPresent()
    {
        using var key = AAuthPrivateKey.FromPem(PrivateKeyPem);
        var headers = AAuthSigner.SignRequest(key, "get", "https://API.Example.com:8443/path?x=1&y=2", new SignOptions { Created = 1, Nonce = "n" });
        Assert.Equal("sig1=(\"@method\" \"@authority\" \"@path\" \"@query\" \"signature-key\" \"content-digest\" \"content-type\" \"authorization\");created=1;nonce=\"n\"", headers["Signature-Input"]);
        var baseString = AAuthSigner.BuildSignatureBase(
            new[] { "@method", "@authority", "@path", "@query" },
            new Dictionary<string, string> { ["@method"] = "GET", ["@authority"] = "api.example.com:8443", ["@path"] = "/path", ["@query"] = "?x=1&y=2" }, 1, "n");
        Assert.StartsWith("\"@method\": GET\n\"@authority\": api.example.com:8443\n\"@path\": /path\n\"@query\": ?x=1&y=2\n", baseString);
        var (authority, path, query) = AAuthSigner.Components(new Uri("https://API.Example.com:8443/path?x=1&y=2"));
        Assert.Equal(("api.example.com:8443", "/path", "?x=1&y=2"), (authority, path, query));
        Assert.Equal(("example.com", "/", ""), AAuthSigner.Components(new Uri("https://example.com")));
    }

    [Fact]
    public void NoncesAndDigests()
    {
        var a = AAuthSigner.GenerateNonce();
        var b = AAuthSigner.GenerateNonce();
        Assert.NotEqual(a, b);
        Assert.Equal(22, a.Length);
        Assert.DoesNotContain("=", a);
        Assert.Equal("sha-256=:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=:", AAuthSigner.ContentDigestSha256(Array.Empty<byte>()));
    }

    [Fact]
    public void RsaKeysSignWithPss()
    {
        using var rsa = System.Security.Cryptography.RSA.Create(2048);
        var pkcs8 = AAuthKeys.Pem("PRIVATE KEY", rsa.ExportPkcs8PrivateKey());
        var pkcs1 = AAuthKeys.Pem("RSA PRIVATE KEY", rsa.ExportRSAPrivateKey());
        using var fromPkcs8 = AAuthPrivateKey.FromPem(pkcs8);
        using var fromPkcs1 = AAuthPrivateKey.FromPem(pkcs1);
        Assert.Equal("RSA", fromPkcs8.Algorithm);
        Assert.Equal(fromPkcs8.PublicKey.ToJwk(), fromPkcs1.PublicKey.ToJwk());
        var headers = AAuthSigner.SignRequest(fromPkcs8, "POST", Url, new SignOptions { Body = Encoding.UTF8.GetBytes("{}") });
        var signature = headers["Signature"][6..^1];
        var parsed = AAuthClaims.ParseSignatureInput(headers["Signature-Input"]);
        var values = new Dictionary<string, string>
        {
            ["@method"] = "POST", ["@authority"] = "auth.acme.test", ["@path"] = "/orgs/acme-corp/api/v1/aauth/agent/token",
            ["signature-key"] = "", ["content-digest"] = headers["Content-Digest"], ["content-type"] = "application/json", ["authorization"] = "",
        };
        using var publicKey = fromPkcs8.PublicKey.ToJwk().ToPublicKey();
        Assert.True(AAuthSigner.VerifySignatureBase(AAuthSigner.BuildSignatureBase(parsed.Components, values, parsed.Created, parsed.Nonce), signature, publicKey));
    }
}

using System.Text.Json;
using LumoAuth.Errors;
using LumoAuth.Jose;
using LumoAuth.Tests.Support;
using LumoAuth.Tokens;
using Xunit;

namespace LumoAuth.Tests;

/// <summary>The rules of a DPoP proof in the access token verifier, from <c>vectors/dpop-proof.json</c>.</summary>
public class DpopProofVectorTests : IDisposable
{
    private const string Resource = "https://mcp.example.com/mcp";
    private readonly FakeServer _server = new();
    private readonly TestIssuer _issuer;
    private readonly ManualTimeProvider _time = new();

    public DpopProofVectorTests()
    {
        _issuer = new TestIssuer(_server);
    }

    public void Dispose() => _issuer.Dispose();

    private static JsonElement Vector() => ContractFiles.Load("vectors/dpop-proof.json");

    private AccessTokenVerifier Verifier(Func<AccessTokenVerifierOptions, AccessTokenVerifierOptions>? change = null)
    {
        var options = new AccessTokenVerifierOptions { Issuer = _issuer.Issuer, Resource = Resource, HttpClient = _server.Client, TimeProvider = _time };
        return new AccessTokenVerifier(change is null ? options : change(options));
    }

    private string Token(JwtSigningKey key)
    {
        var now = Jwt.Now(_time);
        return _issuer.Sign(new Dictionary<string, object?>
        {
            ["iss"] = _issuer.Issuer, ["sub"] = "agent_agt_1", ["aud"] = Resource, ["exp"] = now + 3600, ["iat"] = now - 600, ["jti"] = "token-1",
            ["cnf"] = new { jkt = key.Thumbprint },
        });
    }

    /// <summary>A proof with the jti and the iat that the case names. A jti of <c>null</c> is a proof without the claim.</summary>
    private static string Proof(JwtSigningKey key, string token, JsonElement? jti, long iat)
    {
        var claims = new Dictionary<string, object?>(StringComparer.Ordinal)
        {
            ["htm"] = "POST", ["htu"] = Resource, ["iat"] = iat, ["ath"] = DpopProofSigner.AccessTokenHash(token),
        };
        if (jti is { ValueKind: not JsonValueKind.Null })
        {
            claims["jti"] = jti.Value;
        }
        var jwk = key.PublicJwk with { Kid = null, Alg = null, Use = null };
        return key.CreateJwt(new Dictionary<string, object?> { ["typ"] = DpopProofSigner.ProofTyp, ["kid"] = null, ["jwk"] = jwk }, claims);
    }

    private static JsonElement Text(string value) => JsonSerializer.SerializeToElement(value);

    private async Task<bool> Accepts(AccessTokenVerifier verifier, string token, string proof)
    {
        try
        {
            await verifier.VerifyAsync(token, new DpopRequest("POST", Resource, proof, "DPoP"));
            return true;
        }
        catch (LumoAuthTokenException e)
        {
            Assert.Contains(e.Reason, new[] { LumoAuthTokenException.Reasons.DpopInvalid, LumoAuthTokenException.Reasons.DpopReplayed });
            // A refusal never echoes the proof or the token.
            Assert.DoesNotContain(proof, e.ToString());
            Assert.DoesNotContain(token, e.ToString());
            return false;
        }
    }

    [SkippableFact]
    public async Task TheJtiCases()
    {
        Skip.IfNot(ContractFiles.Dir() is not null, "sdk-contract not found");
        using var key = JwtSigningKey.Generate();
        var token = Token(key);
        var verifier = Verifier();
        var cases = Vector().GetProperty("jti_cases").EnumerateArray().ToArray();
        Assert.True(cases.Length >= 7);
        foreach (var testCase in cases)
        {
            var proof = Proof(key, token, testCase.GetProperty("jti"), Jwt.Now(_time));
            Assert.True(testCase.GetProperty("accepted").GetBoolean() == await Accepts(verifier, token, proof), testCase.GetProperty("why").GetString());
        }
        // The upper limit: 512 characters are accepted and 513 are refused. A character is a code point.
        Assert.True(await Accepts(verifier, token, Proof(key, token, Text(new string('a', 512)), Jwt.Now(_time))));
        Assert.False(await Accepts(verifier, token, Proof(key, token, Text(new string('a', 513)), Jwt.Now(_time))));
        Assert.True(await Accepts(verifier, token, Proof(key, token, Text(string.Concat(Enumerable.Repeat("\ud83d\ude00", 16))), Jwt.Now(_time))));
        Assert.False(await Accepts(verifier, token, Proof(key, token, Text(string.Concat(Enumerable.Repeat("\ud83d\ude00", 15))), Jwt.Now(_time))));
    }

    [SkippableFact]
    public async Task TheIatCases()
    {
        Skip.IfNot(ContractFiles.Dir() is not null, "sdk-contract not found");
        var values = Vector().GetProperty("values");
        Assert.Equal(AccessTokenVerifier.ProofMaxAgeDefaultSeconds, values.GetProperty("max_age_seconds_default").GetInt32());
        Assert.Equal(AccessTokenVerifier.ProofMaxAgeLimitSeconds, values.GetProperty("max_age_seconds_limit").GetInt32());
        Assert.Equal(AccessTokenVerifier.ProofFutureSkewSeconds, values.GetProperty("future_skew_seconds").GetInt32());
        Assert.Equal(AccessTokenVerifier.JtiMinCharacters, values.GetProperty("jti_min_characters").GetInt32());
        Assert.Equal(AccessTokenVerifier.JtiMaxCharacters, values.GetProperty("jti_max_characters").GetInt32());
        Assert.Equal(TimeSpan.FromSeconds(60), new AccessTokenVerifierOptions { Resource = Resource }.ProofMaxAge);
        using var key = JwtSigningKey.Generate();
        var token = Token(key);
        var cases = Vector().GetProperty("iat_cases").EnumerateArray().ToArray();
        Assert.True(cases.Length >= 8);
        var n = 0;
        foreach (var testCase in cases)
        {
            var offset = testCase.GetProperty("offset_seconds").GetInt32();
            var proof = Proof(key, token, Text($"jti-of-iat-case-{n++:D4}"), Jwt.Now(_time) + offset);
            if (testCase.TryGetProperty("max_age_seconds", out var maxAge) && maxAge.GetInt32() > AccessTokenVerifier.ProofMaxAgeLimitSeconds)
            {
                // An option above 300 seconds is refused when the verifier is created, so no proof is accepted with it.
                Assert.False(testCase.GetProperty("accepted").GetBoolean());
                Assert.Throws<LumoAuthConfigException>(() => Verifier(o => o with { ProofMaxAge = TimeSpan.FromSeconds(maxAge.GetInt32()) }));
                continue;
            }
            var verifier = maxAge.ValueKind == JsonValueKind.Number
                ? Verifier(o => o with { ProofMaxAge = TimeSpan.FromSeconds(maxAge.GetInt32()) })
                : Verifier();
            Assert.True(testCase.GetProperty("accepted").GetBoolean() == await Accepts(verifier, token, proof), $"offset {offset}, max age {(maxAge.ValueKind == JsonValueKind.Number ? maxAge.GetInt32() : 60)}");
        }
        // No option widens the window ahead of the clock: a clock skew of ten minutes still accepts 60 seconds at most.
        var wide = Verifier(o => o with { ClockSkew = TimeSpan.FromMinutes(10), ProofMaxAge = TimeSpan.FromSeconds(300) });
        Assert.False(await Accepts(wide, token, Proof(key, token, Text("jti-of-a-proof-ahead-1"), Jwt.Now(_time) + 61)));
        Assert.True(await Accepts(wide, token, Proof(key, token, Text("jti-of-a-proof-ahead-2"), Jwt.Now(_time) + 60)));
    }

    [SkippableFact]
    public async Task TheReplayCases()
    {
        Skip.IfNot(ContractFiles.Dir() is not null, "sdk-contract not found");
        var cases = Vector().GetProperty("replay_cases").EnumerateArray().ToArray();
        Assert.True(cases.Length >= 3);
        var n = 0;
        foreach (var testCase in cases)
        {
            using var key = JwtSigningKey.Generate();
            using var otherKey = JwtSigningKey.Generate();
            var verifier = Verifier();
            var start = _time.GetUtcNow();
            var firstAt = testCase.GetProperty("first_at").GetInt32();
            var secondAt = testCase.GetProperty("second_at").GetInt32();
            // The iat is 59 seconds ahead at the first use, so that the iat rule alone accepts the proof for 119 seconds.
            var jti = Text($"jti-of-replay-case-{n++:D4}");
            var iat = start.ToUnixTimeSeconds() + firstAt + 59;
            _time.Advance(TimeSpan.FromSeconds(firstAt));
            var token = Token(key);
            Assert.True(await Accepts(verifier, token, Proof(key, token, jti, iat)));
            _time.Advance(TimeSpan.FromSeconds(secondAt - firstAt));
            var other = testCase.TryGetProperty("other_key", out var o) && o.GetBoolean();
            var secondToken = other ? Token(otherKey) : token;
            var second = Proof(other ? otherKey : key, secondToken, jti, iat);
            Assert.True(testCase.GetProperty("accepted_second").GetBoolean() == await Accepts(verifier, secondToken, second), $"second at {secondAt}, other key {other}");
        }
    }

    private sealed class RecordingCache : IDpopReplayCache
    {
        public List<(string Key, TimeSpan Ttl)> Seen { get; } = new();

        public bool Fails { get; set; }

        public bool TryAdd(string key, TimeSpan ttl)
        {
            if (Fails)
            {
                throw new InvalidOperationException("the cache is not reachable");
            }
            Seen.Add((key, ttl));
            return true;
        }
    }

    [Fact]
    public async Task TheReplayRecordLivesForTheWholeWindowAndAFailedWriteRefusesTheProof()
    {
        using var key = JwtSigningKey.Generate();
        var token = Token(key);
        var cache = new RecordingCache();
        await Verifier(o => o with { ReplayCache = cache }).VerifyAsync(token, new DpopRequest("POST", Resource, Proof(key, token, Text("jti-0123456789abcdef"), Jwt.Now(_time)), "DPoP"));
        await Verifier(o => o with { ReplayCache = cache, ProofMaxAge = TimeSpan.FromSeconds(300) }).VerifyAsync(token, new DpopRequest("POST", Resource, Proof(key, token, Text("jti-1123456789abcdef"), Jwt.Now(_time)), "DPoP"));
        Assert.Throws<LumoAuthConfigException>(() => Verifier(o => o with { ReplayCache = cache, ProofMaxAge = TimeSpan.FromSeconds(300.5) }));
        Assert.Equal(new[] { 120.0, 360.0 }, cache.Seen.Select(s => s.Ttl.TotalSeconds));
        // The record is kept per key thumbprint and jti.
        Assert.Equal(key.Thumbprint + ":jti-0123456789abcdef", cache.Seen[0].Key);

        cache.Fails = true;
        Assert.False(await Accepts(Verifier(o => o with { ReplayCache = cache }), token, Proof(key, token, Text("jti-3123456789abcdef"), Jwt.Now(_time))));
    }

    [Fact]
    public void EverySignerWritesAJtiOfAtLeast22Characters()
    {
        using var signer = DpopProofSigner.Generate();
        var jti = Jws.Decode(signer.CreateProof("POST", Resource)).Payload.GetProperty("jti").GetString()!;
        Assert.True(jti.Length >= 22);
        Assert.NotEqual(jti, Jws.Decode(signer.CreateProof("POST", Resource)).Payload.GetProperty("jti").GetString());
    }
}

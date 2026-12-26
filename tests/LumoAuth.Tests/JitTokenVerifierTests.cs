using System.Text.Json;
using LumoAuth.Errors;
using LumoAuth.Internal;
using LumoAuth.Jose;
using LumoAuth.Tests.Support;
using LumoAuth.Tokens;
using Xunit;

namespace LumoAuth.Tests;

/// <summary>The JIT token rules of the other SDKs (fix-mcp MCP-2): one case or more for each rule.</summary>
public class JitTokenVerifierTests : IDisposable
{
    private readonly FakeServer _server = new();
    private readonly TestIssuer _issuer;

    public JitTokenVerifierTests()
    {
        _issuer = new TestIssuer(_server);
    }

    public void Dispose() => _issuer.Dispose();

    private JitTokenVerifier Verifier(string? orgId = null, string? issuer = null)
        => new(new JitTokenVerifierOptions { Issuer = issuer ?? _issuer.Issuer, OrgId = orgId, HttpClient = _server.Client });

    private static readonly object Refund = new { type = "payment_initiation", actions = new[] { "refund" }, identifier = "INV-1001" };

    /// <summary>The shape that LumoAuth issues (JwtService::generateJitToken): delegated, for user u-1 and agent agt_1.</summary>
    private Dictionary<string, object?> Claims(Action<Dictionary<string, object?>>? change = null, object? permissions = null)
    {
        var now = Jwt.Now();
        var claims = new Dictionary<string, object?>
        {
            ["iss"] = _issuer.Issuer, ["aud"] = "acme", ["sub"] = "u-1", ["jit"] = true, ["exp"] = now + 300, ["iat"] = now, ["nbf"] = now, ["jti"] = "jit-1",
            ["permissions"] = permissions ?? new Dictionary<string, object?>
            {
                ["agent_id"] = "agt_1", ["task_id"] = "task_1", ["jit_request_id"] = "jit_7",
                ["authorization_details"] = new object[] { new { type = "payment_initiation", actions = new[] { "refund", "read" }, identifier = "INV-1001" } },
                ["act"] = new { sub = "agent_agt_1" },
            },
        };
        change?.Invoke(claims);
        return claims;
    }

    private string Token(Action<Dictionary<string, object?>>? change = null, object? permissions = null, string typ = "JWT") => _issuer.Sign(Claims(change, permissions), typ);

    private static AccessTokenClaims Delegated(string user = "u-1", string agent = "agent_agt_1")
        => new() { Subject = user, Act = Json.ToElement(new { sub = agent }) };

    private static AccessTokenClaims Own(string agent = "agent_agt_1") => new() { Subject = agent, IsAgent = true };

    private async Task Refused(string token, string reason, JitTokenCheck? check = null, JitTokenVerifier? verifier = null)
    {
        var e = await Assert.ThrowsAsync<LumoAuthTokenException>(() => (verifier ?? Verifier()).VerifyAsync(token, check));
        Assert.Equal(reason, e.Reason);
    }

    [Fact]
    public async Task ADelegatedApprovalIsAcceptedForItsCaller()
    {
        var verified = await Verifier().VerifyAsync(Token(), new JitTokenCheck { Caller = Delegated(), RequiredDetails = new[] { Refund } });
        Assert.Equal("u-1", verified.Subject);
        Assert.Equal("agt_1", verified.AgentId);
        Assert.Equal("task_1", verified.TaskId);
        Assert.Equal("jit_7", verified.RequestId);
        Assert.Single(verified.AuthorizationDetails);
        Assert.True(verified.Covers(new[] { Refund }));
        Assert.False(verified.Covers(new object[] { new { type = "payment_initiation", actions = new[] { "delete" } } }));
        // The org slug comes from the issuer; typ in any case; aud as a list.
        await Verifier(orgId: null).VerifyAsync(_issuer.Sign(Claims(c => c["aud"] = new[] { "x", "acme" }), "jwt"));
        // Expected subject and agent instead of a caller.
        await Verifier().VerifyAsync(Token(), new JitTokenCheck { ExpectedSubject = "u-1", ExpectedAgent = "agt_1" });
    }

    [Fact]
    public async Task AnAgentsOwnApprovalIsAcceptedOnlyInItsOwnCall()
    {
        var own = Token(c => c["sub"] = "agent_agt_1", new Dictionary<string, object?>
        {
            ["agent_id"] = "agt_1", ["authorization_details"] = new object[] { new { type = "payment_initiation", actions = new[] { "*" }, identifier = "*" } },
        });
        await Verifier().VerifyAsync(own, new JitTokenCheck { Caller = Own(), RequiredDetails = new[] { Refund } });
        // Rule 10: an agent's own approval is refused in a call that it makes for a user, and the reverse.
        await Refused(own, LumoAuthTokenException.Reasons.NotForCaller, new JitTokenCheck { Caller = Delegated() });
        await Refused(Token(), LumoAuthTokenException.Reasons.NotForCaller, new JitTokenCheck { Caller = Own() });
        // A user's own token (no act) can never use an agent's approval; another agent never.
        await Refused(Token(), LumoAuthTokenException.Reasons.NotForCaller, new JitTokenCheck { Caller = new AccessTokenClaims { Subject = "u-1" } });
        await Refused(Token(), LumoAuthTokenException.Reasons.NotForCaller, new JitTokenCheck { Caller = Delegated(agent: "agent_agt_2") });
        await Refused(Token(), LumoAuthTokenException.Reasons.NotForCaller, new JitTokenCheck { Caller = Delegated(user: "u-2") });
        // permissions.act.sub must be the caller's agent too.
        var mismatchedAct = Token(permissions: new Dictionary<string, object?>
        {
            ["agent_id"] = "agt_1", ["authorization_details"] = new object[] { Refund }, ["act"] = new { sub = "agent_agt_2" },
        });
        await Refused(mismatchedAct, LumoAuthTokenException.Reasons.NotForCaller, new JitTokenCheck { Caller = Delegated() });
        // Rule 11: what the call needs must be approved.
        await Refused(Token(), LumoAuthTokenException.Reasons.NotCovered, new JitTokenCheck { Caller = Delegated(), RequiredDetails = new object[] { new { type = "payment_initiation", actions = new[] { "refund" }, identifier = "INV-1002" } } });
        await Refused(Token(), LumoAuthTokenException.Reasons.NotCovered, new JitTokenCheck { Caller = Delegated(), RequiredDetails = new object[] { new { type = "account_access" } } });
    }

    [Fact]
    public async Task EachRuleRefusesAToken()
    {
        var now = Jwt.Now();
        // 1
        await Refused("not.a.jwt", LumoAuthTokenException.Reasons.Malformed);
        // 2: an access token is not an approval; no typ is refused too.
        await Refused(Token(typ: "at+jwt"), LumoAuthTokenException.Reasons.WrongType);
        await Refused(_issuer.Key.CreateJwt(new Dictionary<string, object?>(), Claims()), LumoAuthTokenException.Reasons.WrongType);
        // 3
        await Refused(Jwt.Forge(new { alg = "none", typ = "JWT", kid = "acme-rs256-1" }, Claims()), LumoAuthTokenException.Reasons.BadAlgorithm);
        await Refused(Jwt.Forge(new { alg = "HS256", typ = "JWT", kid = "acme-rs256-1" }, Claims()), LumoAuthTokenException.Reasons.BadAlgorithm);
        using var ed = JwtSigningKey.Generate("EdDSA", "acme-rs256-1");
        await Refused(_issuer.Sign(Claims(), "JWT", ed), LumoAuthTokenException.Reasons.BadAlgorithm);
        await Refused(_issuer.Sign(Claims(), "JWT", header: new Dictionary<string, object?> { ["kid"] = null }), LumoAuthTokenException.Reasons.BadAlgorithm);
        // 4
        await Refused(_issuer.Sign(Claims(), "JWT", header: new Dictionary<string, object?> { ["kid"] = "other" }), LumoAuthTokenException.Reasons.UnknownKey);
        using var stranger = JwtSigningKey.Generate("RS256", "acme-rs256-1");
        await Refused(_issuer.Sign(Claims(), "JWT", stranger), LumoAuthTokenException.Reasons.BadSignature);
        using var es = JwtSigningKey.Generate("ES256", "acme-rs256-1");
        await Refused(_issuer.Sign(Claims(), "JWT", es), LumoAuthTokenException.Reasons.BadAlgorithm);
        // 5
        await Refused(Token(c => c["iss"] = "https://evil.test/orgs/acme/api/v1"), LumoAuthTokenException.Reasons.WrongIssuer);
        await Verifier().VerifyAsync(Token(c => c["iss"] = _issuer.Issuer + "/"));
        // 6
        await Refused(Token(c => c["aud"] = "other-org"), LumoAuthTokenException.Reasons.WrongAudience);
        // 7
        await Refused(Token(c => c["jit"] = "true"), LumoAuthTokenException.Reasons.NotJit);
        await Refused(Token(c => c.Remove("jit")), LumoAuthTokenException.Reasons.NotJit);
        // 8
        await Refused(Token(c => c["exp"] = now - 61), LumoAuthTokenException.Reasons.Expired);
        await Refused(Token(c => c["exp"] = "soon"), LumoAuthTokenException.Reasons.Expired);
        await Refused(Token(c => c["nbf"] = now + 120), LumoAuthTokenException.Reasons.NotYetValid);
        await Refused(Token(c => c["iat"] = "now"), LumoAuthTokenException.Reasons.NotYetValid);
        // 9
        await Refused(Token(c => c["sub"] = ""), LumoAuthTokenException.Reasons.MissingClaim);
        await Refused(Token(c => c["permissions"] = "all"), LumoAuthTokenException.Reasons.MissingClaim);
        await Refused(Token(permissions: new { authorization_details = new[] { Refund } }), LumoAuthTokenException.Reasons.MissingClaim);
        await Refused(Token(permissions: new { agent_id = "agt_1", authorization_details = new object[] { "refund", new { actions = new[] { "x" } } } }), LumoAuthTokenException.Reasons.MissingClaim);
        // Top-level authorization_details are not the approval.
        await Refused(Token(c => c["authorization_details"] = new[] { Refund }, new { agent_id = "agt_1" }), LumoAuthTokenException.Reasons.MissingClaim);
    }

    [Fact]
    public void WithoutAnOrganizationSlugTheVerifierCannotStart()
    {
        Assert.Throws<LumoAuthConfigException>(() => new JitTokenVerifier(new JitTokenVerifierOptions { Issuer = "https://auth.acme.com" }));
        Assert.Equal("acme-corp", JitTokenVerifier.OrgIdFromIssuer("https://app.lumoauth.dev/orgs/acme-corp/api/v1"));
        Assert.Null(JitTokenVerifier.OrgIdFromIssuer("https://auth.acme.com"));
        Assert.NotNull(new JitTokenVerifier(new JitTokenVerifierOptions { CustomDomain = "auth.acme.com", OrgId = "acme-corp" }));
    }

    [Fact]
    public void CoverageFollowsTheWildcardRules()
    {
        JsonElement E(object value) => Json.ToElement(value);
        var approved = new[] { E(new { type = "*", actions = new[] { "*" } }) };
        Assert.True(JitTokenVerifier.Covers(approved, new object[] { new { type = "anything", actions = new[] { "x" } } }));
        Assert.True(JitTokenVerifier.Covers(new[] { E(new { type = "files", locations = new[] { "https://a" } }) }, new object[] { new { type = "files", locations = new[] { "https://a" } } }));
        Assert.False(JitTokenVerifier.Covers(new[] { E(new { type = "files" }) }, new object[] { new { type = "files", locations = new[] { "https://a" } } }));
        Assert.False(JitTokenVerifier.Covers(new[] { E(new { type = "files", identifier = "a" }) }, new object[] { new { type = "files", identifier = "b" } }));
        Assert.True(JitTokenVerifier.Covers(new[] { E(new { type = "files", identifier = "*" }) }, new object[] { new { type = "files", identifier = "b" } }));
        Assert.True(JitTokenVerifier.Covers(approved, Array.Empty<object>()));
    }

    [Theory]
    [InlineData("""{"type":"file","actions":"read"}""", """{"type":"file","actions":["read"]}""")]
    [InlineData("""{"type":"file","actions":["read",7]}""", """{"type":"file","actions":["read"]}""")]
    [InlineData("""{"type":"file","actions":["read"]}""", """{"type":"file","actions":"delete"}""")]
    [InlineData("""{"type":"file","locations":{"a":1}}""", """{"type":"file"}""")]
    [InlineData("""{"type":"file","identifier":["q4.pdf"]}""", """{"type":"file","identifier":"q5.pdf"}""")]
    [InlineData("""{"actions":["read"]}""", """{"actions":["read"]}""")]
    public void AMalformedEntryCoversNothing(string approved, string required)
    {
        static JsonElement Parse(string json) => JsonDocument.Parse(json).RootElement;
        Assert.False(JitTokenVerifier.Covers(new[] { Parse(approved) }, new object[] { Parse(required) }));
    }
}

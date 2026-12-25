using System.Text;
using System.Text.Json;
using LumoAuth.AAuth;
using LumoAuth.Errors;
using LumoAuth.Internal;
using LumoAuth.Models;
using LumoAuth.Tests.Support;
using Xunit;
using static LumoAuth.Tests.Support.FakeServer;

namespace LumoAuth.Tests;

/// <summary>
/// Custom domains: an organization serves its API on its own domain, without <c>/orgs/{orgId}</c>
/// in any path. The contract vector (<c>sdk-contract/vectors/custom-domain.json</c>) fixes the URL
/// of every route in both forms, the derived addresses and the values that the option accepts.
/// The inline cases run even without the contract checkout.
/// </summary>
public class CustomDomainTests
{
    private const string Domain = "https://auth.acme.com";

    private readonly FakeServer _server = new();

    /// <summary>A client on the custom domain. It has no org ID unless a test gives one.</summary>
    private LumoAuthClient OnDomain(Action<LumoAuthOptions>? configure = null)
    {
        var options = new LumoAuthOptions { CustomDomain = "auth.acme.com", ApiKey = "test-key", HttpClient = _server.Client };
        configure?.Invoke(options);
        return new LumoAuthClient(options);
    }

    private static bool HasContract => ContractFiles.Dir() is not null;

    private static JsonElement Vector() => ContractFiles.Load("vectors/custom-domain.json");

    private static Dictionary<string, string> Params(JsonElement entry)
        => entry.GetProperty("params").EnumerateObject().ToDictionary(p => p.Name, p => p.Value.GetString()!, StringComparer.Ordinal);

    // ── contract vector ───────────────────────────────────────────────

    [SkippableFact]
    public void ContractRoutesResolveInBothForms()
    {
        Skip.IfNot(HasContract, "sdk-contract not found (set LUMO_SDK_CONTRACT)");
        var vector = Vector();
        var platformBase = vector.GetProperty("platform").GetProperty("base_url").GetString()!;
        var orgId = vector.GetProperty("platform").GetProperty("org_id").GetString()!;
        var domain = vector.GetProperty("custom_domain").GetProperty("custom_domain").GetString()!;
        var me = ContractFiles.Load("features.json").GetProperty("sdks").GetProperty("csharp");
        var missing = me.TryGetProperty("known_missing_routes", out var m) && m.ValueKind == JsonValueKind.Object
            ? m.EnumerateObject().Select(p => p.Name).ToHashSet()
            : new HashSet<string>();

        using var platform = new LumoAuthClient(new LumoAuthOptions { BaseUrl = platformBase, OrgId = orgId, ApiKey = "k" });
        using var custom = new LumoAuthClient(new LumoAuthOptions { CustomDomain = domain, ApiKey = "k" });
        // An org ID and a base URL next to the custom domain change nothing.
        using var customWithAll = new LumoAuthClient(new LumoAuthOptions { CustomDomain = domain, BaseUrl = platformBase, OrgId = orgId, ApiKey = "k" });

        var covered = new HashSet<string>();
        var routes = vector.GetProperty("routes");
        Assert.NotEqual(0, routes.GetArrayLength());
        foreach (var entry in routes.EnumerateArray())
        {
            var name = entry.GetProperty("route").GetString()!;
            if (missing.Contains(name) && !Routes.All.ContainsKey(name))
            {
                continue;
            }
            Assert.True(Routes.All.ContainsKey(name), $"the registry has the contract route {name}");
            covered.Add(name);
            var parameters = Params(entry);
            Assert.True(entry.GetProperty("platform_url").GetString() == platform.BaseUrl + platform.Transport.Resolve(name, parameters).Path, $"{name}: platform URL");
            Assert.True(entry.GetProperty("custom_domain_url").GetString() == custom.BaseUrl + custom.Transport.Resolve(name, parameters).Path, $"{name}: custom domain URL");
            Assert.True(entry.GetProperty("custom_domain_url").GetString() == customWithAll.BaseUrl + customWithAll.Transport.Resolve(name, parameters).Path, $"{name}: custom domain URL with an org ID");
        }
        // Every route of the registry is in the vector.
        Assert.DoesNotContain(Routes.Names, name => !covered.Contains(name));
    }

    [SkippableFact]
    public async Task ContractRoutesGoOutOnTheWireInBothForms()
    {
        Skip.IfNot(HasContract, "sdk-contract not found (set LUMO_SDK_CONTRACT)");
        var vector = Vector();
        var platformBase = vector.GetProperty("platform").GetProperty("base_url").GetString()!;
        var orgId = vector.GetProperty("platform").GetProperty("org_id").GetString()!;
        var domain = vector.GetProperty("custom_domain").GetProperty("custom_domain").GetString()!;
        using var platform = new LumoAuthClient(new LumoAuthOptions { BaseUrl = platformBase, OrgId = orgId, ApiKey = "k", HttpClient = _server.Client });
        using var custom = new LumoAuthClient(new LumoAuthOptions { CustomDomain = domain, ApiKey = "k", HttpClient = _server.Client });
        foreach (var entry in vector.GetProperty("routes").EnumerateArray())
        {
            var name = entry.GetProperty("route").GetString()!;
            if (!Routes.All.ContainsKey(name))
            {
                continue;
            }
            foreach (var (client, expected) in new[] { (platform, entry.GetProperty("platform_url").GetString()), (custom, entry.GetProperty("custom_domain_url").GetString()) })
            {
                _server.Reset();
                using var response = await client.Transport.SendRawAsync(Routes.Get(name).Method, client.Transport.Resolve(name, Params(entry)).Path, null, default);
                Assert.True(expected == _server.Only.Url, $"{name}: expected {expected} but the request went to {_server.Only.Url}");
            }
        }
    }

    [SkippableFact]
    public void ContractValuesOfTheOption()
    {
        Skip.IfNot(HasContract, "sdk-contract not found (set LUMO_SDK_CONTRACT)");
        var values = Vector().GetProperty("custom_domain_values");
        using var key = AAuthPrivateKey.FromPem(AAuthKeys.GenerateKeypair().PrivateKeyPem);
        foreach (var valid in values.GetProperty("valid").EnumerateArray())
        {
            var input = valid.GetProperty("input").GetString()!;
            var normalized = valid.GetProperty("normalized").GetString();
            Assert.True(normalized == CustomDomain.Normalize(input), $"Normalize({input})");
            using var lumo = new LumoAuthClient(new LumoAuthOptions { CustomDomain = input, ApiKey = "k" });
            Assert.Equal(normalized, lumo.CustomDomain);
            Assert.Equal(normalized, lumo.BaseUrl);
            Assert.Equal(normalized, lumo.Issuer);
            using var agent = new LumoAgent(new LumoAgentOptions { CustomDomain = input, ClientId = "c", ClientSecret = "s" });
            Assert.Equal(normalized, agent.CustomDomain);
            Assert.Equal(normalized, agent.BaseUrl);
            using var aauth = new AAuthClient(new AAuthClientOptions { CustomDomain = input, AgentIdentifier = "https://agent.example.com", PrivateKey = key });
            Assert.Equal(normalized, aauth.CustomDomain);
            Assert.Equal(normalized, aauth.BaseUrl);
        }
        foreach (var invalid in values.GetProperty("invalid").EnumerateArray())
        {
            var input = invalid.GetString()!;
            // A configuration error when the client is created, not at the first request.
            Assert.Throws<LumoAuthConfigException>(() => CustomDomain.Normalize(input));
            var e = Assert.Throws<LumoAuthConfigException>(() => new LumoAuthClient(new LumoAuthOptions { CustomDomain = input, ApiKey = "k" }));
            Assert.DoesNotContain("pass", e.Message); // a value with credentials is not quoted
            Assert.Throws<LumoAuthConfigException>(() => new LumoAgent(new LumoAgentOptions { CustomDomain = input, ClientId = "c", ClientSecret = "s" }));
            Assert.Throws<LumoAuthConfigException>(() => new AAuthClient(new AAuthClientOptions { CustomDomain = input, AgentIdentifier = "https://agent.example.com", PrivateKey = key }));
        }
        foreach (var notSet in values.GetProperty("not_set").EnumerateArray())
        {
            var input = notSet.GetString();
            Assert.Null(CustomDomain.Normalize(input));
            using var lumo = new LumoAuthClient(new LumoAuthOptions { CustomDomain = input, OrgId = "acme-corp", ApiKey = "k" });
            Assert.Null(lumo.CustomDomain);
            Assert.Equal(LumoAuthOptions.DefaultBaseUrl, lumo.BaseUrl);
            Assert.Equal("/orgs/acme-corp/api/v1/x", lumo.OrgPath("/x"));
        }
        Assert.Null(CustomDomain.Normalize(null));
    }

    [SkippableFact]
    public async Task ContractDerivedAddresses()
    {
        Skip.IfNot(HasContract, "sdk-contract not found (set LUMO_SDK_CONTRACT)");
        var vector = Vector();
        var platformBase = vector.GetProperty("platform").GetProperty("base_url").GetString()!;
        var orgId = vector.GetProperty("platform").GetProperty("org_id").GetString()!;
        var domain = vector.GetProperty("custom_domain").GetProperty("custom_domain").GetString()!;
        var derived = vector.GetProperty("derived");
        string Platform(string name) => derived.GetProperty(name).GetProperty("platform").GetString()!;
        string Custom(string name) => derived.GetProperty(name).GetProperty("custom_domain").GetString()!;

        using var platform = new LumoAuthClient(new LumoAuthOptions { BaseUrl = platformBase, OrgId = orgId, ApiKey = "k" });
        using var custom = new LumoAuthClient(new LumoAuthOptions { CustomDomain = domain, ApiKey = "k" });

        // The OAuth and OpenID Connect issuer. (The AAuth issuer is the exception: see the AAuth tests.)
        Assert.Equal(Platform("issuer"), platform.Issuer);
        Assert.Equal(Custom("issuer"), custom.Issuer);

        // The sign-in address that the SDK builds itself.
        var request = new AuthorizationUrlRequest("web-client", "https://app.example.com/callback");
        Assert.StartsWith(Platform("authorization_endpoint") + "?", platform.Auth.AuthorizationUrl(request));
        Assert.StartsWith(Custom("authorization_endpoint") + "?", custom.Auth.AuthorizationUrl(request));

        // Every derived address under the issuer comes out of OrgPath, which the health check and
        // callers of the escape hatch use.
        var covered = 0;
        foreach (var address in derived.EnumerateObject())
        {
            var platformUrl = address.Value.GetProperty("platform").GetString()!;
            if (address.Name == "issuer" || !platformUrl.StartsWith(Platform("issuer"), StringComparison.Ordinal))
            {
                continue;
            }
            var suffix = platformUrl[Platform("issuer").Length..];
            Assert.True(platformUrl == platform.BaseUrl + platform.OrgPath(suffix), $"{address.Name}: platform");
            Assert.True(address.Value.GetProperty("custom_domain").GetString() == custom.BaseUrl + custom.OrgPath(suffix), $"{address.Name}: custom domain");
            covered++;
        }
        Assert.NotEqual(0, covered);

        // A path in the platform form, given to the escape hatch by a client that has its own
        // org ID, goes out in the custom domain form. That covers every derived address; the issuer
        // is a name and not an address, so it is not one of them.
        using var customWithOrg = new LumoAuthClient(new LumoAuthOptions { CustomDomain = domain, OrgId = orgId, ApiKey = "k", HttpClient = _server.Client });
        foreach (var address in derived.EnumerateObject().Where(a => a.Name != "issuer"))
        {
            var platformUrl = address.Value.GetProperty("platform").GetString()!;
            _server.Reset();
            using var response = await customWithOrg.RequestRawAsync("GET", platformUrl[platformBase.Length..]);
            var expected = address.Value.GetProperty("custom_domain").GetString()!;
            Assert.True(expected == _server.Only.Url, $"{address.Name}: expected {expected} but the request went to {_server.Only.Url}");
        }
    }

    // ── one call per namespace ────────────────────────────────────────

    [Fact]
    public async Task EveryNamespaceSendsThePrefixLessUrlWithoutAnOrgId()
    {
        var lumo = OnDomain(o => { o.ClientId = "shop-api"; o.ClientSecret = "s3cr3t"; });
        Assert.Null(lumo.OrgId);

        async Task Sent(string path, Func<Task> call)
        {
            _server.Reset();
            _server.On(path, Reply.Json(new { allowed = true, ended = true, access_token = "t", task_id = "task_1", request_id = "r", status = "pending", signed_in = false, id = "agt_1" }));
            await call();
            Assert.Equal(Domain + path, _server.Only.Url);
        }

        await Sent("/api/v1/authz/check", () => lumo.Permissions.CheckAsync("document.edit"));
        await Sent("/api/v1/authz/zanzibar/check", () => lumo.Zanzibar.CheckAsync("document:1", "viewer", "user:u1"));
        await Sent("/api/v1/abac/check", () => lumo.Abac.CheckAsync("document", "read", "doc-1"));
        await Sent("/api/v1/oauth/token", () => lumo.Auth.ClientCredentialsAsync("client", "secret"));
        await Sent("/api/v1/oauth/userinfo", () => lumo.Auth.UserInfoAsync("user-token"));
        await Sent("/api/v1/agents/me", () => lumo.Agents.MeAsync());
        await Sent("/api/v1/agents/me/approvals/tok_1/status", () => lumo.Approvals.StatusAsync("tok_1"));
        await Sent("/api/v1/jit/task", () => lumo.Jit.CreateTaskAsync());
        await Sent("/api/v1/jit/request/req_1/status", () => lumo.Jit.StatusAsync("req_1"));
        await Sent("/api/v1/oauth/token", () => lumo.Delegation.ExchangeAsync("user-token", "agent-token"));
        await Sent("/api/v1/oauth/token", () => lumo.Mcp.TokenAsync("https://mcp.example.com/mcp", "subject-token"));
        await Sent("/api/v1/mcp/servers/mcp_1/tools/authorize", () => lumo.Mcp.AuthorizeToolAsync("mcp_1", McpSubjectType.User, "u1", "search"));
        await Sent("/api/v1/poppy/sessions/end", () => lumo.Poppy.EndSessionAsync("https://agent.example/agent.json", "sid"));
        await Sent("/api/v1/poppy/sessions/status", () => lumo.Poppy.GetSessionStatusAsync("https://agent.example/agent.json", "sid"));

        // The sign-in and consent addresses.
        Assert.StartsWith(Domain + "/api/v1/oauth/authorize?", lumo.Auth.AuthorizationUrl(new AuthorizationUrlRequest("web", "https://app.example.com/cb")));
        Assert.StartsWith(Domain + "/api/v1/oauth/authorize?", lumo.Delegation.ConsentUrl(new ConsentUrlRequest("agent-client", "https://agent.example.com/cb")));
        Assert.StartsWith(Domain + "/api/v1/oauth/authorize?", new global::LumoAuth.Web.AuthorizationCodeFlow(lumo, "web", "https://app.example.com/cb").Start().AuthorizationUrl);
    }

    [Fact]
    public async Task PoppyVerificationGoesToTheCustomDomain()
    {
        _server.On("/api/v1/poppy/sessions/verify", Reply.Json(200, "{\"active\":false,\"error\":\"invalid_session\",\"response\":{\"status\":400,\"headers\":{},\"body\":null}}"));
        var lumo = OnDomain(o => { o.ClientId = "shop-api"; o.ClientSecret = "s3cr3t"; o.OrgId = "acme-corp"; });
        var who = await lumo.Poppy.VerifyRequestAsync("https://shop.example.com", "GET", "/api/orders", new Dictionary<string, string> { ["Poppy-Session"] = "jwt" });
        Assert.False(who.Active);
        Assert.Equal(Domain + "/api/v1/poppy/sessions/verify", _server.Only.Url);
        Assert.Equal("Basic " + Convert.ToBase64String(Encoding.UTF8.GetBytes("shop-api:s3cr3t")), _server.Only.Header("Authorization"));
        // The URL of the personal agent's request is the company's own address, not LumoAuth's.
        Assert.Equal("https://shop.example.com/api/orders", _server.Only.Json().GetProperty("url").GetString());
    }

    [Fact]
    public async Task TheAgentClientAndItsHelpersFollowTheCustomDomain()
    {
        _server.On("/api/v1/oauth/token", request => Reply.Json(new { access_token = request.Form()["grant_type"] == "client_credentials" ? "agent-token" : "delegated-token", expires_in = 3600 }));
        _server.On("/api/v1/agents/ask", Reply.Json(new { allowed = true }));
        _server.On("/api/v1/jit/task", Reply.Json(new { task_id = "task_1" }));
        _server.On("/api/v1/jit/task/task_1/complete", Reply.Json(new { ok = true }));
        using var agent = new LumoAgent(new LumoAgentOptions { CustomDomain = "auth.acme.com", ClientId = "agent-client", ClientSecret = "agent-secret", HttpClient = _server.Client });
        Assert.Null(agent.OrgId);
        Assert.Equal(Domain, agent.BaseUrl);
        Assert.Equal(Domain, agent.Client.CustomDomain);

        Assert.True(await agent.IsAllowedAsync("document:read"));
        await using (var jit = new JitContext(agent))
        {
            await jit.CreateTaskAsync();
        }
        var chain = new DelegationChain(agent, new LumoAuth.Models.ConsentApplication("app-client", "https://app.example.com/callback"));
        Assert.StartsWith(Domain + "/api/v1/oauth/authorize?", chain.ConsentUrl("s1", new[] { "documents:read" }));

        Assert.Equal(new[]
        {
            Domain + "/api/v1/oauth/token",
            Domain + "/api/v1/agents/ask",
            Domain + "/api/v1/jit/task",
            Domain + "/api/v1/jit/task/task_1/complete",
        }, _server.Requests.Select(r => r.Url));
        Assert.All(_server.Requests, r => Assert.DoesNotContain("/orgs/", r.Path));
    }

    // ── AAuth ─────────────────────────────────────────────────────────

    [Fact]
    public async Task AAuthSignsAndCallsTheCustomDomain()
    {
        var keypair = AAuthKeys.GenerateKeypair("agent-key");
        _server.On("/api/v1/aauth/agent/token", Reply.Json(new { auth_token = "auth.jwt", expires_in = 300, token_type = "auth+jwt" }));
        _server.On("/api/v1/.well-known/aauth-issuer", Reply.Json(new { issuer = Domain }));
        _server.On("/api/v1/aauth/jwks.json", Reply.Json(keypair.Jwks));
        using var client = new AAuthClient(new AAuthClientOptions
        {
            AgentIdentifier = "https://agent.example.com",
            PrivateKeyPem = keypair.PrivateKeyPem,
            CustomDomain = "auth.acme.com",
            BaseUrl = "https://ignored.example",
            Kid = "agent-key",
            HttpClient = _server.Client,
        });
        Assert.Null(client.OrgId);
        Assert.Equal(Domain, client.BaseUrl);
        Assert.Equal(Domain + "/api/v1/aauth/agent/auth?request_token=rt", client.ConsentUrl("rt"));

        await client.RequestAuthTokenAsync("resource.jwt", "read", "agent.jwt");
        var request = _server.Only;
        Assert.Equal(Domain + "/api/v1/aauth/agent/token", request.Url);
        // The signature covers the custom domain's authority and the prefix-less path.
        var claims = new AAuthClaims { Confirmation = keypair.Jwk };
        claims.VerifyProofOfPossession(new IncomingRequest("POST", new Uri(Domain + "/api/v1/aauth/agent/token"), request.Headers, Encoding.UTF8.GetBytes(request.Body)));
        Assert.ThrowsAny<LumoAuthException>(() => claims.VerifyProofOfPossession(
            new IncomingRequest("POST", new Uri("https://app.lumoauth.dev/orgs/acme-corp/api/v1/aauth/agent/token"), request.Headers, Encoding.UTF8.GetBytes(request.Body))));

        await client.DiscoverIssuerAsync();
        Assert.Equal(Domain + "/api/v1/.well-known/aauth-issuer", _server.Last.Url);
        await client.JwksAsync();
        Assert.Equal(Domain + "/api/v1/aauth/jwks.json", _server.Last.Url);
    }

    private const string PlatformIssuer = "https://app.lumoauth.dev/orgs/acme-corp/api/v1";

    private static string AuthToken(string issuer, string resource, Keypair issuerKey, Keypair agentKey)
    {
        var header = new Dictionary<string, object?> { ["alg"] = "EdDSA", ["typ"] = "auth+jwt", ["kid"] = "issuer-1" };
        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var claims = new Dictionary<string, object?>
        {
            ["iss"] = issuer, ["aud"] = resource, ["exp"] = now + 300, ["iat"] = now, ["jti"] = "jti-1",
            ["sub"] = "user:ada", ["agent"] = "https://agent.example.com", ["scope"] = "read",
            ["cnf"] = new Dictionary<string, object?> { ["jwk"] = agentKey.Jwk },
        };
        var signingInput = Base64Url.Encode(Json.Encode(header)) + "." + Base64Url.Encode(Json.Encode(claims));
        using var key = AAuthPrivateKey.FromPem(issuerKey.PrivateKeyPem);
        return signingInput + "." + Base64Url.Encode(key.Sign(Encoding.ASCII.GetBytes(signingInput)));
    }

    [SkippableFact]
    public async Task ContractAAuthIssuerKeepsThePlatformFormOnACustomDomain()
    {
        Skip.IfNot(HasContract, "sdk-contract not found (set LUMO_SDK_CONTRACT)");
        const string Resource = "https://api.example.com";
        var vector = Vector();
        var aauth = vector.GetProperty("aauth");
        var platformBase = vector.GetProperty("platform").GetProperty("base_url").GetString()!;
        var orgId = vector.GetProperty("platform").GetProperty("org_id").GetString()!;
        var domain = vector.GetProperty("custom_domain").GetProperty("custom_domain").GetString()!;
        var document = aauth.GetProperty("issuer_metadata_document_on_the_custom_domain");
        var metadataUrl = aauth.GetProperty("issuer_metadata_url");
        var issuerKey = AAuthKeys.GenerateKeypair("issuer-1");
        var agentKey = AAuthKeys.GenerateKeypair("agent-1");
        // The fake server answers by path: the document on the custom domain, the keys where the document says.
        _server.On(new Uri(metadataUrl.GetProperty("custom_domain").GetString()!).AbsolutePath, Reply.Json(200, document.GetRawText()));
        _server.On(new Uri(document.GetProperty("jwks_uri").GetString()!).AbsolutePath, Reply.Json(issuerKey.Jwks));

        // On the platform host the issuer comes from the configuration, and nothing is fetched.
        using var platform = new AAuthClient(new AAuthClientOptions { BaseUrl = platformBase, OrgId = orgId, AgentIdentifier = "https://agent.example.com", PrivateKeyPem = agentKey.PrivateKeyPem, HttpClient = _server.Client });
        Assert.Equal(aauth.GetProperty("expected_issuer").GetProperty("platform").GetString(), platform.Issuer);
        Assert.Equal(aauth.GetProperty("expected_issuer").GetProperty("platform").GetString(), await platform.GetIssuerAsync());
        Assert.Empty(_server.Requests);
        _server.On(new Uri(metadataUrl.GetProperty("platform").GetString()!).AbsolutePath, Reply.Json(200, document.GetRawText()));
        await platform.DiscoverIssuerAsync();
        Assert.Equal(metadataUrl.GetProperty("platform").GetString(), _server.Only.Url);

        // On a custom domain the issuer is read from the document of the domain, once. A base URL
        // and an org ID next to the custom domain are not used for it.
        _server.Reset();
        using var custom = new AAuthClient(new AAuthClientOptions { CustomDomain = domain, BaseUrl = "https://eu.app.lumoauth.dev", OrgId = "other-org", AgentIdentifier = "https://agent.example.com", PrivateKeyPem = agentKey.PrivateKeyPem, HttpClient = _server.Client });
        Assert.Throws<LumoAuthConfigException>(() => custom.Issuer);
        Assert.Empty(_server.Requests);
        var expected = aauth.GetProperty("expected_issuer").GetProperty("custom_domain").GetString();
        // This is also the audience that the agent addresses in its agent token.
        Assert.Equal(expected, await custom.GetIssuerAsync());
        Assert.Equal(metadataUrl.GetProperty("custom_domain").GetString(), _server.Only.Url);
        Assert.Equal(expected, await custom.GetIssuerAsync());
        Assert.Equal(expected, custom.Issuer);
        Assert.Single(_server.Requests);
        Assert.NotEqual(domain, expected);

        // A resource server without an agent key reads the same value.
        _server.Reset();
        Assert.Equal(expected, await AAuthVerifier.DiscoverIssuerAsync(domain, _server.Client));
        Assert.Equal(metadataUrl.GetProperty("custom_domain").GetString(), _server.Only.Url);

        // A token that names the platform form verifies, with the keys from the issuer.
        _server.Reset();
        var options = new VerifyOptions(await custom.GetIssuerAsync(), Resource) { HttpClient = _server.Client };
        var accepted = aauth.GetProperty("token_with_issuer_accepted_on_a_custom_domain").GetString()!;
        var verified = await AAuthVerifier.VerifyAuthTokenAsync(AuthToken(accepted, Resource, issuerKey, agentKey), options);
        Assert.Equal(accepted, verified.Issuer);
        Assert.Equal(document.GetProperty("jwks_uri").GetString(), _server.Only.Url);

        // A token that names the bare domain is refused, before any key is fetched.
        _server.Reset();
        var refused = aauth.GetProperty("token_with_issuer_refused_on_a_custom_domain").GetString()!;
        var e = await Assert.ThrowsAsync<LumoAuthValidationException>(() => AAuthVerifier.VerifyAuthTokenAsync(AuthToken(refused, Resource, issuerKey, agentKey), options));
        Assert.Contains("untrusted issuer", e.Message);
        Assert.Empty(_server.Requests);

        // The cache works with the discovered issuer too.
        var cache = new JwksCache(await custom.GetIssuerAsync(), TimeSpan.FromMinutes(5), _server.Client);
        await AAuthVerifier.VerifyAuthTokenAsync(AuthToken(accepted, Resource, issuerKey, agentKey), await cache.VerifyOptionsAsync(Resource));
        Assert.Equal(document.GetProperty("jwks_uri").GetString(), _server.Only.Url);
    }

    [Fact]
    public async Task TheAAuthIssuerIsConfiguredOrDiscoveredAndNeverTheBareDomain()
    {
        const string Resource = "https://api.example.com";
        var issuerKey = AAuthKeys.GenerateKeypair("issuer-1");
        var agentKey = AAuthKeys.GenerateKeypair("agent-1");
        AAuthClient Client(Action<AAuthClientOptions>? configure = null)
        {
            var options = new AAuthClientOptions { CustomDomain = "auth.acme.com", AgentIdentifier = "https://agent.example.com", PrivateKeyPem = agentKey.PrivateKeyPem, HttpClient = _server.Client };
            configure?.Invoke(options);
            return new AAuthClient(options);
        }

        // An issuer in the options is used as it is, and nothing is fetched.
        using (var configured = Client(o => o.Issuer = " " + PlatformIssuer + " "))
        {
            Assert.Equal(PlatformIssuer, configured.Issuer);
            Assert.Equal(PlatformIssuer, await configured.GetIssuerAsync());
            Assert.Empty(_server.Requests);
        }

        // Otherwise the issuer comes from the document of the custom domain.
        _server.On("/api/v1/.well-known/aauth-issuer", Reply.Json(new { aauth_version = "1.0", issuer = PlatformIssuer, jwks_uri = PlatformIssuer + "/aauth/jwks.json" }));
        _server.On("/orgs/acme-corp/api/v1/aauth/jwks.json", Reply.Json(issuerKey.Jwks));
        using var client = Client();
        var e = Assert.Throws<LumoAuthConfigException>(() => client.Issuer);
        Assert.Contains("GetIssuerAsync", e.Message);
        Assert.Equal(PlatformIssuer, await client.GetIssuerAsync());
        Assert.Equal(Domain + "/api/v1/.well-known/aauth-issuer", _server.Only.Url);
        Assert.Equal(PlatformIssuer, client.Issuer);

        var options = new VerifyOptions(await client.GetIssuerAsync(), Resource) { HttpClient = _server.Client };
        Assert.Equal(PlatformIssuer, (await AAuthVerifier.VerifyAuthTokenAsync(AuthToken(PlatformIssuer, Resource, issuerKey, agentKey), options)).Issuer);
        Assert.Equal(PlatformIssuer + "/aauth/jwks.json", _server.Last.Url);
        await Assert.ThrowsAsync<LumoAuthValidationException>(() => AAuthVerifier.VerifyAuthTokenAsync(AuthToken(Domain, Resource, issuerKey, agentKey), options));

        // A bare-origin issuer gets no special treatment: its keys are at {issuer}/aauth/jwks.json, as for any issuer.
        _server.Reset();
        _server.On("/aauth/jwks.json", Reply.Json(issuerKey.Jwks));
        await AAuthVerifier.FetchIssuerJwksAsync(Domain, _server.Client);
        Assert.Equal(Domain + "/aauth/jwks.json", _server.Only.Url);

        // A document without a usable issuer is an error, never a guess.
        foreach (var document in new object[] { new { aauth_version = "1.0" }, new { issuer = "" }, new { issuer = "auth.acme.com" } })
        {
            _server.On("/api/v1/.well-known/aauth-issuer", Reply.Json(document));
            using var fresh = Client();
            await Assert.ThrowsAsync<LumoAuthValidationException>(async () => await fresh.GetIssuerAsync());
            Assert.Throws<LumoAuthConfigException>(() => fresh.Issuer);
        }
        await Assert.ThrowsAsync<LumoAuthConfigException>(() => AAuthVerifier.DiscoverIssuerAsync(" ", _server.Client));
        await Assert.ThrowsAsync<LumoAuthConfigException>(() => AAuthVerifier.DiscoverIssuerAsync("https://auth.acme.com/api/v1", _server.Client));
    }

    // ── the option ────────────────────────────────────────────────────

    [Fact]
    public async Task TheCustomDomainWinsOverTheBaseUrlAndAnOrgIdIsNeverInAPath()
    {
        _server.On("/api/v1/abac/check", Reply.Json(new { allowed = true }));
        _server.On("/api/v1/authz/check", Reply.Json(new { allowed = true }));
        var lumo = OnDomain(o => { o.BaseUrl = "https://eu.app.lumoauth.dev"; o.OrgId = "acme-corp"; });
        Assert.Equal(Domain, lumo.BaseUrl);
        Assert.Equal("acme-corp", lumo.OrgId);
        Assert.Equal(Domain, lumo.Issuer);
        Assert.Equal("/api/v1/admin/users", lumo.OrgPath("/admin/users"));
        await lumo.Abac.CheckAsync("document", "read");
        Assert.Equal(Domain + "/api/v1/abac/check", _server.Last.Url);
        await lumo.Permissions.CheckAsync("document.edit");
        Assert.Equal(Domain + "/api/v1/authz/check", _server.Last.Url);

        // WithAccessToken and Clone keep the option.
        using var asUser = lumo.WithAccessToken("user-token");
        Assert.Equal(Domain, asUser.CustomDomain);
        Assert.Equal(Domain, asUser.BaseUrl);
        await asUser.Abac.CheckAsync("document", "read");
        Assert.Equal(Domain + "/api/v1/abac/check", _server.Last.Url);
        Assert.Equal("Bearer user-token", _server.Last.Header("Authorization"));
        Assert.Equal("Auth.Acme.com", new LumoAuthOptions { CustomDomain = "Auth.Acme.com" }.Clone().CustomDomain);
    }

    [Fact]
    public async Task TheEscapeHatchStripsOnlyTheSegmentOfTheClientsOwnOrganization()
    {
        async Task<string> Sent(LumoAuthClient lumo, string path)
        {
            _server.Reset();
            using var response = await lumo.RequestRawAsync("GET", path);
            return _server.Only.Url + (_server.Only.Query.Length > 0 ? "?" + _server.Only.Query : "");
        }

        var withOrg = OnDomain(o => o.OrgId = "acme-corp");
        Assert.Equal(Domain + "/api/v1/admin/users?page=2", await Sent(withOrg, withOrg.OrgPath("/admin/users?page=2")));
        Assert.Equal(Domain + "/api/v1/admin/users?page=2", await Sent(withOrg, "/orgs/acme-corp/api/v1/admin/users?page=2"));
        Assert.Equal(Domain + "/login", await Sent(withOrg, "/orgs/acme-corp/login"));
        Assert.Equal(Domain + "/api/v1/authz/check", await Sent(withOrg, "/api/v1/authz/check"));
        // Another organization's segment, or a longer slug that starts the same, is sent as given.
        Assert.Equal(Domain + "/orgs/other/api/v1/admin/users", await Sent(withOrg, "/orgs/other/api/v1/admin/users"));
        Assert.Equal(Domain + "/orgs/acme-corp-eu/api/v1/admin/users", await Sent(withOrg, "/orgs/acme-corp-eu/api/v1/admin/users"));
        // An absolute URL of the custom domain is used as it is, and one of another server is refused.
        Assert.Equal(Domain + "/orgs/other/x", await Sent(withOrg, Domain + "/orgs/other/x"));
        await Assert.ThrowsAsync<LumoAuthValidationException>(() => Sent(withOrg, "https://elsewhere.example/orgs/acme-corp/x"));

        // Without an org ID the SDK does not guess: the path is sent as given.
        var withoutOrg = OnDomain();
        Assert.Equal(Domain + "/orgs/acme-corp/api/v1/admin/users", await Sent(withoutOrg, "/orgs/acme-corp/api/v1/admin/users"));
        Assert.Equal(Domain + "/api/v1/admin/users", await Sent(withoutOrg, withoutOrg.OrgPath("/admin/users")));

        // On the platform host nothing is stripped.
        using var platform = new LumoAuthClient(new LumoAuthOptions { BaseUrl = Url, OrgId = "acme-corp", ApiKey = "k", HttpClient = _server.Client });
        Assert.Equal(Url + "/orgs/acme-corp/api/v1/admin/users", await Sent(platform, platform.OrgPath("/admin/users")));
    }

    [Fact]
    public void TheEnvironmentVariableIsReadWhereTheBaseUrlIs()
    {
        var keypair = AAuthKeys.GenerateKeypair();
        Environment.SetEnvironmentVariable("LUMOAUTH_CUSTOM_DOMAIN", "Auth.Acme.com");
        try
        {
            // The environment's custom domain wins over a base URL, also one that is set in code.
            using var lumo = new LumoAuthClient(new LumoAuthOptions { BaseUrl = "https://eu.app.lumoauth.dev", ApiKey = "k" });
            Assert.Equal(Domain, lumo.CustomDomain);
            Assert.Equal(Domain, lumo.BaseUrl);
            using var agent = new LumoAgent(new LumoAgentOptions { ClientId = "c", ClientSecret = "s" });
            Assert.Equal(Domain, agent.BaseUrl);
            using var aauth = new AAuthClient(new AAuthClientOptions { AgentIdentifier = "https://agent.example.com", PrivateKeyPem = keypair.PrivateKeyPem });
            Assert.Equal(Domain, aauth.BaseUrl);
            // The option wins over the variable.
            using var other = new LumoAuthClient(new LumoAuthOptions { CustomDomain = "login.acme.com", ApiKey = "k" });
            Assert.Equal("https://login.acme.com", other.BaseUrl);

            Environment.SetEnvironmentVariable("LUMOAUTH_CUSTOM_DOMAIN", "https://auth.acme.com/api/v1");
            Assert.Throws<LumoAuthConfigException>(() => new LumoAuthClient(new LumoAuthOptions { ApiKey = "k" }));
        }
        finally
        {
            Environment.SetEnvironmentVariable("LUMOAUTH_CUSTOM_DOMAIN", null);
        }
    }

    [Fact]
    public void WithoutACustomDomainNothingChanges()
    {
        using var lumo = new LumoAuthClient(new LumoAuthOptions { BaseUrl = "https://app.lumoauth.dev/", OrgId = "acme-corp", ApiKey = "k" });
        Assert.Null(lumo.CustomDomain);
        Assert.Equal("https://app.lumoauth.dev", lumo.BaseUrl);
        Assert.Equal("https://app.lumoauth.dev/orgs/acme-corp/api/v1", lumo.Issuer);
        Assert.Equal("/orgs/acme-corp/api/v1/oauth/token", lumo.Transport.Resolve(Routes.OAuthToken).Path);
        Assert.Equal("/api/v1/authz/check", lumo.Transport.Resolve(Routes.PermissionsCheck).Path);
        Assert.Equal("/orgs/acme-corp/api/v1/admin/users", lumo.OrgPath("/admin/users"));
        // The org ID is still required there.
        using var noOrg = new LumoAuthClient(new LumoAuthOptions { ApiKey = "k" });
        Assert.Throws<LumoAuthConfigException>(() => noOrg.Transport.Resolve(Routes.OAuthToken));
        Assert.Throws<LumoAuthConfigException>(() => noOrg.OrgPath("/x"));
        Assert.Throws<LumoAuthConfigException>(() => noOrg.Issuer);
    }
}

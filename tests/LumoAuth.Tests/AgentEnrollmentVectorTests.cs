using System.Text.Json;
using System.Text.Json.Nodes;
using LumoAuth.AAuth;
using LumoAuth.Errors;
using LumoAuth.Models;
using LumoAuth.Resources;
using LumoAuth.Tests.Support;
using Xunit;
using static LumoAuth.Tests.Support.FakeServer;

namespace LumoAuth.Tests;

/// <summary>
/// <c>vectors/agent-enrollment.json</c>: the two requests, the polling, the files on disk, and how an agent client
/// finds a stored enrollment.
/// </summary>
public sealed class AgentEnrollmentVectorTests : IDisposable
{
    private const string StartPath = "/orgs/acme/api/v1/agents/enrollments";
    private const string PollPath = "/orgs/acme/api/v1/agents/enrollments/token";
    private const string TokenPath = "/orgs/acme/api/v1/oauth/token";
    private const string Secret = "ENROLLMENT_CODE_SECRET";

    private readonly string _home = Path.Combine(Path.GetTempPath(), "lumoauth-enroll-" + Guid.NewGuid().ToString("N"));
    private readonly FakeServer _server = new();

    public void Dispose()
    {
        if (Directory.Exists(_home))
        {
            Directory.Delete(_home, recursive: true);
        }
    }

    private static JsonElement Vector() => ContractFiles.Load("vectors/agent-enrollment.json");

    private static Jwk VectorKey(JsonElement vector)
    {
        var jwk = vector.GetProperty("start_request").GetProperty("public_jwk");
        return new Jwk { Kty = jwk.GetProperty("kty").GetString(), Crv = jwk.GetProperty("crv").GetString(), X = jwk.GetProperty("x").GetString(), Y = jwk.GetProperty("y").GetString() };
    }

    private static StartEnrollmentRequest VectorStart(JsonElement vector) => new()
    {
        Name = "invoice-bot on build-7",
        HostLabel = "build-7",
        PublicJwk = VectorKey(vector),
        Capabilities = new EnrollmentCapability[]
        {
            "invoices:read",
            new("invoices:send") { Risk = "external", Label = "Send invoices by email", Checked = false },
        },
    };

    /// <summary>The start answer of the vector, with the fingerprint of the key that the request carries.</summary>
    private void PlayStart(JsonElement vector)
    {
        _server.On(StartPath, request =>
        {
            var kid = request.Json().GetProperty("jwks").GetProperty("keys")[0].GetProperty("kid").GetString()!;
            var answer = JsonNode.Parse(vector.GetProperty("start_request").GetProperty("answer").GetRawText())!.AsObject();
            answer["key_fingerprint"] = AgentsResource.KeyFingerprint(kid);
            return Reply.Json(201, answer.ToJsonString());
        });
    }

    /// <summary>The approved answer of the vector, with the key ID of the key that the start request carried.</summary>
    private string Approved(JsonElement vector)
    {
        var body = vector.GetProperty("poll_cases").EnumerateArray()
            .First(c => c.TryGetProperty("status", out var s) && s.GetInt32() == 200 && c.GetProperty("body").GetProperty("agent_id").GetString() != "")
            .GetProperty("body");
        var answer = JsonNode.Parse(body.GetRawText())!.AsObject();
        var start = _server.Requests.First(r => r.Path == StartPath);
        answer["key_id"] = start.Json().GetProperty("jwks").GetProperty("keys")[0].GetProperty("kid").GetString();
        return answer.ToJsonString();
    }

    private EnrollOptions Options(Action<EnrollOptions>? configure = null)
    {
        var options = new EnrollOptions
        {
            BaseUrl = FakeServer.Url,
            OrgId = "acme",
            Home = _home,
            Capabilities = new EnrollmentCapability[] { "invoices:read" },
            HttpClient = _server.Client,
            TimeProvider = new ManualTimeProvider(),
            OnCode = _ => { },
        };
        configure?.Invoke(options);
        return options;
    }

    private string JsonFile => Path.Combine(_home, "agents", "lumo.test", "acme", "default.json");

    private string KeyFile => Path.Combine(_home, "agents", "lumo.test", "acme", "default.key.pem");

    private async Task<LumoAgent> EnrollOnceAsync(Action<EnrollOptions>? configure = null)
    {
        var vector = Vector();
        PlayStart(vector);
        _server.On(PollPath, _ => Reply.Json(200, Approved(vector)));
        return await LumoAgent.EnrollAsync(Options(configure));
    }

    // ── The two requests ──────────────────────────────────────────────

    [SkippableFact]
    public async Task TheStartRequestHasTheBodyOfTheVectorAndNoCredential()
    {
        Skip.IfNot(ContractFiles.Dir() is not null, "sdk-contract not found");
        var vector = Vector();
        var start = vector.GetProperty("start_request");
        _server.On(StartPath, Reply.Json(201, start.GetProperty("answer").GetRawText()));
        // A client with an API key and a default Authorization header: neither may reach an enrollment request.
        var lumo = _server.NewClient(configure: o => o.DefaultHeaders["Authorization"] = "Bearer leftover");

        var key = VectorKey(vector);
        Assert.Equal(start.GetProperty("thumbprint").GetString(), key.Thumbprint());
        Assert.Equal(start.GetProperty("fingerprint").GetString(), AgentsResource.KeyFingerprint(key.Thumbprint()));

        var answer = await lumo.Agents.StartEnrollmentAsync(VectorStart(vector));

        var sent = _server.Only;
        Assert.Equal("POST", sent.Method);
        Assert.True(JsonNode.DeepEquals(JsonNode.Parse(start.GetProperty("body").GetRawText()), JsonNode.Parse(sent.Body)), sent.Body);
        Assert.Null(sent.Header("Authorization"));
        Assert.Null(sent.Header("X-API-Key"));
        Assert.Null(sent.Header("DPoP"));
        Assert.DoesNotContain("\"d\"", sent.Body);

        var shown = start.GetProperty("shown");
        Assert.Equal(shown.GetProperty("user_code").GetString(), answer.Prompt.UserCode);
        Assert.Equal(shown.GetProperty("verification_uri").GetString(), answer.Prompt.VerificationUri);
        Assert.Equal(shown.GetProperty("verification_uri_complete").GetString(), answer.Prompt.VerificationUriComplete);
        Assert.Equal(shown.GetProperty("key_fingerprint").GetString(), answer.Prompt.KeyFingerprint);
        Assert.Equal(shown.GetProperty("expires_in").GetInt32(), answer.Prompt.ExpiresIn);
        Assert.Equal(1, answer.PreTicked);
        Assert.Equal(5, answer.Interval);
        // The code of the flow is in no printed form.
        Assert.DoesNotContain(Secret, answer.ToString());
        Assert.DoesNotContain(Secret, answer.Prompt.ToString());
    }

    [SkippableFact]
    public async Task AnAnswerWithAnotherFingerprintStopsTheEnrollment()
    {
        Skip.IfNot(ContractFiles.Dir() is not null, "sdk-contract not found");
        var vector = Vector();
        var answer = JsonNode.Parse(vector.GetProperty("start_request").GetProperty("answer").GetRawText())!.AsObject();
        answer["key_fingerprint"] = vector.GetProperty("fingerprint_mismatch").GetProperty("answer_key_fingerprint").GetString();
        _server.On(StartPath, Reply.Json(201, answer.ToJsonString()));
        _server.On(PollPath, Reply.Json(200, "{}"));

        var error = await Assert.ThrowsAsync<LumoAuthValidationException>(() => LumoAgent.EnrollAsync(Options()));

        Assert.DoesNotContain(Secret, error.ToString());
        Assert.DoesNotContain(_server.Requests, r => r.Path == PollPath);
        Assert.False(Directory.Exists(Path.Combine(_home, "agents")));
    }

    [Fact]
    public async Task ACapabilityListIsCheckedBeforeAnyRequest()
    {
        var lists = new[]
        {
            Array.Empty<EnrollmentCapability>(),
            Enumerable.Range(0, 201).Select(i => new EnrollmentCapability("files:read" + i)).ToArray(),
            new EnrollmentCapability[] { "invoices:read", "invoices:read" },
            new EnrollmentCapability[] { "invoices.read" },
            new EnrollmentCapability[] { "" },
        };
        foreach (var list in lists)
        {
            await Assert.ThrowsAsync<LumoAuthValidationException>(() => LumoAgent.EnrollAsync(Options(o => o.Capabilities = list)));
        }
        // A scope with a dot and a colon is allowed: the server refuses only the dot form of the separator.
        StartEnrollmentRequest.ValidateCapabilities(new EnrollmentCapability[] { "files:read.all" });
        Assert.Empty(_server.Requests);
    }

    [Fact]
    public void AStartRequestCutsLongNamesAndRefusesAnotherHost()
    {
        var key = LumoAuth.Jose.JwtSigningKey.Generate("ES256").PublicJwk;
        var body = new StartEnrollmentRequest { Name = new string('n', 150), HostLabel = new string('h', 150), PublicJwk = key, Capabilities = new EnrollmentCapability[] { "a:b" } }.ToBody();
        Assert.Equal(100, ((string)body["name"]!).Length);
        Assert.Equal(100, ((string)body["host_label"]!).Length);
        Assert.Equal("other", body["host"]);
        Assert.Equal(false, body["delegation"]);
        Assert.Throws<LumoAuthValidationException>(() => new StartEnrollmentRequest { Name = "x", Host = "laptop", PublicJwk = key, Capabilities = new EnrollmentCapability[] { "a:b" } }.ToBody());
        Assert.Throws<LumoAuthValidationException>(() => new StartEnrollmentRequest { Name = "x", PublicJwk = new Jwk { Kty = "OKP", Crv = "Ed25519", X = "AAAA" }, Capabilities = new EnrollmentCapability[] { "a:b" } }.ToBody());
    }

    // ── Polling ───────────────────────────────────────────────────────

    [SkippableFact]
    public async Task OnePollReadsEachAnswerOfTheVector()
    {
        Skip.IfNot(ContractFiles.Dir() is not null, "sdk-contract not found");
        var ran = 0;
        foreach (var testCase in Vector().GetProperty("poll_cases").EnumerateArray())
        {
            var server = new FakeServer();
            var action = testCase.GetProperty("action").GetString()!;
            var transportError = testCase.TryGetProperty("transport_error", out var broken) && broken.GetBoolean();
            if (transportError)
            {
                server.On(PollPath, _ => throw new HttpRequestException("connection refused"));
            }
            else
            {
                server.On(PollPath, Reply.Json(testCase.GetProperty("status").GetInt32(), testCase.GetProperty("body").GetRawText()));
            }
            var lumo = server.NewClient();
            var poll = () => lumo.Agents.PollEnrollmentAsync(Secret);
            Exception? error = null;
            if (transportError)
            {
                // One poll reports the transport error. The enroll call polls again (see the flow test).
                error = await Assert.ThrowsAsync<LumoAuthNetworkException>(poll);
            }
            else if (action.StartsWith("wait", StringComparison.Ordinal))
            {
                var result = await poll();
                Assert.False(result.IsComplete);
                Assert.Equal(EnrollmentPoll.StatusPending, result.Status);
            }
            else if (action.StartsWith("interval += 5", StringComparison.Ordinal))
            {
                Assert.Equal(EnrollmentPoll.StatusSlowDown, (await poll()).Status);
            }
            else if (action.StartsWith("store", StringComparison.Ordinal))
            {
                var result = await poll();
                Assert.True(result.IsComplete);
                Assert.Equal("agt_0123456789abcdef", result.Result!.AgentId);
                Assert.Equal("https://app.lumoauth.dev/orgs/acme/api/v1", result.Result.Issuer);
                Assert.Equal(new[] { "invoices:read" }, result.Result.Capabilities);
            }
            else
            {
                var type = action switch
                {
                    var a when a.Contains("LumoAuthApprovalDeniedError", StringComparison.Ordinal) => typeof(LumoAuthApprovalDeniedException),
                    var a when a.Contains("LumoAuthApprovalTimeoutError", StringComparison.Ordinal) => typeof(LumoAuthApprovalTimeoutException),
                    var a when a.Contains("LumoAuthRateLimitError", StringComparison.Ordinal) => typeof(LumoAuthRateLimitException),
                    var a when a.Contains("LumoAuthValidationError", StringComparison.Ordinal) => typeof(LumoAuthValidationException),
                    var a when a.Contains("LumoAuthApiError", StringComparison.Ordinal) => typeof(LumoAuthApiException),
                    _ => throw new InvalidOperationException("unknown action in the vector: " + action),
                };
                error = await Assert.ThrowsAnyAsync<LumoAuthException>(poll);
                Assert.True(type.IsInstanceOfType(error), $"{action}: got {error.GetType().Name}");
            }
            if (error is not null)
            {
                Assert.DoesNotContain(Secret, error.ToString());
            }
            var sent = server.Requests[0];
            Assert.Equal("{\"enrollment_code\":\"" + Secret + "\"}", sent.Body);
            Assert.Null(sent.Header("Authorization"));
            Assert.Null(sent.Header("X-API-Key"));
            ran++;
        }
        Assert.True(ran >= 9);
    }

    [SkippableFact]
    public async Task EnrollPollsAtTheIntervalStoresTheIdentityAndReturnsAReadyAgent()
    {
        Skip.IfNot(ContractFiles.Dir() is not null, "sdk-contract not found");
        var vector = Vector();
        PlayStart(vector);
        var polls = 0;
        _server.On(PollPath, _ => ++polls switch
        {
            1 => Reply.Json(400, new { error = "authorization_pending" }),
            2 => Reply.Json(400, new { error = "slow_down" }),
            3 => throw new HttpRequestException("connection refused"),
            _ => Reply.Json(200, Approved(vector)),
        });
        var clock = new ManualTimeProvider(new DateTimeOffset(2026, 12, 24, 10, 0, 0, TimeSpan.Zero));
        EnrollmentPrompt? shown = null;

        using var agent = await LumoAgent.EnrollAsync(Options(o =>
        {
            o.TimeProvider = clock;
            o.OnCode = prompt => shown = prompt;
            o.Name = "invoice-bot on build-7";
        }));

        // 5 s, 5 s, then 10 s after slow_down, and 10 s again after the request that did not arrive.
        Assert.Equal(new[] { 5, 5, 10, 10 }, clock.Delays.Select(d => (int)d.TotalSeconds));
        Assert.Equal(4, polls);
        Assert.NotNull(shown);
        Assert.Equal("BCDF-GHJK", shown!.UserCode);
        Assert.Equal("https://app.lumoauth.dev/orgs/acme/portal/agents/enroll?code=BCDF-GHJK", shown.VerificationUriComplete);
        Assert.DoesNotContain(Secret, shown.ToString());

        // The files: the key first, then the JSON file, with the members of the vector and no secret.
        Assert.True(File.Exists(KeyFile));
        Assert.True(File.Exists(JsonFile));
        var pem = File.ReadAllText(KeyFile);
        Assert.StartsWith("-----BEGIN PRIVATE KEY-----", pem);
        var json = File.ReadAllText(JsonFile);
        using var stored = JsonDocument.Parse(json);
        var expected = vector.GetProperty("stored_enrollment").EnumerateObject().Select(p => p.Name).OrderBy(n => n, StringComparer.Ordinal).ToArray();
        Assert.Equal(expected, stored.RootElement.EnumerateObject().Select(p => p.Name).OrderBy(n => n, StringComparer.Ordinal).ToArray());
        Assert.Equal(1, stored.RootElement.GetProperty("version").GetInt32());
        Assert.Equal(FakeServer.Url, stored.RootElement.GetProperty("base_url").GetString());
        Assert.Equal("acme", stored.RootElement.GetProperty("org_id").GetString());
        Assert.Equal(JsonValueKind.Null, stored.RootElement.GetProperty("custom_domain").ValueKind);
        Assert.Equal("default.key.pem", stored.RootElement.GetProperty("key_file").GetString());
        Assert.Equal("ES256", stored.RootElement.GetProperty("key_alg").GetString());
        Assert.Equal("2026-12-24T10:00:30Z", stored.RootElement.GetProperty("enrolled_at").GetString());
        Assert.DoesNotContain(Secret, json);
        Assert.DoesNotContain("PRIVATE", json);
        Assert.Empty(Directory.GetFiles(Path.GetDirectoryName(JsonFile)!, "*.tmp"));
        if (!OperatingSystem.IsWindows())
        {
            var file = UnixFileMode.UserRead | UnixFileMode.UserWrite;
            var directory = file | UnixFileMode.UserExecute;
            Assert.Equal(file, File.GetUnixFileMode(KeyFile));
            Assert.Equal(file, File.GetUnixFileMode(JsonFile));
            for (var path = Path.GetDirectoryName(JsonFile)!; path.Length >= _home.Length; path = Path.GetDirectoryName(path)!)
            {
                Assert.Equal(directory, File.GetUnixFileMode(path));
            }
        }

        // The agent signs in with an assertion of the stored key and a DPoP proof of a key in memory.
        var keyId = stored.RootElement.GetProperty("key_id").GetString();
        Assert.Equal("agt_0123456789abcdef", agent.ClientId);
        Assert.NotNull(agent.Enrollment);
        Assert.NotNull(agent.Dpop);
        _server.On(TokenPath, Reply.Json(new { access_token = "bound-token", token_type = "DPoP", expires_in = 3600 }));
        _server.On("/orgs/acme/api/v1/agents/ask", Reply.Json(new { allowed = true }));
        Assert.True(await agent.IsAllowedAsync("invoices:read"));
        var token = _server.Requests.Single(r => r.Path == TokenPath);
        var form = token.Form();
        Assert.Equal("client_credentials", form["grant_type"]);
        Assert.Equal("agt_0123456789abcdef", form["client_id"]);
        Assert.False(form.ContainsKey("client_secret"));
        var assertion = form["client_assertion"];
        Assert.Equal("ES256", Jwt.Header(assertion).GetProperty("alg").GetString());
        Assert.Equal(keyId, Jwt.Header(assertion).GetProperty("kid").GetString());
        var claims = Jwt.Claims(assertion);
        Assert.Equal("agt_0123456789abcdef", claims.GetProperty("iss").GetString());
        Assert.Equal("agt_0123456789abcdef", claims.GetProperty("sub").GetString());
        Assert.Equal("https://app.lumoauth.dev/orgs/acme/api/v1", claims.GetProperty("aud").GetString());
        var tokenProof = token.Header("DPoP");
        Assert.NotNull(tokenProof);
        Assert.NotEqual(keyId, LumoAuth.Internal.Json.Convert<Jwk>(Jwt.Header(tokenProof!).GetProperty("jwk"), "jwk")!.Thumbprint());
        Assert.Equal("DPoP bound-token", _server.Last.Header("Authorization"));
        Assert.NotNull(_server.Last.Header("DPoP"));
        // No request of the whole flow carried the private key.
        var d = pem.Replace("-----BEGIN PRIVATE KEY-----", "").Replace("-----END PRIVATE KEY-----", "").Replace("\n", "").Replace("\r", "");
        Assert.DoesNotContain(_server.Requests, r => r.Body.Contains(d[..40], StringComparison.Ordinal));
    }

    [SkippableFact]
    public async Task WithoutACallbackThreeLinesGoToTheOutput()
    {
        Skip.IfNot(ContractFiles.Dir() is not null, "sdk-contract not found");
        var output = new StringWriter();
        using var agent = await EnrollOnceAsync(o => { o.OnCode = null; o.Output = output; });
        var lines = output.ToString().Split('\n', StringSplitOptions.RemoveEmptyEntries).Select(l => l.TrimEnd('\r')).ToArray();
        Assert.Equal(3, lines.Length);
        Assert.Contains("https://app.lumoauth.dev/orgs/acme/portal/agents/enroll?code=BCDF-GHJK", lines[0]);
        Assert.Contains("BCDF-GHJK", lines[1]);
        Assert.Contains(agent.Enrollment!.KeyId[..4] + "-", lines[2]);
        Assert.Contains("only when the page shows the same fingerprint", lines[2]);
        Assert.DoesNotContain(Secret, output.ToString());
    }

    [SkippableTheory]
    [InlineData("access_denied", typeof(LumoAuthApprovalDeniedException))]
    [InlineData("expired_token", typeof(LumoAuthApprovalTimeoutException))]
    [InlineData("invalid_request", typeof(LumoAuthApiException))]
    public async Task ARefusedEnrollmentThrowsAndStoresNothing(string error, Type expected)
    {
        Skip.IfNot(ContractFiles.Dir() is not null, "sdk-contract not found");
        PlayStart(Vector());
        _server.On(PollPath, Reply.Json(400, new { error }));
        var thrown = await Assert.ThrowsAnyAsync<LumoAuthException>(() => LumoAgent.EnrollAsync(Options()));
        Assert.True(expected.IsInstanceOfType(thrown), thrown.GetType().Name);
        Assert.DoesNotContain(Secret, thrown.ToString());
        Assert.Single(_server.Requests, r => r.Path == PollPath);
        Assert.False(Directory.Exists(Path.Combine(_home, "agents")));
    }

    [SkippableFact]
    public async Task TheWaitEndsWhenTheCodeExpiredAndAnIncompleteAnswerStoresNothing()
    {
        Skip.IfNot(ContractFiles.Dir() is not null, "sdk-contract not found");
        var vector = Vector();
        PlayStart(vector);
        _server.On(PollPath, Reply.Json(400, new { error = "authorization_pending" }));
        var clock = new ManualTimeProvider();
        var timeout = await Assert.ThrowsAsync<LumoAuthApprovalTimeoutException>(() => LumoAgent.EnrollAsync(Options(o => o.TimeProvider = clock)));
        Assert.DoesNotContain(Secret, timeout.ToString());
        // expires_in 900 and interval 5: 180 polls, and no poll after the end.
        Assert.Equal(180, clock.Delays.Count);
        Assert.False(Directory.Exists(Path.Combine(_home, "agents")));

        _server.On(PollPath, Reply.Json(200, new { agent_id = "", issuer = "https://app.lumoauth.dev/orgs/acme/api/v1" }));
        await Assert.ThrowsAsync<LumoAuthValidationException>(() => LumoAgent.EnrollAsync(Options()));
        Assert.False(Directory.Exists(Path.Combine(_home, "agents")));
    }

    // ── The store ─────────────────────────────────────────────────────

    [SkippableFact]
    public void TheStorePathsAreThoseOfTheVector()
    {
        Skip.IfNot(ContractFiles.Dir() is not null, "sdk-contract not found");
        Skip.If(OperatingSystem.IsWindows(), "the vector uses POSIX paths");
        foreach (var testCase in Vector().GetProperty("store_paths").EnumerateArray())
        {
            string? Text(string name) => testCase.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;
            var paths = AgentEnrollmentStore.PathsFor(Text("base_url"), Text("org_id"), Text("custom_domain"), Text("profile"), Text("home"));
            Assert.Equal(Text("json"), paths.Json);
            Assert.Equal(Text("key"), paths.Key);
        }
    }

    [SkippableFact]
    public void AnInvalidProfileNameIsAConfigurationError()
    {
        Skip.IfNot(ContractFiles.Dir() is not null, "sdk-contract not found");
        foreach (var profile in Vector().GetProperty("invalid_profiles").EnumerateArray().Select(p => p.GetString()!).Append("name\n"))
        {
            Assert.Throws<LumoAuthConfigException>(() => AgentEnrollmentStore.ProfileName(profile));
            Assert.Throws<LumoAuthConfigException>(() => AgentEnrollmentStore.PathsFor("https://app.lumoauth.dev", "acme", null, profile, _home));
        }
        Assert.Equal("billing.eu-1", AgentEnrollmentStore.ProfileName("billing.eu-1"));
    }

    [Fact]
    public void TheHomeAndTheProfileComeFromTheEnvironment()
    {
        var before = (Environment.GetEnvironmentVariable("LUMOAUTH_HOME"), Environment.GetEnvironmentVariable("LUMOAUTH_AGENT_PROFILE"));
        try
        {
            Environment.SetEnvironmentVariable("LUMOAUTH_HOME", _home);
            Environment.SetEnvironmentVariable("LUMOAUTH_AGENT_PROFILE", "billing");
            var paths = AgentEnrollmentStore.PathsFor("https://app.lumoauth.dev", "acme");
            Assert.Equal(Path.Combine(_home, "agents", "app.lumoauth.dev", "acme", "billing.json"), paths.Json);
            Assert.Equal(Path.Combine(_home, "agents", "app.lumoauth.dev", "acme", "other.key.pem"), AgentEnrollmentStore.PathsFor("https://app.lumoauth.dev", "acme", profile: "other").Key);
            Environment.SetEnvironmentVariable("LUMOAUTH_HOME", null);
            Environment.SetEnvironmentVariable("LUMOAUTH_AGENT_PROFILE", null);
            Assert.Equal(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".lumoauth"), AgentEnrollmentStore.HomeDirectory());
            Assert.Equal("default", AgentEnrollmentStore.ProfileName());
        }
        finally
        {
            Environment.SetEnvironmentVariable("LUMOAUTH_HOME", before.Item1);
            Environment.SetEnvironmentVariable("LUMOAUTH_AGENT_PROFILE", before.Item2);
        }
    }

    [SkippableFact]
    public async Task EnrollNeverReplacesAStoredEnrollmentUnlessAsked()
    {
        Skip.IfNot(ContractFiles.Dir() is not null, "sdk-contract not found");
        using var first = await EnrollOnceAsync();
        var keyId = first.Enrollment!.KeyId;
        var pem = File.ReadAllText(KeyFile);
        _server.Reset();

        // A second call loads the stored enrollment and makes no request.
        using var second = await LumoAgent.EnrollAsync(Options());
        Assert.Empty(_server.Requests);
        Assert.Equal(keyId, second.Enrollment!.KeyId);
        Assert.Equal(pem, File.ReadAllText(KeyFile));

        // Replace = true runs the flow again and writes a new key.
        using var third = await EnrollOnceAsync(o => o.Replace = true);
        Assert.NotEqual(keyId, third.Enrollment!.KeyId);
        Assert.NotEqual(pem, File.ReadAllText(KeyFile));
        Assert.Empty(Directory.GetFiles(Path.GetDirectoryName(JsonFile)!, "*.tmp"));
    }

    // ── Loading ───────────────────────────────────────────────────────

    private LumoAgentOptions Load(Action<LumoAgentOptions>? configure = null)
    {
        var options = new LumoAgentOptions { BaseUrl = FakeServer.Url, OrgId = "acme", Home = _home, HttpClient = _server.Client };
        configure?.Invoke(options);
        return options;
    }

    [SkippableFact]
    public async Task AnAgentWithoutACredentialLoadsTheStoredEnrollmentAndMakesNoRequest()
    {
        Skip.IfNot(ContractFiles.Dir() is not null, "sdk-contract not found");
        (await EnrollOnceAsync()).Dispose();
        _server.Reset();

        using var agent = new LumoAgent(Load());
        Assert.Empty(_server.Requests);
        Assert.Equal("agt_0123456789abcdef", agent.ClientId);
        Assert.Equal("", agent.ClientSecret);
        Assert.NotNull(agent.ClientAssertionSigner);
        Assert.NotNull(agent.Dpop);
        Assert.Equal("https://app.lumoauth.dev/orgs/acme/api/v1", Jwt.Claims(agent.CreateClientAssertion()).GetProperty("aud").GetString());

        // The same client ID is accepted, and another one is a configuration error.
        new LumoAgent(Load(o => o.ClientId = "agt_0123456789abcdef")).Dispose();
        var other = Assert.Throws<LumoAuthConfigException>(() => new LumoAgent(Load(o => o.ClientId = "agt_another")));
        Assert.Contains(JsonFile, other.Message);

        // Without an organization, the one stored enrollment of the profile is used with its own address.
        using var found = new LumoAgent(new LumoAgentOptions { Home = _home, HttpClient = _server.Client });
        Assert.Equal("acme", found.OrgId);
        Assert.Equal(FakeServer.Url, found.BaseUrl);
        Assert.Equal("agt_0123456789abcdef", found.ClientId);

        // A second organization with the same profile: the client asks which one.
        var copy = Path.Combine(_home, "agents", "lumo.test", "globex");
        Directory.CreateDirectory(copy);
        File.Copy(JsonFile, Path.Combine(copy, "default.json"));
        File.Copy(KeyFile, Path.Combine(copy, "default.key.pem"));
        var several = Assert.Throws<LumoAuthConfigException>(() => new LumoAgent(new LumoAgentOptions { Home = _home, HttpClient = _server.Client }));
        Assert.Contains(JsonFile, several.Message);
        Assert.Contains(Path.Combine(copy, "default.json"), several.Message);
        Assert.Contains("LUMOAUTH_ORG_ID", several.Message);
        Assert.Empty(_server.Requests);
    }

    [SkippableFact]
    public async Task AKeyFileThatOthersCanReadIsRefused()
    {
        Skip.IfNot(ContractFiles.Dir() is not null, "sdk-contract not found");
        if (OperatingSystem.IsWindows())
        {
            return; // POSIX file modes
        }
        (await EnrollOnceAsync()).Dispose();
        var pem = File.ReadAllText(KeyFile);
        foreach (var mode in new[] { UnixFileMode.GroupRead | UnixFileMode.OtherRead, UnixFileMode.GroupRead, UnixFileMode.OtherWrite })
        {
            File.SetUnixFileMode(KeyFile, UnixFileMode.UserRead | UnixFileMode.UserWrite | mode);
            var error = Assert.Throws<LumoAuthConfigException>(() => new LumoAgent(Load()));
            Assert.Contains(KeyFile, error.Message);
            Assert.Contains("chmod 600", error.Message);
            Assert.DoesNotContain(pem.Split('\n')[1], error.ToString());
        }
        File.SetUnixFileMode(KeyFile, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        new LumoAgent(Load()).Dispose();
    }

    [Fact]
    public void TheOwnerOfAFileIsReadOnAPosixSystem()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }
        Directory.CreateDirectory(_home);
        var mine = Path.Combine(_home, "mine");
        File.WriteAllText(mine, "x");
        var self = AgentEnrollmentStore.FileOwner.Current();
        Assert.NotNull(self);
        Assert.Equal(self, AgentEnrollmentStore.FileOwner.Of(mine));
        // A file of the system belongs to another user, unless the tests run as that user.
        if (self != 0 && File.Exists("/etc/passwd"))
        {
            Assert.Equal(0u, AgentEnrollmentStore.FileOwner.Of("/etc/passwd"));
        }
        Assert.Null(AgentEnrollmentStore.FileOwner.Of(Path.Combine(_home, "absent")));
    }

    [SkippableFact]
    public async Task ABrokenStoredEnrollmentIsAConfigurationErrorAndNeverAnotherCredential()
    {
        Skip.IfNot(ContractFiles.Dir() is not null, "sdk-contract not found");
        (await EnrollOnceAsync()).Dispose();
        var json = File.ReadAllText(JsonFile);
        var pem = File.ReadAllText(KeyFile);
        void Rewrite(Action<JsonObject> change)
        {
            var node = JsonNode.Parse(json)!.AsObject();
            change(node);
            File.WriteAllText(JsonFile, node.ToJsonString());
        }
        LumoAuthConfigException Refused() => Assert.Throws<LumoAuthConfigException>(() => new LumoAgent(Load()));

        File.WriteAllText(JsonFile, "{ not json");
        Assert.Contains(JsonFile, Refused().Message);
        Rewrite(node => node["version"] = 2);
        Assert.Contains("version", Refused().Message);
        Rewrite(node => node["key_file"] = "../default.key.pem");
        Assert.Contains("key_file", Refused().Message);
        Rewrite(node => node["key_id"] = "another-key-id");
        Assert.Contains(KeyFile, Refused().Message);
        Rewrite(node => node["agent_id"] = "");
        Refused();

        // A key file that is not a key: the message names the file and holds none of its text.
        File.WriteAllText(JsonFile, json);
        File.WriteAllText(KeyFile, "-----BEGIN PRIVATE KEY-----\nbm90IGEga2V5IGJ1dCBhIHNlY3JldCB2YWx1ZQ==\n-----END PRIVATE KEY-----\n");
        var unreadable = Refused();
        Assert.Contains(KeyFile, unreadable.Message);
        Assert.DoesNotContain("bm90IGEga2V5", unreadable.ToString());

        // A missing key file.
        File.Delete(KeyFile);
        Assert.Contains(KeyFile, Refused().Message);

        // An unknown member is ignored.
        File.WriteAllText(KeyFile, pem);
        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(KeyFile, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        }
        Rewrite(node => node["added_later"] = "x");
        new LumoAgent(Load()).Dispose();
        Assert.DoesNotContain(_server.Requests, r => r.Path == TokenPath);
    }

    [Fact]
    public async Task WithoutACredentialAndWithoutAnEnrollmentTheFirstTokenCallSaysWhatToDo()
    {
        using var agent = new LumoAgent(Load());
        Assert.Null(agent.Enrollment);
        var error = await Assert.ThrowsAsync<LumoAuthConfigException>(() => agent.IsAllowedAsync("invoices:read"));
        Assert.Contains("LumoAgent.EnrollAsync", error.Message);
        Assert.Contains("LUMOAUTH_AGENT_CLIENT_SECRET", error.Message);
        Assert.Contains("LUMOAUTH_AGENT_PRIVATE_KEY", error.Message);
        Assert.Contains("LUMOAUTH_AGENT_API_KEY", error.Message);
        Assert.Contains(JsonFile, error.Message);
        await Assert.ThrowsAsync<LumoAuthConfigException>(() => agent.AuthenticateAsync());
        // It starts no enrollment by itself.
        Assert.Empty(_server.Requests);
    }
}

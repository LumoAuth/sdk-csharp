using System.Text;
using LumoAuth.Errors;
using LumoAuth.Models;
using LumoAuth.Tests.Support;
using Xunit;
using static LumoAuth.Tests.Support.FakeServer;

namespace LumoAuth.Tests;

public class JitContextTests
{
    private readonly FakeServer _server = new();

    [Fact]
    public async Task LifecycleCreatesRequestsAndCompletesOnDispose()
    {
        _server.On("/orgs/acme/api/v1/jit/task", Reply.Json(new { task_id = "task_1", caep_session_id = "caep_1" }));
        _server.On("/orgs/acme/api/v1/jit/request", Reply.Json(new { request_id = "req_1", status = "approved" }));
        _server.On("/orgs/acme/api/v1/jit/request/req_1/token", Reply.Json(new { access_token = "jit-token" }));
        _server.On("/orgs/acme/api/v1/jit/task/task_1/complete", Reply.Json(new { ok = true }));
        _server.On("/resource", Reply.Json(new { data = 1 }));
        var agent = _server.NewAgent();
        await using (var jit = new JitContext(agent))
        {
            Assert.Null(jit.TaskId);
            await Assert.ThrowsAsync<LumoAuthConfigException>(() => jit.RequestPermissionAsync(new { type = "x" }));
            await jit.CreateTaskAsync(CreateTaskRequest.Named("Analyse"));
            Assert.Equal("task_1", jit.TaskId);
            Assert.Equal("caep_1", jit.CaepSessionId);
            var result = await jit.RequestPermissionAsync(new { type = "file_access" }, new JitContext.RequestOptions { Justification = "need", Ttl = 120 });
            Assert.True(result.IsApproved);
            Assert.Equal("task_1", _server.Last.Json().GetProperty("task_id").GetString());
            Assert.Equal(120, _server.Last.Json().GetProperty("requested_ttl").GetInt32());
            Assert.Equal("Bearer agent-token", _server.Last.Header("Authorization"));
            var token = await jit.TokenAsync(result.RequestId);
            using var response = await jit.CallAsync(token, "GET", Url + "/resource");
            Assert.Equal(200, (int)response.StatusCode);
            Assert.Equal("Bearer jit-token", _server.Last.Header("Authorization"));
        }
        Assert.Equal("/orgs/acme/api/v1/jit/task/task_1/complete", _server.Last.Path);
        // Disposing twice (or completing with no task) is a no-op.
        var count = _server.Requests.Count;
        await using (var jit = new JitContext(agent))
        {
        }
        Assert.Equal(count, _server.Requests.Count);
    }

    [Fact]
    public async Task PendingRequestsArePolledUntilDecided()
    {
        _server.On("/orgs/acme/api/v1/jit/task", Reply.Json(new { task_id = "task_1" }));
        _server.On("/orgs/acme/api/v1/jit/task/task_1/complete", Reply.Empty(204));
        _server.On("/orgs/acme/api/v1/jit/request", Reply.Json(new { request_id = "req_1", status = "pending" }));
        _server.Queue("/orgs/acme/api/v1/jit/request/req_1/status", Reply.Json(new { request_id = "req_1", status = "pending" }), Reply.Json(new { request_id = "req_1", status = "denied" }));
        await using var jit = new JitContext(_server.NewAgent());
        await jit.CreateTaskAsync();
        var fast = new WaitOptions(TimeSpan.FromMilliseconds(1), TimeSpan.FromSeconds(5));
        var result = await jit.RequestPermissionAsync(new { type = "x" }, new JitContext.RequestOptions { Polling = fast });
        Assert.True(result.IsDenied);
        var immediate = await jit.RequestPermissionAsync(new { type = "x" }, new JitContext.RequestOptions { WaitForDecision = false });
        Assert.True(immediate.IsPending);
    }

    [Fact]
    public async Task EscalationRequestsExactlyWhatTheResourceAsksFor()
    {
        var details = Convert.ToBase64String(Encoding.UTF8.GetBytes("""{"type":"file_access","actions":["read"],"identifier":"q4.pdf"}"""));
        _server.On("/orgs/acme/api/v1/jit/task", Reply.Json(new { task_id = "task_1" }));
        _server.On("/orgs/acme/api/v1/jit/task/task_1/complete", Reply.Empty(204));
        _server.On("/orgs/acme/api/v1/jit/request", Reply.Json(new { request_id = "req_1", status = "approved" }));
        _server.On("/orgs/acme/api/v1/jit/request/req_1/token", Reply.Json(new { access_token = "jit-token" }));
        _server.On("/files/q4.pdf", request => request.Header("Authorization") == "Bearer jit-token"
            ? Reply.Json(new { content = "..." })
            : Reply.Json(403, new { error = "insufficient_authorization" }).Header("Insufficient-Authorization-Details", details));
        await using var jit = new JitContext(_server.NewAgent());
        await jit.CreateTaskAsync();
        var options = new JitContext.RequestOptions { AllowedOrigins = Listed, AllowedDetails = new object[] { new { type = "file_access", actions = new[] { "read", "list" }, identifier = "q4.pdf" } } };
        using var response = await jit.CallWithEscalationAsync("GET", "https://files.example.com/files/q4.pdf", options: options);
        Assert.Equal(200, (int)response.StatusCode);
        var permission = _server.Requests.Single(r => r.Path == "/orgs/acme/api/v1/jit/request").Json();
        Assert.Equal("q4.pdf", permission.GetProperty("authorization_details").GetProperty("identifier").GetString());
        Assert.Equal("The API at https://files.example.com asks for this permission", permission.GetProperty("justification").GetString());

        // No hint, or an unusable one: the original 403 stands.
        _server.On("/files/other", Reply.Json(403, new { error = "forbidden" }).Header("Insufficient-Authorization-Details", "%%%"));
        using var still403 = await jit.CallWithEscalationAsync("GET", "https://files.example.com/files/other", options: new JitContext.RequestOptions { AllowedOrigins = Listed });
        Assert.Equal(403, (int)still403.StatusCode);
    }

    private const string Files = "https://files.example.com";
    private static readonly string[] Listed = { Files };

    /// <summary>A server that answers 403 with a request for a permission until it sees the JIT token.</summary>
    private void AsksFor(string json)
    {
        var details = Convert.ToBase64String(Encoding.UTF8.GetBytes(json));
        _server.On("/orgs/acme/api/v1/jit/task", Reply.Json(new { task_id = "task_1" }));
        _server.On("/orgs/acme/api/v1/jit/task/task_1/complete", Reply.Empty(204));
        _server.On("/orgs/acme/api/v1/jit/request", Reply.Json(new { request_id = "req_1", status = "approved" }));
        _server.On("/orgs/acme/api/v1/jit/request/req_1/token", Reply.Json(new { access_token = "jit-token" }));
        _server.On("/files", request => request.Header("Authorization") == "Bearer jit-token"
            ? Reply.Json(new { content = "..." })
            : Reply.Json(403, new { error = "insufficient_authorization" }).Header("Insufficient-Authorization-Details", details));
    }

    private bool Asked => _server.Requests.Any(r => r.Path == "/orgs/acme/api/v1/jit/request");

    [Fact]
    public async Task WithoutTheOptionNoPermissionIsRequested()
    {
        AsksFor("""{"type":"file_access","actions":["read"]}""");
        await using var jit = new JitContext(_server.NewAgent());
        await jit.CreateTaskAsync();
        var e = await Assert.ThrowsAsync<LumoAuthPermissionDeniedException>(() => jit.CallWithEscalationAsync("GET", Files + "/files", options: new JitContext.RequestOptions { AllowedOrigins = Listed }));
        Assert.Contains("AllowedDetails", e.Message);
        Assert.Contains(Files, e.Message);
        Assert.False(Asked);
        // A call that needs no permission works as before.
        _server.On("/open", Reply.Json(new { ok = true }));
        Assert.Equal(200, (int)(await jit.CallWithEscalationAsync("GET", Files + "/open", options: new JitContext.RequestOptions { AllowedOrigins = Listed })).StatusCode);
    }

    [Theory]
    // Broader than the entry: another type, action, location, identifier or amount.
    [InlineData("""{"type":"payment","actions":["read"],"locations":["https://a"],"identifier":"q4.pdf","limit":{"max":10}}""")]
    [InlineData("""{"type":"file_access","actions":["read","delete"],"locations":["https://a"],"identifier":"q4.pdf","limit":{"max":10}}""")]
    [InlineData("""{"type":"file_access","actions":["*"],"locations":["https://a"],"identifier":"q4.pdf","limit":{"max":10}}""")]
    [InlineData("""{"type":"file_access","actions":["read"],"locations":["https://c"],"identifier":"q4.pdf","limit":{"max":10}}""")]
    [InlineData("""{"type":"file_access","actions":["read"],"locations":["https://a"],"identifier":"other.pdf","limit":{"max":10}}""")]
    [InlineData("""{"type":"file_access","actions":["read"],"locations":["https://a"],"identifier":"q4.pdf","limit":{"max":11}}""")]
    // A member that the entry limits is left out.
    [InlineData("""{"type":"file_access","locations":["https://a"],"identifier":"q4.pdf","limit":{"max":10}}""")]
    [InlineData("""{"type":"file_access","actions":["read"],"identifier":"q4.pdf","limit":{"max":10}}""")]
    [InlineData("""{"type":"file_access","actions":["read"],"locations":["https://a"],"limit":{"max":10}}""")]
    [InlineData("""{"type":"file_access","actions":["read"],"locations":["https://a"],"identifier":"q4.pdf"}""")]
    // A member that the entry does not name.
    [InlineData("""{"type":"file_access","actions":["read"],"locations":["https://a"],"identifier":"q4.pdf","limit":{"max":10},"note":"x"}""")]
    [InlineData("""{"type":"file_access","actions":["read"],"locations":["https://a"],"identifier":"q4.pdf","limit":{"max":10},"Actions":["delete"]}""")]
    // Malformed or empty.
    [InlineData("""{"type":"file_access","actions":"read","locations":["https://a"],"identifier":"q4.pdf","limit":{"max":10}}""")]
    [InlineData("""{"type":"file_access","actions":["read",7],"locations":["https://a"],"identifier":"q4.pdf","limit":{"max":10}}""")]
    [InlineData("""{"type":"file_access","actions":[],"locations":["https://a"],"identifier":"q4.pdf","limit":{"max":10}}""")]
    [InlineData("""{"type":"file_access","actions":["read"],"actions":["read"],"locations":["https://a"],"identifier":"q4.pdf","limit":{"max":10}}""")]
    [InlineData("""{"type":"file_access","actions":["read"],"locations":["https://a"],"identifier":null,"limit":{"max":10}}""")]
    [InlineData("""{"type":"file_access","actions":["read"],"locations":["https://a"],"identifier":"q4.pdf","limit":{"max":10,"max":10}}""")]
    [InlineData("""{"type":""}""")]
    [InlineData("""{"actions":["read"]}""")]
    public async Task APermissionThatIsBroaderThanTheAllowedEntryIsNotRequested(string requested)
    {
        AsksFor(requested);
        await using var jit = new JitContext(_server.NewAgent());
        await jit.CreateTaskAsync();
        await Assert.ThrowsAsync<LumoAuthPermissionDeniedException>(() => jit.CallWithEscalationAsync("GET", Files + "/files", options: Limited));
        Assert.False(Asked);
    }

    private static readonly JitContext.RequestOptions Limited = new()
    {
        AllowedOrigins = Listed,
        AllowedDetails = new object[] { new { type = "file_access", actions = new[] { "read", "list" }, locations = new[] { "https://a", "https://b" }, identifier = "q4.pdf", limit = new { max = 10 } } },
    };

    [Theory]
    [InlineData("""{"type":"file_access","actions":["read"],"locations":["https://b"],"identifier":"q4.pdf","limit":{"max":10}}""")]
    [InlineData("""{"identifier":"q4.pdf","limit":{"max":10.0},"locations":["https://a","https://b"],"actions":["list","read"],"type":"file_access"}""")]
    public async Task APermissionWithinTheAllowedEntryIsRequested(string requested)
    {
        AsksFor(requested);
        await using var jit = new JitContext(_server.NewAgent());
        await jit.CreateTaskAsync();
        Assert.Equal(200, (int)(await jit.CallWithEscalationAsync("GET", Files + "/files", options: Limited)).StatusCode);
        Assert.True(Asked);
    }

    [Theory]
    [InlineData("""{"type":"file_access","actions":["read"],"identifier":"q4.pdf"}""", false)]
    [InlineData("""{"type":"file_access","actions":["*"]}""", false)]
    [InlineData("""{"type":"file_access","actions":["*"],"identifier":"*"}""", true)]
    public async Task AStarInTheAllowedEntryIsNoWildcard(string requested, bool allowed)
    {
        AsksFor(requested);
        await using var jit = new JitContext(_server.NewAgent());
        await jit.CreateTaskAsync();
        var call = jit.CallWithEscalationAsync("GET", Files + "/files", options: new JitContext.RequestOptions
        {
            AllowedOrigins = Listed,
            AllowedDetails = new object[] { new { type = "file_access", actions = new[] { "*" }, identifier = "*" } },
        });
        if (allowed)
        {
            Assert.Equal(200, (int)(await call).StatusCode);
        }
        else
        {
            await Assert.ThrowsAsync<LumoAuthPermissionDeniedException>(() => call);
        }
        Assert.Equal(allowed, Asked);
    }

    [Fact]
    public async Task TheCallbackSeesTheRequestAndTheOriginAndDecides()
    {
        AsksFor("""{"type":"file_access","actions":["read"]}""");
        await using var jit = new JitContext(_server.NewAgent());
        await jit.CreateTaskAsync();
        var seen = new List<string>();
        JitContext.RequestOptions Answer(bool value) => new()
        {
            AllowedOrigins = Listed,
            AllowDetails = (details, origin) =>
            {
                seen.Add(details.GetProperty("type").GetString() + " " + origin);
                return value;
            },
        };
        await Assert.ThrowsAsync<LumoAuthPermissionDeniedException>(() => jit.CallWithEscalationAsync("GET", Files + "/files", options: Answer(false)));
        Assert.False(Asked);
        // With both options, both must agree.
        await Assert.ThrowsAsync<LumoAuthPermissionDeniedException>(() => jit.CallWithEscalationAsync("GET", Files + "/files", options: Answer(true) with { AllowedDetails = Array.Empty<object>() }));
        Assert.False(Asked);
        using var response = await jit.CallWithEscalationAsync("GET", Files + "/files", options: Answer(true));
        Assert.Equal(200, (int)response.StatusCode);
        Assert.Equal("file_access " + Files, seen[^1]);
    }

    [Theory]
    [InlineData("http://files.example.com/files")]
    [InlineData("/files")]
    public async Task TheAgentsTokenGoesOverHttpsOnly(string url)
    {
        AsksFor("""{"type":"file_access"}""");
        await using var jit = new JitContext(_server.NewAgent());
        await jit.CreateTaskAsync();
        await Assert.ThrowsAsync<LumoAuthValidationException>(() => jit.CallWithEscalationAsync("GET", url, options: new JitContext.RequestOptions { AllowedOrigins = Listed, AllowDetails = (_, _) => true }));
        Assert.DoesNotContain(_server.Requests, r => r.Path == "/files");
    }

    [Fact]
    public async Task ADpopBoundAgentSendsAProofToTheResource()
    {
        _server.On("/orgs/acme/api/v1/oauth/token", Reply.Json(new { access_token = "bound-token", token_type = "DPoP", expires_in = 3600 }));
        _server.On("/orgs/acme/api/v1/jit/task", Reply.Json(new { task_id = "task_1" }));
        _server.On("/orgs/acme/api/v1/jit/task/task_1/complete", Reply.Empty(204));
        _server.Queue("/files", Reply.Json(401, new { error = "use_dpop_nonce" }).Header("WWW-Authenticate", "DPoP error=\"use_dpop_nonce\"").Header("DPoP-Nonce", "n-1"),
            Reply.Json(new { ok = true }));
        using var dpop = LumoAuth.Jose.DpopProofSigner.Generate();
        await using var jit = new JitContext(_server.NewAgent(configure: o => o.Dpop = dpop));
        await jit.CreateTaskAsync();
        Assert.Equal("DPoP bound-token", _server.Last.Header("Authorization"));
        using var response = await jit.CallWithEscalationAsync("GET", Files + "/files", options: new JitContext.RequestOptions { AllowedOrigins = Listed });
        Assert.Equal(200, (int)response.StatusCode);
        Assert.Equal("DPoP bound-token", _server.Last.Header("Authorization"));
        var proof = Support.Jwt.Claims(_server.Last.Header("DPoP")!);
        Assert.Equal("n-1", proof.GetProperty("nonce").GetString());
        Assert.Equal(Files + "/files", proof.GetProperty("htu").GetString());
    }

    [Fact]
    public void ABlankDelegatedTokenIsRefused()
        => Assert.Throws<LumoAuthValidationException>(() => new JitContext(_server.NewAgent(), ""));

    [Fact]
    public async Task DelegatesOnBehalfOfAUser()
    {
        _server.On("/orgs/acme/api/v1/oauth/token", request => request.Form()["grant_type"] == "client_credentials"
            ? Reply.Json(new { access_token = "agent-token", expires_in = 3600 })
            : Reply.Json(new { access_token = "delegated-token", expires_in = 300 }));
        _server.On("/orgs/acme/api/v1/jit/task", Reply.Json(new { task_id = "task_1" }));
        _server.On("/orgs/acme/api/v1/jit/task/task_1/complete", Reply.Empty(204));
        await using var jit = new JitContext(_server.NewAgent());
        await jit.DelegateOnBehalfOfAsync("user-token");
        var exchange = _server.Last.Form();
        Assert.Equal("user-token", exchange["subject_token"]);
        Assert.Equal("agent-token", exchange["actor_token"]);
        await jit.CreateTaskAsync();
        Assert.Equal("Bearer delegated-token", _server.Last.Header("Authorization"));
    }

    [Fact]
    public async Task ATaskCanBeAStepOfAnOpenTask()
    {
        var server = new FakeServer();
        server.On("/orgs/acme/api/v1/jit/task", request => Reply.Json(new
        {
            task_id = "task_step",
            parent_task_id = request.Json().TryGetProperty("parent_task_id", out var parent) ? parent.GetString() : null,
        }));
        server.On("/orgs/acme/api/v1/jit/task/task_step/complete", Reply.Empty(204));
        using var agent = server.NewAgent();

        // The resource call: the member is sent only when it is given, and the answer's member is exposed.
        var plain = await agent.Jit.CreateTaskAsync(CreateTaskRequest.Named("Plan"));
        Assert.False(server.Last.Json().TryGetProperty("parent_task_id", out _));
        Assert.Null(plain.ParentTaskId);
        var step = await agent.Jit.CreateTaskAsync(new CreateTaskRequest { Name = "Fetch the report", ParentTaskId = "task_parent" });
        Assert.Equal("task_parent", server.Last.Json().GetProperty("parent_task_id").GetString());
        Assert.Equal("task_parent", step.ParentTaskId);

        // The lifecycle wrapper passes it on and shows it.
        await using (var jit = new JitContext(agent))
        {
            await jit.CreateTaskAsync(CreateTaskRequest.Named("Fetch the report").ChildOf("task_parent"));
            Assert.Equal("task_parent", server.Last.Json().GetProperty("parent_task_id").GetString());
            Assert.Equal("task_step", jit.TaskId);
            Assert.Equal("task_parent", jit.ParentTaskId);
        }
    }
}

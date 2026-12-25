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
        using var response = await jit.CallWithEscalationAsync("GET", Url + "/files/q4.pdf");
        Assert.Equal(200, (int)response.StatusCode);
        var permission = _server.Requests.Single(r => r.Path == "/orgs/acme/api/v1/jit/request").Json();
        Assert.Equal("q4.pdf", permission.GetProperty("authorization_details").GetProperty("identifier").GetString());
        Assert.Equal("Required for user request", permission.GetProperty("justification").GetString());

        // No hint, or an unusable one: the original 403 stands.
        _server.On("/files/other", Reply.Json(403, new { error = "forbidden" }).Header("Insufficient-Authorization-Details", "%%%"));
        using var still403 = await jit.CallWithEscalationAsync("GET", Url + "/files/other");
        Assert.Equal(403, (int)still403.StatusCode);
    }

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

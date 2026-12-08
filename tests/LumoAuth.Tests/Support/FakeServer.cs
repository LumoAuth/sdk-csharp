using System.Net;
using System.Text;
using System.Text.Json;
using LumoAuth.Internal;

namespace LumoAuth.Tests.Support;

/// <summary>
/// An in-process stand-in for the LumoAuth server: canned responses per path (queued, so
/// successive calls to one path can differ), a record of every request. Plugged in as the
/// <see cref="HttpMessageHandler"/> of the SDK's <see cref="HttpClient"/>, so no sockets are involved.
/// </summary>
public sealed class FakeServer : HttpMessageHandler
{
    public const string Url = "http://lumo.test";

    public sealed record Reply(int Status, string Body, IReadOnlyDictionary<string, string> Headers)
    {
        public static Reply Json(int status, object body)
            => new(status, body as string ?? global::LumoAuth.Internal.Json.EncodeToString(body), new Dictionary<string, string> { ["Content-Type"] = "application/json" });

        public static Reply Json(object body) => Json(200, body);

        public static Reply Text(int status, string body) => new(status, body, new Dictionary<string, string> { ["Content-Type"] = "text/plain" });

        public static Reply Empty(int status) => new(status, "", new Dictionary<string, string>());

        public Reply Header(string name, string value)
        {
            var merged = new Dictionary<string, string>(Headers) { [name] = value };
            return this with { Headers = merged };
        }
    }

    public sealed record Recorded(string Method, string Path, string Query, IReadOnlyDictionary<string, string> Headers, string Body)
    {
        /// <summary>The address that the request went to, without the query: scheme, host, port and path.</summary>
        public string Url { get; init; } = "";

        /// <summary>The address as the SDK gave it to the <see cref="HttpClient"/>, before <see cref="Uri"/> normalized it.</summary>
        public string OriginalUrl { get; init; } = "";

        public JsonElement Json() => global::LumoAuth.Internal.Json.Parse(Encoding.UTF8.GetBytes(Body), "request body");

        public string? Header(string name) => Headers.TryGetValue(name, out var value) ? value : null;

        public Dictionary<string, string> Form()
        {
            var output = new Dictionary<string, string>(StringComparer.Ordinal);
            foreach (var pair in Body.Split('&', StringSplitOptions.RemoveEmptyEntries))
            {
                var eq = pair.IndexOf('=', StringComparison.Ordinal);
                output[Uri.UnescapeDataString(pair[..eq])] = Uri.UnescapeDataString(pair[(eq + 1)..]);
            }
            return output;
        }
    }

    private readonly Dictionary<string, Queue<Reply>> _replies = new(StringComparer.Ordinal);
    private readonly Dictionary<string, Func<Recorded, Reply>> _dynamic = new(StringComparer.Ordinal);
    private readonly List<Recorded> _requests = new();
    private readonly object _lock = new();

    /// <summary>An <see cref="HttpClient"/> routed to this server.</summary>
    public HttpClient Client => new(this, disposeHandler: false);

    /// <summary>A client credentialed with an API key against this server.</summary>
    public LumoAuthClient NewClient(string? orgId = "acme", string? apiKey = "test-key", Action<LumoAuthOptions>? configure = null)
    {
        var options = new LumoAuthOptions { BaseUrl = Url, OrgId = orgId, ApiKey = apiKey, HttpClient = Client };
        configure?.Invoke(options);
        return new LumoAuthClient(options);
    }

    /// <summary>An agent against this server whose token endpoint is already stubbed.</summary>
    public LumoAgent NewAgent(string? orgId = "acme", Action<LumoAgentOptions>? configure = null)
    {
        if (!Has("/orgs/acme/api/v1/oauth/token"))
        {
            On("/orgs/acme/api/v1/oauth/token", Reply.Json(new { access_token = "agent-token", token_type = "Bearer", expires_in = 3600, scope = "agent:act" }));
        }
        var options = new LumoAgentOptions { BaseUrl = Url, OrgId = orgId, ClientId = "agent-client", ClientSecret = "agent-secret", HttpClient = Client };
        configure?.Invoke(options);
        return new LumoAgent(options);
    }

    /// <summary>Whether a reply is registered for a path.</summary>
    public bool Has(string path)
    {
        lock (_lock)
        {
            return _replies.ContainsKey(path) || _dynamic.ContainsKey(path);
        }
    }

    /// <summary>Sets the reply for a path, replacing any earlier replies or sequence.</summary>
    public FakeServer On(string path, Reply reply)
    {
        lock (_lock)
        {
            _dynamic.Remove(path);
            _replies[path] = new Queue<Reply>(new[] { reply });
        }
        return this;
    }

    /// <summary>Sets a sequence of replies for a path: each request consumes one, and the last one repeats.</summary>
    public FakeServer Queue(string path, params Reply[] sequence)
    {
        lock (_lock)
        {
            _dynamic.Remove(path);
            _replies[path] = new Queue<Reply>(sequence);
        }
        return this;
    }

    /// <summary>Answers a path from a function of the request.</summary>
    public FakeServer On(string path, Func<Recorded, Reply> handler)
    {
        lock (_lock)
        {
            _replies.Remove(path);
            _dynamic[path] = handler;
        }
        return this;
    }

    public IReadOnlyList<Recorded> Requests
    {
        get
        {
            lock (_lock)
            {
                return _requests.ToArray();
            }
        }
    }

    public Recorded Last => Requests[^1];

    public Recorded Only
    {
        get
        {
            var requests = Requests;
            if (requests.Count != 1)
            {
                throw new InvalidOperationException($"expected exactly one request, got {requests.Count}: {string.Join(", ", requests.Select(r => r.Method + " " + r.Path))}");
            }
            return requests[0];
        }
    }

    public void Reset()
    {
        lock (_lock)
        {
            _requests.Clear();
        }
    }

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var (name, values) in request.Headers)
        {
            headers[name] = string.Join(",", values);
        }
        if (request.Content is not null)
        {
            foreach (var (name, values) in request.Content.Headers)
            {
                headers[name] = string.Join(",", values);
            }
        }
        var body = request.Content is null ? "" : await request.Content.ReadAsStringAsync(cancellationToken);
        var uri = request.RequestUri!;
        var recorded = new Recorded(request.Method.Method, uri.AbsolutePath, uri.Query.TrimStart('?'), headers, body) { Url = uri.GetLeftPart(UriPartial.Path), OriginalUrl = uri.OriginalString };
        Reply reply;
        lock (_lock)
        {
            _requests.Add(recorded);
            if (_dynamic.TryGetValue(uri.AbsolutePath, out var handler))
            {
                reply = handler(recorded);
            }
            else if (_replies.TryGetValue(uri.AbsolutePath, out var queue) && queue.Count > 0)
            {
                reply = queue.Count > 1 ? queue.Dequeue() : queue.Peek();
            }
            else
            {
                reply = Reply.Json(404, new { error = "not_found", message = "no reply for " + uri.AbsolutePath });
            }
        }
        var response = new HttpResponseMessage((HttpStatusCode)reply.Status) { RequestMessage = request };
        var bytes = Encoding.UTF8.GetBytes(reply.Body);
        response.Content = new ByteArrayContent(bytes);
        foreach (var (name, value) in reply.Headers)
        {
            if (!response.Headers.TryAddWithoutValidation(name, value))
            {
                response.Content.Headers.TryAddWithoutValidation(name, value);
            }
        }
        return response;
    }
}

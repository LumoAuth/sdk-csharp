using System.Text;
using System.Text.Json;
using LumoAuth.Errors;
using LumoAuth.Internal;
using LumoAuth.Models;

namespace LumoAuth.Resources;

/// <summary>
/// Personal Agent Protocol: Session verification for your own API.
/// <para>A personal agent sends the <c>Poppy-Session</c> header to your API, not to LumoAuth.
/// <see cref="VerifyRequestAsync(PoppyRequest, PoppyVerifyOptions?, CancellationToken)"/> forwards
/// the method, the public URL and the protocol headers of that request, and LumoAuth answers who the
/// request is from, or which response the personal agent must get.</para>
/// <code>
/// var lumo = new LumoAuthClient(new LumoAuthOptions { OrgId = "acme-corp", ClientId = clientId, ClientSecret = clientSecret });
///
/// PoppyVerification who = await lumo.Poppy.VerifyRequestAsync(
///     new PoppyRequest("GET", "https://shop.example.com/api/orders", headers),
///     new PoppyVerifyOptions { RequiredScope = "orders:read" });
/// if (!who.Active) { /* answer with who.Response, unchanged */ }
/// </code>
/// <para>These calls authenticate with HTTP Basic: the client ID and secret of a confidential
/// application whose allowed scopes include <c>poppy:verify</c>
/// (<see cref="LumoAuthOptions.ClientId"/> and <see cref="LumoAuthOptions.ClientSecret"/>). They
/// never send the client's bearer token or API key.</para>
/// <para>A status other than 200 is about your own application (its credential, its scope, its rate
/// limit) and throws the usual <see cref="LumoAuthApiException"/>. Never relay such an error to the
/// personal agent.</para>
/// </summary>
public sealed class PoppyResource
{
    /// <summary>The request headers that the protocol reads, in lower case. No other header is ever sent to LumoAuth.</summary>
    public static IReadOnlyList<string> ForwardedHeaders { get; } = Array.AsReadOnly(new[] { "poppy-session", "poppy-version", "poppy-extensions", "authorization", "dpop" });

    private readonly HttpTransport _http;
    private readonly string? _clientId;
    private readonly string? _clientSecret;

    public PoppyResource(HttpTransport http, string? clientId, string? clientSecret)
    {
        _http = http;
        _clientId = HttpTransport.EmptyToNull(clientId);
        _clientSecret = HttpTransport.EmptyToNull(clientSecret);
    }

    /// <summary>
    /// Asks LumoAuth who a request is from. The result is verified
    /// (<see cref="PoppyVerification.Active"/> is true) or a refusal with the response to relay.
    /// A refusal does not throw.
    /// <para>You can pass every header of the request: only the headers in
    /// <see cref="ForwardedHeaders"/> leave your service. A query or fragment in the URL is dropped.</para>
    /// </summary>
    /// <param name="request">The method, the public URL and the headers of the incoming request.</param>
    /// <param name="options">The scopes that the operation needs, the resource identifier, and whether a replay is accepted.</param>
    /// <param name="cancellationToken">Cancels the request.</param>
    /// <exception cref="LumoAuthValidationException">the method or the URL is empty (no request is sent), or LumoAuth answered 200 with a body that is neither a verified result nor a well-formed refusal</exception>
    /// <exception cref="LumoAuthConfigException">no client ID and secret are configured; no request is sent</exception>
    /// <exception cref="LumoAuthApiException">LumoAuth answered with a status other than 200</exception>
    public async Task<PoppyVerification> VerifyRequestAsync(PoppyRequest request, PoppyVerifyOptions? options = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (string.IsNullOrWhiteSpace(request.Url))
        {
            throw new LumoAuthValidationException("a URL is required: the public address that the personal agent called");
        }
        var url = request.Url.Trim();
        var end = url.IndexOfAny(QueryOrFragment);
        return await SendVerifyAsync(VerifyBody(request.Method, end < 0 ? url : url[..end], request.Headers, options), cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// <see cref="VerifyRequestAsync(PoppyRequest, PoppyVerifyOptions?, CancellationToken)"/> for a
    /// server-side request: the URL is built from your configured public origin and the raw request
    /// target, as <see cref="BuildVerifyBody"/> does.
    /// </summary>
    /// <param name="publicOrigin">The address that personal agents call, for example <c>https://shop.example.com</c>. It comes from configuration, never from the <c>Host</c> header.</param>
    /// <param name="method">The HTTP method of the incoming request.</param>
    /// <param name="target">The raw request target as the client sent it, for example <c>/api/orders?page=2</c>.</param>
    /// <param name="headers">The headers of the incoming request.</param>
    /// <param name="options">The scopes that the operation needs, the resource identifier, and whether a replay is accepted.</param>
    /// <param name="cancellationToken">Cancels the request.</param>
    public async Task<PoppyVerification> VerifyRequestAsync(string publicOrigin, string method, string target, IEnumerable<KeyValuePair<string, string>> headers, PoppyVerifyOptions? options = null, CancellationToken cancellationToken = default)
    {
        return await SendVerifyAsync(BuildVerifyBody(publicOrigin, method, target, headers, options), cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// The state of a Session, without a request from the personal agent. A Session that LumoAuth
    /// does not know has the status <c>unknown</c>; that is not an error.
    /// </summary>
    /// <param name="personalAgent">The <c>client_id</c> of the personal agent, as the verification result gave it.</param>
    /// <param name="sid">The Session ID.</param>
    /// <param name="cancellationToken">Cancels the request.</param>
    /// <exception cref="LumoAuthValidationException">an argument is empty; no request is sent</exception>
    public async Task<PoppySessionStatus> GetSessionStatusAsync(string personalAgent, string sid, CancellationToken cancellationToken = default)
    {
        var answer = await PostAsync(Routes.PoppyGetSessionStatus, SessionBody(personalAgent, sid), cancellationToken).ConfigureAwait(false);
        return PoppySessionStatus.FromJson(answer);
    }

    /// <summary>
    /// Ends a Session. Later requests with its <c>sid</c> are refused with <c>session_ended</c>, and
    /// the personal agent starts a new Session. The user stays signed in.
    /// </summary>
    /// <param name="personalAgent">The <c>client_id</c> of the personal agent, as the verification result gave it.</param>
    /// <param name="sid">The Session ID.</param>
    /// <param name="cancellationToken">Cancels the request.</param>
    /// <returns>True when this call ended the Session; false when it had ended before.</returns>
    /// <exception cref="LumoAuthValidationException">an argument is empty; no request is sent</exception>
    /// <exception cref="LumoAuthNotFoundException">LumoAuth does not know the Session</exception>
    public async Task<bool> EndSessionAsync(string personalAgent, string sid, CancellationToken cancellationToken = default)
    {
        var answer = await PostAsync(Routes.PoppyEndSession, SessionBody(personalAgent, sid), cancellationToken).ConfigureAwait(false);
        if (answer is not { ValueKind: JsonValueKind.Object } body)
        {
            throw PoppyJson.Malformed("the answer is not a JSON object");
        }
        return PoppyJson.OptionalBoolean(body, "ended") ?? throw PoppyJson.Malformed("\"ended\" is missing");
    }

    /// <summary>
    /// Builds the JSON body of a verification call from an incoming request. A pure function: it
    /// sends nothing.
    /// <list type="bullet">
    ///   <item><c>method</c>: the method, upper-cased.</item>
    ///   <item><c>url</c>: the public origin without trailing slashes, followed by the raw path of
    ///     the target. The query and the fragment are dropped, and an empty path is <c>/</c>. The path
    ///     is kept as received: it is not decoded or normalized.</item>
    ///   <item><c>headers</c>: only the headers in <see cref="ForwardedHeaders"/>, matched without
    ///     regard to case, under their lower-case names. A repeated header is joined with
    ///     <c>", "</c>. An empty header is left out.</item>
    ///   <item><c>required_scope</c>, <c>resource</c> and <c>allow_replay</c>: only when the options ask for them.</item>
    /// </list>
    /// </summary>
    /// <exception cref="LumoAuthValidationException">the public origin or the method is empty</exception>
    public static IReadOnlyDictionary<string, object?> BuildVerifyBody(string publicOrigin, string method, string target, IEnumerable<KeyValuePair<string, string>> headers, PoppyVerifyOptions? options = null)
    {
        if (string.IsNullOrWhiteSpace(publicOrigin))
        {
            throw new LumoAuthValidationException("a public origin is required: the address that personal agents call, for example \"https://shop.example.com\"");
        }
        return VerifyBody(method, publicOrigin.Trim().TrimEnd('/') + RawPath(target), headers, options);
    }

    /// <summary>
    /// Fails when the client has no client ID and secret. The ASP.NET Core integration calls it at
    /// startup, so that a missing credential does not wait for the first request.
    /// </summary>
    /// <exception cref="LumoAuthConfigException">the client ID or the secret is missing</exception>
    internal void RequireCredentials() => _ = BasicCredentials();

    private async Task<PoppyVerification> SendVerifyAsync(IReadOnlyDictionary<string, object?> body, CancellationToken cancellationToken)
    {
        var answer = await PostAsync(Routes.PoppyVerifyRequest, body, cancellationToken).ConfigureAwait(false);
        return PoppyVerification.FromJson(answer);
    }

    /// <summary>
    /// Posts a JSON body with HTTP Basic client authentication and returns the body of a 200 answer.
    /// Only 200 is an answer. Every other status throws.
    /// </summary>
    private async Task<JsonElement?> PostAsync(string routeName, object body, CancellationToken cancellationToken)
    {
        // NoAuth keeps the client's bearer token and API key off these calls.
        var request = ApiRequest.Json(body).NoAuth().Header("Authorization", BasicCredentials());
        var route = _http.Resolve(routeName);
        using var response = await _http.SendBufferedAsync(route.Method, route.Path, request, cancellationToken).ConfigureAwait(false);
        var bytes = await HttpTransport.ReadBodyAsync(response, cancellationToken).ConfigureAwait(false);
        var status = (int)response.StatusCode;
        if (status is < 200 or >= 300)
        {
            throw HttpTransport.ErrorFromResponse(response, bytes);
        }
        if (status != 200)
        {
            throw PoppyJson.Malformed($"the status is {status}, not 200");
        }
        return HttpTransport.IsBlank(bytes) ? null : Json.Parse(bytes, route.Path);
    }

    private string BasicCredentials()
    {
        if (_clientId is null || _clientSecret is null)
        {
            throw new LumoAuthConfigException(
                "Personal Agent Protocol calls need the client ID and secret of a confidential application whose allowed scopes include \"poppy:verify\": "
                + "set ClientId and ClientSecret in the options");
        }
        // The raw values, not percent-encoded: the server does not decode them.
        return "Basic " + Convert.ToBase64String(Encoding.UTF8.GetBytes(_clientId + ":" + _clientSecret));
    }

    private static Dictionary<string, object?> SessionBody(string personalAgent, string sid)
    {
        if (string.IsNullOrWhiteSpace(personalAgent))
        {
            throw new LumoAuthValidationException("a personal agent is required: its client_id, as the verification result gave it");
        }
        if (string.IsNullOrWhiteSpace(sid))
        {
            throw new LumoAuthValidationException("a Session ID (sid) is required");
        }
        return new Dictionary<string, object?>(StringComparer.Ordinal) { ["personal_agent"] = personalAgent, ["sid"] = sid };
    }

    private static Dictionary<string, object?> VerifyBody(string method, string url, IEnumerable<KeyValuePair<string, string>>? headers, PoppyVerifyOptions? options)
    {
        if (string.IsNullOrWhiteSpace(method))
        {
            throw new LumoAuthValidationException("a method is required: the HTTP method of the request that you received");
        }
        var body = new Dictionary<string, object?>(StringComparer.Ordinal)
        {
            ["method"] = method.Trim().ToUpperInvariant(),
            ["url"] = url,
            ["headers"] = ForwardedOnly(headers),
        };
        if (options?.ScopeValue() is { } scope)
        {
            body["required_scope"] = scope;
        }
        if (!string.IsNullOrWhiteSpace(options?.Resource))
        {
            body["resource"] = options.Resource;
        }
        if (options?.AllowReplay == true)
        {
            body["allow_replay"] = true;
        }
        return body;
    }

    /// <summary>The protocol's headers of a request, under their lower-case names. Everything else is dropped.</summary>
    private static Dictionary<string, string> ForwardedOnly(IEnumerable<KeyValuePair<string, string>>? headers)
    {
        var values = new Dictionary<string, List<string>>(StringComparer.Ordinal);
        foreach (var (name, value) in headers ?? Array.Empty<KeyValuePair<string, string>>())
        {
            if (name is null || string.IsNullOrWhiteSpace(value))
            {
                continue;
            }
            var lower = name.Trim().ToLowerInvariant();
            if (!ForwardedHeaders.Contains(lower))
            {
                continue;
            }
            if (!values.TryGetValue(lower, out var list))
            {
                values[lower] = list = new List<string>();
            }
            list.Add(value);
        }
        var forwarded = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var name in ForwardedHeaders)
        {
            if (values.TryGetValue(name, out var list))
            {
                forwarded[name] = string.Join(", ", list);
            }
        }
        return forwarded;
    }

    /// <summary>
    /// The path of a raw request target, as received: the query and the fragment are cut, the scheme
    /// and authority of an absolute-form target are cut, and an empty path is <c>/</c>.
    /// </summary>
    private static string RawPath(string? target)
    {
        var path = target ?? "";
        var end = path.IndexOfAny(QueryOrFragment);
        if (end >= 0)
        {
            path = path[..end];
        }
        var scheme = path.IndexOf("://", StringComparison.Ordinal);
        if (scheme > 0 && path.IndexOf('/') == scheme + 1)
        {
            var slash = path.IndexOf('/', scheme + 3);
            path = slash < 0 ? "" : path[slash..];
        }
        if (path.Length == 0)
        {
            return "/";
        }
        return path[0] == '/' ? path : "/" + path;
    }

    private static readonly char[] QueryOrFragment = { '?', '#' };
}

using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using LumoAuth.Errors;

namespace LumoAuth.Internal;

/// <summary>
/// The transport shared by every resource namespace. It
/// <list type="bullet">
///   <item>injects credentials: a <see cref="TokenProvider"/> yields a bearer token
///     (<c>Authorization: Bearer ...</c>), an API key is sent as <c>X-API-Key</c>. The two are never
///     sent together, since the server rejects ambiguous credentials;</item>
///   <item>maps error statuses onto the exception taxonomy, reading
///     <c>error / code / error_description / message</c> out of JSON bodies;</item>
///   <item>wraps transport failures in <see cref="LumoAuthNetworkException"/>;</item>
///   <item>decodes successful JSON responses.</item>
/// </list>
/// Internal: obtain one through <see cref="LumoAuthClient.Transport"/>.
/// </summary>
public sealed class HttpTransport
{
    public static readonly TimeSpan DefaultTimeout = TimeSpan.FromSeconds(30);

    /// <summary>The largest answer that the SDK reads, in bytes after decompression.</summary>
    internal const int MaxResponseBytes = 32 * 1024 * 1024;

    /// <summary>The largest discovery document, key set or metadata document that the SDK reads.</summary>
    internal const int MaxDocumentBytes = 1024 * 1024;

    /// <summary>Everything a transport needs; null members take their defaults.</summary>
    public sealed record Config(
        string? BaseUrl,
        string? OrgId,
        string? ApiKey,
        TokenProvider? TokenProvider,
        TimeSpan? Timeout,
        HttpClient? HttpClient,
        bool SkipCertValidation,
        IReadOnlyDictionary<string, string>? Headers,
        string? UserAgent)
    {
        /// <summary>The organization's custom domain. When it is set, it replaces <see cref="BaseUrl"/> and no path carries <c>/orgs/{orgId}</c>.</summary>
        public string? CustomDomain { get; init; }

        /// <summary>
        /// A DPoP proof signer (RFC 9449). With it, the bearer token of <see cref="TokenProvider"/> is sent as
        /// <c>Authorization: DPoP &lt;token&gt;</c> with a proof that carries <c>ath</c>, token-endpoint calls carry a proof, and
        /// a <c>use_dpop_nonce</c> answer is retried once with the server's nonce.
        /// </summary>
        public Jose.IDpopProofProvider? Dpop { get; init; }

        /// <summary>
        /// The <c>token_type</c> of the current bearer token, when known. With <see cref="Dpop"/> set, a token whose type is
        /// not <c>DPoP</c> is sent with the Bearer scheme and without a proof. Null means "DPoP-bound".
        /// </summary>
        public Func<string?>? BearerTokenType { get; init; }

        /// <summary>The caller's source of the <c>traceparent</c> header, asked for each request. See <see cref="TraceContext"/>.</summary>
        public Func<string?>? TraceparentProvider { get; init; }

        /// <summary>
        /// The key of an API-key agent (<c>agk_…</c>). It is the credential of every request to LumoAuth's own origin,
        /// as <c>Authorization: Bearer</c> and without a DPoP proof. No member of the transport returns it.
        /// </summary>
        public string? AgentApiKey { get; init; }

        /// <summary>The credentials show as present or absent, and the headers by name only.</summary>
        private bool PrintMembers(StringBuilder builder)
        {
            builder.Append("BaseUrl = ").Append(BaseUrl).Append(", CustomDomain = ").Append(CustomDomain).Append(", OrgId = ").Append(OrgId)
                .Append(", ApiKey = ").Append(Models.ModelHelpers.Presence(ApiKey))
                .Append(", TokenProvider = ").Append(TokenProvider is null ? "absent" : "present")
                .Append(", Timeout = ").Append(Timeout).Append(", SkipCertValidation = ").Append(SkipCertValidation)
                .Append(", Headers = ").Append(Models.ModelHelpers.HeaderNames(Headers)).Append(", UserAgent = ").Append(UserAgent)
                .Append(", Dpop = ").Append(Dpop is null ? "absent" : "present")
                .Append(", AgentApiKey = ").Append(Models.ModelHelpers.Presence(AgentApiKey));
            return true;
        }
    }

    /// <summary>The path segment that names the organization on the platform host. A custom domain serves the same routes without it.</summary>
    private const string OrgSegment = "/orgs/{orgId}";

    private readonly string? _orgId;
    private readonly string? _apiKey;
    private readonly string? _agentApiKey;
    private readonly TokenProvider? _tokenProvider;
    private readonly IReadOnlyDictionary<string, string> _headers;
    private readonly string _userAgent;
    private readonly Func<string?>? _bearerTokenType;
    private readonly Func<string?>? _traceparentProvider;

    public HttpTransport(Config config)
    {
        Dpop = config.Dpop;
        _bearerTokenType = config.BearerTokenType;
        _traceparentProvider = config.TraceparentProvider;
        CustomDomain = Internal.CustomDomain.Normalize(config.CustomDomain);
        if (CustomDomain is null && string.IsNullOrWhiteSpace(config.BaseUrl))
        {
            throw new LumoAuthConfigException("a base URL is required");
        }
        // A custom domain wins: the base URL is then not used for any request.
        BaseUrl = CustomDomain ?? config.BaseUrl!.Trim().TrimEnd('/');
        _orgId = EmptyToNull(config.OrgId);
        _apiKey = SafeValues.ConfiguredCredential(EmptyToNull(config.ApiKey), "the API key");
        _agentApiKey = SafeValues.ConfiguredCredential(EmptyToNull(config.AgentApiKey), "the API key of the agent");
        _tokenProvider = config.TokenProvider;
        Timeout = config.Timeout is { } t && t > TimeSpan.Zero ? t : DefaultTimeout;
        _headers = config.Headers is null
            ? new Dictionary<string, string>()
            : new Dictionary<string, string>(config.Headers, StringComparer.OrdinalIgnoreCase);
        foreach (var (name, value) in _headers)
        {
            if (IsCredentialHeader(name) && !SafeValues.FitsHeader(value ?? ""))
            {
                throw new LumoAuthConfigException(SafeValues.BadCredential($"the default header {name}"));
            }
        }
        _userAgent = string.IsNullOrWhiteSpace(config.UserAgent) ? SdkVersion.UserAgent : config.UserAgent;
        if (config.HttpClient is { } supplied)
        {
            HttpClient = supplied;
            GeneratedClientHttpClient = supplied;
        }
        else
        {
            var handler = BuildHandler(config.SkipCertValidation);
            HttpClient = new HttpClient(handler, disposeHandler: true) { Timeout = System.Threading.Timeout.InfiniteTimeSpan };
            // The same connections. Disposing HttpClient closes them.
            GeneratedClientHttpClient = new HttpClient(new OwnOriginHandler(BaseUrl) { InnerHandler = handler }, disposeHandler: false) { Timeout = Timeout };
            OwnsHttpClient = true;
        }
    }

    private static SocketsHttpHandler BuildHandler(bool skipCertValidation)
    {
        // PooledConnectionLifetime lets a long-lived client pick up DNS changes, the
        // documented pattern for singletons that are not managed by IHttpClientFactory.
        var handler = new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            PooledConnectionLifetime = TimeSpan.FromMinutes(2),
            AutomaticDecompression = DecompressionMethods.All,
        };
        if (skipCertValidation)
        {
            // Local development only.
            handler.SslOptions.RemoteCertificateValidationCallback = static (_, _, _, _) => true;
        }
        return handler;
    }

    /// <summary>
    /// For the generated API client, which puts the credential on every request as a default header: a request to
    /// another origin is refused.
    /// </summary>
    private sealed class OwnOriginHandler : DelegatingHandler
    {
        private readonly Uri _own;

        public OwnOriginHandler(string baseUrl)
        {
            _own = Uri.TryCreate(baseUrl, UriKind.Absolute, out var own) ? own : new Uri("https://invalid.invalid");
        }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
            => request.RequestUri is { IsAbsoluteUri: true } target && SafeValues.SameOrigin(target, _own)
                ? base.SendAsync(request, cancellationToken)
                : throw new LumoAuthValidationException($"this HttpClient carries a LumoAuth credential and sends only to {SafeValues.Origin(_own)}");
    }

    // ── Accessors ─────────────────────────────────────────────────────

    /// <summary>Where requests go: the custom domain when one is set, otherwise the LumoAuth region URL. No trailing slash.</summary>
    public string BaseUrl { get; }

    /// <summary>The organization's custom domain as <c>https://host[:port]</c>, or null when none is set.</summary>
    public string? CustomDomain { get; }

    public string? OrgId => _orgId;

    /// <summary>
    /// The organization's OAuth and OpenID Connect issuer, the <c>iss</c> of those tokens: the bare
    /// custom domain when one is set, otherwise <c>{BaseUrl}/orgs/{orgId}/api/v1</c>. The AAuth
    /// issuer is not this value on a custom domain: see <see cref="AAuth.AAuthClient.GetIssuerAsync"/>.
    /// </summary>
    /// <exception cref="LumoAuthConfigException">no custom domain and no org ID are configured</exception>
    public string Issuer => CustomDomain ?? BaseUrl + OrgPath("");

    public string? ApiKey => _apiKey;

    /// <summary>Whether the credential of this transport is the key of an API-key agent. The key itself has no accessor.</summary>
    public bool HasAgentApiKey => _agentApiKey is not null;

    /// <summary>The first characters of every agent API key.</summary>
    internal const string AgentApiKeyPrefix = "agk_";

    /// <summary>
    /// The second check for an agent API key, in the one place that every request passes. A key is never a subject
    /// token, an actor token or an assertion, and it never goes to another origin: not in <c>Authorization</c>, not in
    /// <c>X-API-Key</c> and not in a form. The message does not hold the value.
    /// </summary>
    private static void RefuseAgentApiKeyMisuse(bool ownOrigin, IReadOnlyDictionary<string, string?>? form, Dictionary<string, string> headers)
    {
        static bool IsKey(string? value) => value is not null && value.TrimStart().StartsWith(AgentApiKeyPrefix, StringComparison.Ordinal);
        static bool HoldsKey(string? header)
            => header is not null && (IsKey(header) || header.Split(' ', StringSplitOptions.RemoveEmptyEntries).Skip(1).Any(IsKey));
        if (form is not null)
        {
            foreach (var member in new[] { "subject_token", "actor_token", "assertion" })
            {
                if (form.TryGetValue(member, out var value) && IsKey(value))
                {
                    throw new LumoAuthConfigException($"an agent API key cannot be the {member} of a token request: the call needs an OAuth access token");
                }
            }
        }
        if (ownOrigin)
        {
            return;
        }
        if ((headers.TryGetValue("Authorization", out var authorization) && HoldsKey(authorization))
            || (headers.TryGetValue("X-API-Key", out var apiKey) && IsKey(apiKey))
            || (form is not null && form.Values.Any(IsKey)))
        {
            throw new LumoAuthConfigException("an agent API key goes to LumoAuth and to no other server: this request names another origin");
        }
    }

    /// <summary>The DPoP proof signer of this transport, or null (see <see cref="Config.Dpop"/>).</summary>
    public Jose.IDpopProofProvider? Dpop { get; }

    /// <summary>Whether the current bearer token travels with the DPoP scheme: a signer is set and the token type is DPoP or unknown.</summary>
    internal bool BearerIsDpopBound
    {
        get
        {
            if (Dpop is null)
            {
                return false;
            }
            var type = _bearerTokenType?.Invoke();
            return type is null || type.Equals(Jose.DpopProofSigner.Scheme, StringComparison.OrdinalIgnoreCase);
        }
    }

    public HttpClient HttpClient { get; }

    /// <summary>
    /// The HTTP client for the generated API client. For a client that the SDK created, it follows no redirect, sends only
    /// to <see cref="BaseUrl"/>, and has the configured timeout. A client that the application supplied is given as it is.
    /// </summary>
    internal HttpClient GeneratedClientHttpClient { get; }

    /// <summary>Whether the transport created its own <see cref="HttpClient"/> (and so may dispose it).</summary>
    public bool OwnsHttpClient { get; }

    public TimeSpan Timeout { get; }

    /// <summary>The current bearer token from the provider, or null when there is none.</summary>
    public async ValueTask<string?> GetBearerTokenAsync(CancellationToken cancellationToken = default)
    {
        if (_tokenProvider is null)
        {
            return null;
        }
        // Null means that there is no token now. A value that is given and empty is an error: the request would
        // otherwise go out with another credential than the caller meant.
        return SafeValues.ConfiguredCredential(await _tokenProvider(cancellationToken).ConfigureAwait(false), "the access token of the TokenProvider");
    }

    // ── Route resolution ──────────────────────────────────────────────

    /// <summary>
    /// Resolves a route name plus params to a concrete method and path, filling <c>{orgId}</c> from
    /// the client. This is the one place that turns a route into an address: on a custom domain the
    /// path loses its <c>/orgs/{orgId}</c> segment, and no org ID is needed. A route without that
    /// segment keeps its path.
    /// </summary>
    public Routes.Route Resolve(string routeName, IReadOnlyDictionary<string, string>? parameters = null)
    {
        var route = Routes.Get(routeName);
        var filled = parameters is null
            ? new Dictionary<string, string>(StringComparer.Ordinal)
            : new Dictionary<string, string>(parameters, StringComparer.Ordinal);
        foreach (var (name, value) in filled)
        {
            RefuseDotSegment(name, value);
        }
        if (CustomDomain is not null)
        {
            return new Routes.Route(route.Method, Routes.BuildPath(WithoutOrgSegment(route.Path), filled));
        }
        if (route.Path.Contains("{orgId}", StringComparison.Ordinal)
            && (!filled.TryGetValue("orgId", out var org) || string.IsNullOrWhiteSpace(org)))
        {
            if (_orgId is null)
            {
                throw new LumoAuthConfigException(
                    $"org ID is required for \"{routeName}\" - pass OrgId in the options or set LUMOAUTH_ORG_ID");
            }
            RefuseDotSegment("orgId", _orgId);
            filled["orgId"] = _orgId;
        }
        return new Routes.Route(route.Method, Routes.BuildPath(route.Path, filled));
    }

    /// <summary>
    /// Prefixes a path with the organization's API base: <c>/orgs/{orgId}/api/v1</c> on the platform
    /// host, <c>/api/v1</c> on a custom domain.
    /// </summary>
    public string OrgPath(string path)
    {
        if (CustomDomain is not null)
        {
            return WithoutOrgSegment(Routes.OrgScopedPrefix) + path;
        }
        if (_orgId is null)
        {
            throw new LumoAuthConfigException(
                "org ID is required for this call - pass OrgId in the options or set LUMOAUTH_ORG_ID");
        }
        RefuseDotSegment("orgId", _orgId);
        return Routes.BuildPath(Routes.OrgScopedPrefix, new Dictionary<string, string> { ["orgId"] = _orgId }) + path;
    }

    /// <summary>
    /// Refuses <c>.</c> and <c>..</c> as the value of a path parameter. Percent-encoding does not change a dot, so an
    /// HTTP client or a proxy removes such a segment and the request reaches another route.
    /// </summary>
    private static void RefuseDotSegment(string name, string? value)
    {
        if (value is "." or "..")
        {
            throw new LumoAuthValidationException($"the path parameter {name} must not be \".\" or \"..\"");
        }
    }

    /// <summary>A route template without the leading <c>/orgs/{orgId}</c> segment; other templates are returned as they are.</summary>
    private static string WithoutOrgSegment(string template)
    {
        return template.StartsWith(OrgSegment + "/", StringComparison.Ordinal) ? template[OrgSegment.Length..] : template;
    }

    /// <summary>
    /// On a custom domain, a path that the caller wrote in the platform form loses the segment of the
    /// client's own organization. Without a known org ID the path is sent as given: the SDK does
    /// not guess which segment names an organization.
    /// </summary>
    private string OnCustomDomain(string path)
    {
        if (CustomDomain is null || _orgId is null)
        {
            return path;
        }
        var own = "/orgs/" + Routes.PathEncode(_orgId);
        if (!path.StartsWith(own, StringComparison.Ordinal))
        {
            return path;
        }
        // The segment must end there: "/orgs/acme" is not a prefix of "/orgs/acme-corp/...".
        return path.Length == own.Length || path[own.Length] is '/' or '?' ? path[own.Length..] : path;
    }

    // ── Calls ─────────────────────────────────────────────────────────

    /// <summary>Invokes a registry route and decodes the response into <typeparamref name="T"/> (null for no body).</summary>
    public async Task<T?> CallAsync<T>(string routeName, IReadOnlyDictionary<string, string>? parameters, ApiRequest? request, CancellationToken cancellationToken) where T : class
    {
        var route = Resolve(routeName, parameters);
        // An error names the route and not the path, which can hold a token.
        return Json.Convert<T>(await SendElementAsync(route.Method, route.Path, routeName, request, cancellationToken).ConfigureAwait(false), routeName);
    }

    /// <summary>Invokes a registry route and returns the decoded JSON element (null for an empty body).</summary>
    public async Task<JsonElement?> CallElementAsync(string routeName, IReadOnlyDictionary<string, string>? parameters, ApiRequest? request, CancellationToken cancellationToken)
    {
        var route = Resolve(routeName, parameters);
        return await SendElementAsync(route.Method, route.Path, routeName, request, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Sends to a path (joined to the base URL) or an absolute URL and decodes the response.</summary>
    public async Task<T?> SendAsync<T>(string method, string pathOrUrl, ApiRequest? request, CancellationToken cancellationToken) where T : class
    {
        var element = await SendElementAsync(method, pathOrUrl, request, cancellationToken).ConfigureAwait(false);
        return Json.Convert<T>(element, pathOrUrl);
    }

    /// <summary>Sends and returns the decoded JSON element, mapping non-2xx statuses to exceptions.</summary>
    public Task<JsonElement?> SendElementAsync(string method, string pathOrUrl, ApiRequest? request, CancellationToken cancellationToken)
        => SendElementAsync(method, pathOrUrl, pathOrUrl, request, cancellationToken);

    private async Task<JsonElement?> SendElementAsync(string method, string pathOrUrl, string context, ApiRequest? request, CancellationToken cancellationToken)
    {
        using var response = await SendBufferedAsync(method, pathOrUrl, request, cancellationToken).ConfigureAwait(false);
        var body = await ReadBodyAsync(response, cancellationToken).ConfigureAwait(false);
        var status = (int)response.StatusCode;
        if (status is < 200 or >= 300)
        {
            throw ErrorFromResponse(response, body);
        }
        if (status == 204 || IsBlank(body))
        {
            return null;
        }
        try
        {
            return Json.Parse(body, context);
        }
        catch (LumoAuthValidationException e)
        {
            // A 2xx answer that is not JSON, such as the HTML page of a proxy: an answer that cannot be read.
            throw UnreadableAnswer.Error(e.Message, e.InnerException);
        }
    }

    /// <summary>
    /// Performs the request and returns the response untouched: transport failures are wrapped,
    /// HTTP statuses are not interpreted. The caller disposes the response. The timeout ends when the headers are
    /// there, and the body has no size limit: the caller reads it as a stream.
    /// </summary>
    public Task<HttpResponseMessage> SendRawAsync(string method, string pathOrUrl, ApiRequest? request, CancellationToken cancellationToken)
        => SendAttemptsAsync(method, pathOrUrl, request, buffer: false, cancellationToken);

    /// <summary>
    /// <see cref="SendRawAsync"/> for a call whose body the SDK reads itself: the body is in memory when the method
    /// returns. The timeout covers the body too, and an answer above the size limit is refused.
    /// </summary>
    internal Task<HttpResponseMessage> SendBufferedAsync(string method, string pathOrUrl, ApiRequest? request, CancellationToken cancellationToken)
        => SendAttemptsAsync(method, pathOrUrl, request, buffer: true, cancellationToken);

    private async Task<HttpResponseMessage> SendAttemptsAsync(string method, string pathOrUrl, ApiRequest? request, bool buffer, CancellationToken cancellationToken)
    {
        var req = request ?? ApiRequest.Empty();
        var isPath = IsPath(pathOrUrl);
        var target = isPath ? BaseUrl + OnCustomDomain(pathOrUrl) : pathOrUrl;
        if (req.QueryParams.Count > 0)
        {
            target += (target.Contains('?', StringComparison.Ordinal) ? "&" : "?")
                      + FormEncode(req.QueryParams.Select(pair => new KeyValuePair<string, string?>(pair.Key, pair.Value)));
        }

        if (!Uri.TryCreate(target, UriKind.Absolute, out var uri) || uri.Scheme is not ("http" or "https"))
        {
            throw new LumoAuthValidationException("could not build the request: the address is not a valid http(s) URL");
        }
        // The client's credential and the headers that the developer set go to LumoAuth alone. A request for another
        // server is sent only by a call that is made for other servers, and then without them.
        var ownOrigin = IsOwnOrigin(uri);
        if (!ownOrigin && (isPath || !req.AllowsOtherOrigin))
        {
            throw new LumoAuthValidationException(
                $"the address names another server ({uri.Scheme}://{uri.Authority}) than LumoAuth ({BaseUrl}). This client sends its credential only to LumoAuth: "
                + "pass a path that starts with \"/\", or a URL of that origin");
        }

        // W3C Trace Context, decided once for the request: a retry and the token request that this call may cause
        // carry the same trace ID. Only LumoAuth gets a header from the SDK; a header for another host is the caller's.
        TraceContext.BeginCall();
        var explicitTrace = req.HeaderValues.TryGetValue(TraceContext.HeaderName, out var perCall) ? perCall
            : ownOrigin && _headers.TryGetValue(TraceContext.HeaderName, out var preset) && req.SendsDefaultHeader(TraceContext.HeaderName) ? preset : null;
        var traceparent = ownOrigin ? TraceContext.ForRequest(explicitTrace, _traceparentProvider) : TraceContext.Normalize(explicitTrace);

        Credential? credential = null;
        var dpop = Dpop;
        var withProof = false;
        string? nonce = null;
        for (var attempt = 0; ; attempt++)
        {
            // Each attempt applies the client authentication again: a retry carries a new assertion or attestation proof.
            var (form, requestHeaders) = req.ForAttempt();
            var merged = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (var (name, value) in _headers)
            {
                if (ownOrigin && req.SendsDefaultHeader(name))
                {
                    merged[name] = value;
                }
            }
            foreach (var (name, value) in requestHeaders)
            {
                merged[name] = value;
            }
            // A value that is not valid is never sent.
            merged.Remove(TraceContext.HeaderName);
            if (traceparent is not null)
            {
                merged[TraceContext.HeaderName] = traceparent;
            }
            RefuseAgentApiKeyMisuse(ownOrigin, form, merged);
            foreach (var (name, value) in merged)
            {
                if (IsCredentialHeader(name) && !SafeValues.FitsHeader(value))
                {
                    throw new LumoAuthValidationException(SafeValues.BadCredential($"the credential in the {name} header"));
                }
            }
            if (credential is null)
            {
                credential = ownOrigin ? await ResolveCredentialAsync(merged, req, cancellationToken).ConfigureAwait(false) : default(Credential);
                // A DPoP proof goes along with a DPoP-bound bearer token (with ath), and on a token-endpoint style call that asks for one (without).
                withProof = dpop is not null && (credential.Value.DpopBound || req.WantsDpopProof);
            }
            var response = await SendOnceAsync(method, uri, target, req, form, merged, credential.Value, withProof ? dpop : null, nonce, buffer, cancellationToken).ConfigureAwait(false);
            if (!withProof)
            {
                return response;
            }
            var fresh = response.Headers.TryGetValues(Jose.DpopProofSigner.NonceHeader, out var values) ? values.FirstOrDefault() : null;
            if (!string.IsNullOrEmpty(fresh))
            {
                dpop!.SetNonce(target, fresh);
            }
            if (attempt == 0 && !string.IsNullOrEmpty(fresh) && await WantsDpopNonceAsync(response, cancellationToken).ConfigureAwait(false))
            {
                // RFC 9449 §8 and §9: the server asks for a proof with its nonce. One retry, with the same body.
                response.Dispose();
                nonce = fresh;
                continue;
            }
            return response;
        }
    }

    /// <summary>Whether a request goes to LumoAuth: the same scheme, host and port as <see cref="BaseUrl"/>.</summary>
    private bool IsOwnOrigin(Uri target) => Uri.TryCreate(BaseUrl, UriKind.Absolute, out var own) && SafeValues.SameOrigin(own, target);

    private static bool IsCredentialHeader(string name)
        => name.Equals("Authorization", StringComparison.OrdinalIgnoreCase) || name.Equals("X-API-Key", StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// Whether an address is a path (true) or a full URL (false). A path starts with one <c>/</c>, and a full URL with
    /// <c>http://</c> or <c>https://</c>. Every other address is refused: joined to the base URL as text, an address such
    /// as <c>@other.example/x</c> would name another host.
    /// </summary>
    /// <exception cref="LumoAuthValidationException">The address is neither, or it holds a control character or a backslash where a host is read.</exception>
    internal static bool IsPath(string? address)
    {
        const string rule = "a request address is a path that starts with one \"/\", or a full http(s) URL";
        if (string.IsNullOrEmpty(address))
        {
            throw new LumoAuthValidationException(rule + ", and this one is empty");
        }
        foreach (var c in address)
        {
            if (char.IsControl(c))
            {
                throw new LumoAuthValidationException(rule + ", and this one holds a control character");
            }
        }
        var scheme = address.StartsWith("https://", StringComparison.OrdinalIgnoreCase) ? 8 : address.StartsWith("http://", StringComparison.OrdinalIgnoreCase) ? 7 : 0;
        if (scheme > 0)
        {
            var end = address.IndexOfAny(new[] { '/', '?', '#' }, scheme);
            var authority = end < 0 ? address[scheme..] : address[scheme..end];
            if (authority.Length == 0 || authority.Contains('\\', StringComparison.Ordinal))
            {
                throw new LumoAuthValidationException(rule + ", and this one has no host or a backslash in the host");
            }
            return false;
        }
        if (address[0] != '/' || (address.Length > 1 && address[1] is '/' or '\\'))
        {
            throw new LumoAuthValidationException(rule);
        }
        return true;
    }

    /// <summary>The credential of a request: a bearer token (DPoP-bound or not), an API key, or nothing.</summary>
    private readonly record struct Credential(string? Bearer, bool DpopBound, string? ApiKey);

    private async ValueTask<Credential> ResolveCredentialAsync(Dictionary<string, string> present, ApiRequest req, CancellationToken cancellationToken)
    {
        if (req.IsNoAuth || present.ContainsKey("Authorization") || present.ContainsKey("X-API-Key"))
        {
            return default;
        }
        var bearer = await GetBearerTokenAsync(cancellationToken).ConfigureAwait(false);
        if (bearer is not null)
        {
            return new Credential(bearer, BearerIsDpopBound, null);
        }
        if (_agentApiKey is not null)
        {
            // The key of an API-key agent: Bearer, never bound to a proof key. This method runs for LumoAuth's own origin only.
            return new Credential(_agentApiKey, false, null);
        }
        // API keys travel in X-API-Key, leaving Authorization free for bearer tokens. Sending both is a server-side error.
        return new Credential(null, false, _apiKey);
    }

    /// <summary>Whether an answer asks for a DPoP retry with a nonce: 400 <c>use_dpop_nonce</c> (token endpoint) or 401 whose challenge names it.</summary>
    private static async Task<bool> WantsDpopNonceAsync(HttpResponseMessage response, CancellationToken cancellationToken)
    {
        var status = (int)response.StatusCode;
        if (status == 401)
        {
            return response.Headers.WwwAuthenticate.Any(h => h.ToString().Contains(Jose.DpopProofSigner.UseDpopNonce, StringComparison.OrdinalIgnoreCase));
        }
        if (status != 400)
        {
            return false;
        }
        // SendOnceAsync has read the body into memory, so the caller can still read it when this is not a nonce request.
        var body = ParseBody(await response.Content.ReadAsByteArrayAsync(cancellationToken).ConfigureAwait(false));
        return Json.GetString(body, "error") == Jose.DpopProofSigner.UseDpopNonce;
    }

    /// <summary>Sends one attempt. An error names the origin only: a path can hold a token, such as the one of an approval.</summary>
    private async Task<HttpResponseMessage> SendOnceAsync(string method, Uri uri, string target, ApiRequest req, IReadOnlyDictionary<string, string?>? form,
        Dictionary<string, string> merged, Credential credential, Jose.IDpopProofProvider? dpop, string? nonce, bool buffer, CancellationToken cancellationToken)
    {
        using var message = new HttpRequestMessage(new HttpMethod(method.ToUpperInvariant()), uri);
        string? contentType = null;
        if (form is not null)
        {
            message.Content = new StringContent(FormEncode(form), Encoding.UTF8, "application/x-www-form-urlencoded");
            contentType = "application/x-www-form-urlencoded";
        }
        else if (req.RawBody is not null)
        {
            message.Content = new ByteArrayContent(req.RawBody);
            message.Content.Headers.ContentType = new MediaTypeHeaderValue("application/json");
            contentType = "application/json";
        }
        else if (req.HasJsonBody)
        {
            message.Content = new ByteArrayContent(Json.Encode(req.JsonBody));
            message.Content.Headers.ContentType = new MediaTypeHeaderValue("application/json");
            contentType = "application/json";
        }

        message.Headers.TryAddWithoutValidation("Accept", "application/json");
        message.Headers.TryAddWithoutValidation("User-Agent", _userAgent);

        foreach (var (name, value) in merged)
        {
            if (name.Equals("Content-Type", StringComparison.OrdinalIgnoreCase))
            {
                if (contentType is null && message.Content is not null)
                {
                    message.Content.Headers.ContentType = MediaTypeHeaderValue.Parse(value);
                }
                else if (contentType is not null && message.Content is not null
                         && !value.Equals(contentType, StringComparison.OrdinalIgnoreCase))
                {
                    // A caller-supplied type for a raw body (AAuth signs the declared type).
                    message.Content.Headers.ContentType = MediaTypeHeaderValue.Parse(value);
                }
                continue;
            }
            SetHeader(message, name, value);
        }
        if (credential.Bearer is { } bearer)
        {
            if (credential.DpopBound && dpop is not null)
            {
                message.Headers.Authorization = new AuthenticationHeaderValue(Jose.DpopProofSigner.Scheme, bearer);
                SetHeader(message, "DPoP", dpop.CreateProof(method, target, bearer, nonce));
            }
            else
            {
                message.Headers.Authorization = new AuthenticationHeaderValue("Bearer", bearer);
            }
        }
        else if (credential.ApiKey is { } apiKey)
        {
            message.Headers.TryAddWithoutValidation("X-API-Key", apiKey);
        }
        if (dpop is not null && credential.Bearer is null)
        {
            // A token-endpoint style proof: no ath. Client authentication (HTTP Basic, form fields) stays as it is.
            SetHeader(message, "DPoP", dpop.CreateProof(method, target, null, nonce));
        }

        using var timeoutSource = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeoutSource.CancelAfter(req.TimeoutOverride ?? Timeout);
        HttpResponseMessage? response = null;
        try
        {
            response = await HttpClient.SendAsync(message, HttpCompletionOption.ResponseHeadersRead, timeoutSource.Token).ConfigureAwait(false);
            if (buffer || (dpop is not null && (int)response.StatusCode == 400))
            {
                // The same timer runs on: a server that sends its body slowly cannot hold the call longer than the timeout.
                var content = response.Content;
                var body = new ByteArrayContent(await ReadLimitedAsync(content, req.ResponseLimit, uri, timeoutSource.Token).ConfigureAwait(false));
                foreach (var (name, values) in content.Headers)
                {
                    if (!name.Equals("Content-Length", StringComparison.OrdinalIgnoreCase))
                    {
                        body.Headers.TryAddWithoutValidation(name, values);
                    }
                }
                response.Content = body;
                content.Dispose();
            }
            var complete = response;
            response = null;
            return complete;
        }
        catch (OperationCanceledException e) when (!cancellationToken.IsCancellationRequested)
        {
            throw new LumoAuthNetworkException($"the request to {SafeValues.Origin(uri)} timed out after {(req.TimeoutOverride ?? Timeout).TotalSeconds:0.#}s", e);
        }
        catch (HttpRequestException e)
        {
            throw new LumoAuthNetworkException($"the request to {SafeValues.Origin(uri)} failed: {e.Message}", e);
        }
        catch (IOException e)
        {
            throw new LumoAuthNetworkException($"reading the response from {SafeValues.Origin(uri)} failed: {e.Message}", e);
        }
        finally
        {
            response?.Dispose();
        }
    }

    private static void SetHeader(HttpRequestMessage message, string name, string value)
    {
        message.Headers.Remove(name);
        if (!message.Headers.TryAddWithoutValidation(name, value) && message.Content is not null)
        {
            message.Content.Headers.Remove(name);
            message.Content.Headers.TryAddWithoutValidation(name, value);
        }
    }

    /// <summary>Reads a body up to a number of bytes, counted after decompression. A larger body is refused, not cut.</summary>
    /// <exception cref="LumoAuthNetworkException">The body is larger than <paramref name="limit"/>.</exception>
    internal static async Task<byte[]> ReadLimitedAsync(HttpContent content, int limit, Uri? source, CancellationToken cancellationToken)
    {
        await using var stream = await content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
        using var body = new MemoryStream();
        var part = new byte[16 * 1024];
        int count;
        while ((count = await stream.ReadAsync(part, cancellationToken).ConfigureAwait(false)) > 0)
        {
            if (body.Length + count > limit)
            {
                throw new LumoAuthNetworkException($"the answer from {(source is null ? "the server" : SafeValues.Origin(source))} is larger than {limit} bytes, so it was not read", null);
            }
            body.Write(part, 0, count);
        }
        return body.ToArray();
    }

    /// <summary>Reads the whole body, wrapping transport failures mid-stream. A body above 32 MiB is refused.</summary>
    public static async Task<byte[]> ReadBodyAsync(HttpResponseMessage response, CancellationToken cancellationToken)
    {
        try
        {
            return await ReadLimitedAsync(response.Content, MaxResponseBytes, response.RequestMessage?.RequestUri, cancellationToken).ConfigureAwait(false);
        }
        catch (HttpRequestException e)
        {
            throw new LumoAuthNetworkException($"reading the response failed: {e.Message}", e);
        }
        catch (IOException e)
        {
            throw new LumoAuthNetworkException($"reading the response failed: {e.Message}", e);
        }
    }

    // ── Error mapping ─────────────────────────────────────────────────

    /// <summary>Builds the typed exception for a non-2xx response whose body has been read.</summary>
    public static LumoAuthApiException ErrorFromResponse(HttpResponseMessage response, byte[] body)
    {
        var status = (int)response.StatusCode;
        var parsed = ParseBody(body);
        var message = $"HTTP {status} {ReasonPhrase(status)}".TrimEnd();
        string? code = null;
        if (parsed is { ValueKind: JsonValueKind.Object })
        {
            foreach (var key in new[] { "error_description", "message", "detail", "error" })
            {
                var text = Json.GetString(parsed, key);
                if (text is not null)
                {
                    message = text;
                    break;
                }
            }
            foreach (var key in new[] { "code", "error" })
            {
                var text = Json.GetString(parsed, key);
                if (text is not null)
                {
                    code = text;
                    break;
                }
            }
        }
        else if (parsed is { ValueKind: JsonValueKind.String } text && !string.IsNullOrWhiteSpace(text.GetString()))
        {
            var trimmed = text.GetString()!.Trim();
            if (trimmed.Length > 500)
            {
                trimmed = trimmed[..500];
            }
            message = $"HTTP {status} - {trimmed}";
        }
        TimeSpan? retryAfter = status == 429 ? ParseRetryAfter(response.Headers.RetryAfter) : null;
        var error = LumoAuthApiException.Create(status, code, message, parsed, retryAfter);
        if (response.Headers.RetryAfter?.Delta is { } wait && wait >= TimeSpan.Zero && wait.TotalSeconds <= int.MaxValue)
        {
            error.RetryAfterSeconds = (int)wait.TotalSeconds;
        }
        return error;
    }

    /// <summary>Decodes a body: a JSON element when it parses, a string element otherwise, null when empty.</summary>
    internal static JsonElement? ParseBody(byte[] body)
    {
        if (IsBlank(body))
        {
            return null;
        }
        // Try JSON regardless of Content-Type; some endpoints omit it.
        var node = Json.TryParse(body);
        if (node is { } element && element.ValueKind != JsonValueKind.Undefined)
        {
            return element;
        }
        return Json.ToElement(Encoding.UTF8.GetString(body));
    }

    /// <summary>Reads Retry-After as delay-seconds or an HTTP date.</summary>
    internal static TimeSpan? ParseRetryAfter(RetryConditionHeaderValue? value)
    {
        if (value is null)
        {
            return null;
        }
        if (value.Delta is { } delta)
        {
            return delta < TimeSpan.Zero ? null : delta;
        }
        if (value.Date is { } date)
        {
            var delay = date - DateTimeOffset.UtcNow;
            return delay < TimeSpan.Zero ? null : delay;
        }
        return null;
    }

    /// <summary>Reads a raw Retry-After header value (delay-seconds, fractional seconds, or an HTTP date).</summary>
    internal static TimeSpan? ParseRetryAfter(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return null;
        }
        var trimmed = value.Trim();
        if (double.TryParse(trimmed, NumberStyles.Float, CultureInfo.InvariantCulture, out var seconds))
        {
            return seconds < 0 ? null : TimeSpan.FromMilliseconds(seconds * 1000);
        }
        return RetryConditionHeaderValue.TryParse(trimmed, out var header) ? ParseRetryAfter(header) : null;
    }

    internal static string ReasonPhrase(int status) => status switch
    {
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        410 => "Gone",
        422 => "Unprocessable Entity",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "",
    };

    // ── Helpers ───────────────────────────────────────────────────────

    public static string FormEncode(IEnumerable<KeyValuePair<string, string?>> values)
    {
        return string.Join("&", values
            .Where(pair => pair.Value is not null)
            .Select(pair => Uri.EscapeDataString(pair.Key) + "=" + Uri.EscapeDataString(pair.Value!)));
    }

    internal static string? EmptyToNull(string? value) => string.IsNullOrWhiteSpace(value) ? null : value;

    internal static bool IsBlank(byte[] body)
    {
        foreach (var b in body)
        {
            if (b is not ((byte)' ' or (byte)'\n' or (byte)'\r' or (byte)'\t'))
            {
                return false;
            }
        }
        return true;
    }
}

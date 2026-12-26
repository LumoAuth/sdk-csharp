namespace LumoAuth.Internal;

/// <summary>
/// One outbound call. Internal; resources build these.
/// <para>Exactly one body kind applies: <see cref="WithJson"/> is encoded with
/// <c>Content-Type: application/json</c>, <see cref="WithRaw"/> is sent verbatim (AAuth signs exact
/// bytes), <see cref="WithForm"/> is sent URL-encoded (OAuth endpoints).</para>
/// </summary>
public sealed class ApiRequest
{
    private readonly Dictionary<string, string> _query = new(StringComparer.Ordinal);
    private readonly Dictionary<string, string> _headers = new(StringComparer.OrdinalIgnoreCase);

    public static ApiRequest Empty() => new();

    public static ApiRequest Json(object? body) => new ApiRequest().WithJson(body);

    public ApiRequest WithJson(object? body)
    {
        JsonBody = body;
        HasJsonBody = true;
        return this;
    }

    public ApiRequest WithRaw(byte[]? body)
    {
        RawBody = body;
        return this;
    }

    public ApiRequest WithForm(IReadOnlyDictionary<string, string?> form)
    {
        FormBody = form;
        return this;
    }

    public ApiRequest Query(string name, string? value)
    {
        if (value is not null)
        {
            _query[name] = value;
        }
        return this;
    }

    public ApiRequest Header(string name, string? value)
    {
        if (value is not null)
        {
            _headers[name] = value;
        }
        return this;
    }

    public ApiRequest Headers(IEnumerable<KeyValuePair<string, string>>? values)
    {
        if (values is not null)
        {
            foreach (var (name, value) in values)
            {
                _headers[name] = value;
            }
        }
        return this;
    }

    /// <summary>Suppresses credential injection (OAuth token endpoints authenticate through the form body).</summary>
    public ApiRequest NoAuth()
    {
        IsNoAuth = true;
        return this;
    }

    public ApiRequest Timeout(TimeSpan? timeout)
    {
        TimeoutOverride = timeout;
        return this;
    }

    /// <summary>
    /// Client authentication that the transport applies to each attempt of the request, so that a retry (after a
    /// <c>use_dpop_nonce</c> answer) carries a new client assertion or attestation proof: LumoAuth accepts each
    /// <c>jti</c> once. <paramref name="issuer"/> gives the audience of an assertion or a proof.
    /// </summary>
    public ApiRequest WithClientAuthentication(Models.ClientAuthentication client, Func<string> issuer)
    {
        ClientAuth = client ?? throw new ArgumentNullException(nameof(client));
        ClientAuthIssuer = issuer ?? throw new ArgumentNullException(nameof(issuer));
        return this;
    }

    /// <summary>The form and the headers of one attempt: with client authentication, freshly applied.</summary>
    internal (IReadOnlyDictionary<string, string?>? Form, IReadOnlyDictionary<string, string> Headers) ForAttempt()
    {
        if (ClientAuth is null)
        {
            return (FormBody, HeaderValues);
        }
        var form = FormBody is null
            ? new Dictionary<string, string?>(StringComparer.Ordinal)
            : new Dictionary<string, string?>(FormBody, StringComparer.Ordinal);
        var sink = new ApiRequest();
        ClientAuth.ApplyTo(form, sink, ClientAuthIssuer!);
        var headers = new Dictionary<string, string>(_headers, StringComparer.OrdinalIgnoreCase);
        foreach (var (name, value) in sink.HeaderValues)
        {
            headers[name] = value;
        }
        return (form, headers);
    }

    /// <summary>
    /// Adds a DPoP proof without <c>ath</c> when the transport has a DPoP signer: for the token endpoint, PAR and
    /// attestation, so that the issued token or code is bound to the key.
    /// </summary>
    public ApiRequest WithDpopProof()
    {
        WantsDpopProof = true;
        return this;
    }

    /// <summary>
    /// Leaves out the client's default headers that carry a credential (<c>Authorization</c> and <c>X-API-Key</c>),
    /// and with <paramref name="all"/> every default header: for a request whose body holds its only credential, and
    /// for one that goes to another server than LumoAuth. The headers of the request itself are sent.
    /// </summary>
    public ApiRequest WithoutDefaultHeaders(bool all = false)
    {
        OmitsDefaultCredentialHeaders = true;
        OmitsDefaultHeaders = all;
        return this;
    }

    /// <summary>
    /// The request may go to another server than LumoAuth: a resource server that the caller names, or the token
    /// endpoint of another authorization server. It then carries no credential of the client and none of the headers
    /// that the developer set on the client: only what the request itself holds. Without this mark the transport
    /// refuses an address of another origin.
    /// </summary>
    public ApiRequest ForOtherServers()
    {
        AllowsOtherOrigin = true;
        return this;
    }

    internal bool AllowsOtherOrigin { get; private set; }

    /// <summary>The answer is a discovery document, a key set or a metadata document, which has a smaller size limit.</summary>
    internal ApiRequest ForDocument()
    {
        ResponseLimit = HttpTransport.MaxDocumentBytes;
        return this;
    }

    internal int ResponseLimit { get; private set; } = HttpTransport.MaxResponseBytes;

    /// <summary>Whether a default header of the client goes with this request.</summary>
    internal bool SendsDefaultHeader(string name)
    {
        if (OmitsDefaultHeaders)
        {
            return false;
        }
        return !OmitsDefaultCredentialHeaders
               || !(name.Equals("Authorization", StringComparison.OrdinalIgnoreCase) || name.Equals("X-API-Key", StringComparison.OrdinalIgnoreCase));
    }

    internal object? JsonBody { get; private set; }
    internal bool HasJsonBody { get; private set; }
    internal byte[]? RawBody { get; private set; }
    internal IReadOnlyDictionary<string, string?>? FormBody { get; private set; }
    internal IReadOnlyDictionary<string, string> QueryParams => _query;
    internal IReadOnlyDictionary<string, string> HeaderValues => _headers;
    internal bool IsNoAuth { get; private set; }
    internal bool WantsDpopProof { get; private set; }
    internal bool OmitsDefaultCredentialHeaders { get; private set; }
    internal bool OmitsDefaultHeaders { get; private set; }
    internal Models.ClientAuthentication? ClientAuth { get; private set; }
    internal Func<string>? ClientAuthIssuer { get; private set; }
    internal TimeSpan? TimeoutOverride { get; private set; }
}

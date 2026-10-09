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

    internal object? JsonBody { get; private set; }
    internal bool HasJsonBody { get; private set; }
    internal byte[]? RawBody { get; private set; }
    internal IReadOnlyDictionary<string, string?>? FormBody { get; private set; }
    internal IReadOnlyDictionary<string, string> QueryParams => _query;
    internal IReadOnlyDictionary<string, string> HeaderValues => _headers;
    internal bool IsNoAuth { get; private set; }
    internal TimeSpan? TimeoutOverride { get; private set; }
}

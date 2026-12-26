using LumoAuth.Errors;

namespace LumoAuth.Internal;

/// <summary>
/// The shared checks for values that the caller gives: a credential that can go into a header, a value that was given
/// but is empty, and an address that may get a token. No message holds the value.
/// </summary>
internal static class SafeValues
{
    /// <summary>Whether a value can go into an HTTP header as it is: printable ASCII and spaces only.</summary>
    public static bool FitsHeader(string value)
    {
        foreach (var c in value)
        {
            if (c is < ' ' or > '~')
            {
                return false;
            }
        }
        return true;
    }

    /// <summary>What an error says about a credential that <see cref="FitsHeader"/> refuses.</summary>
    public static string BadCredential(string name)
        => $"{name} holds a line break, another control character or a character outside ASCII, so it cannot be sent. Check how the value is read, for example for a newline at its end";

    /// <summary>A configured credential, or null when it was left out.</summary>
    /// <exception cref="LumoAuthConfigException">The value was given and is empty, or it cannot go into a header.</exception>
    public static string? ConfiguredCredential(string? value, string name)
    {
        if (value is null)
        {
            return null;
        }
        if (string.IsNullOrWhiteSpace(value))
        {
            throw new LumoAuthConfigException($"{name} is set and empty. Give it a value, or leave it out (null)");
        }
        return FitsHeader(value) ? value : throw new LumoAuthConfigException(BadCredential(name));
    }

    /// <summary>Refuses a value that was given and is empty. Null means that it was left out.</summary>
    /// <exception cref="LumoAuthValidationException">The value is empty or white space.</exception>
    public static void RefuseBlank(string? value, string name)
    {
        if (value is not null && string.IsNullOrWhiteSpace(value))
        {
            throw new LumoAuthValidationException($"{name} is given and empty. Give it a value, or leave it out (null)");
        }
    }

    /// <summary>A value that the call cannot do without.</summary>
    /// <exception cref="LumoAuthValidationException">The value is null, empty or white space.</exception>
    public static string Required(string? value, string name)
        => string.IsNullOrWhiteSpace(value) ? throw new LumoAuthValidationException($"{name} is required and must not be empty") : value;

    /// <summary>Whether two addresses have the same scheme, host and port.</summary>
    public static bool SameOrigin(Uri a, Uri b)
        => string.Equals(a.Scheme, b.Scheme, StringComparison.OrdinalIgnoreCase)
           && string.Equals(a.IdnHost, b.IdnHost, StringComparison.OrdinalIgnoreCase)
           && a.Port == b.Port;

    /// <summary>Whether a token may go to an address: <c>https</c>, or <c>http</c> on the same machine.</summary>
    public static bool IsSecure(Uri uri)
        => uri.Scheme == Uri.UriSchemeHttps || (uri.Scheme == Uri.UriSchemeHttp && uri.IsLoopback);

    /// <summary>
    /// Refuses an address that must not get a token that the SDK holds: one that is neither LumoAuth's nor on one of the
    /// listed origins. The address often comes from a model or from the result of a tool.
    /// </summary>
    /// <exception cref="LumoAuthValidationException">The address has another origin, or an entry is not an origin.</exception>
    public static void RequireTokenDestination(string address, string baseUrl, IEnumerable<string>? allowedOrigins)
    {
        var listed = (allowedOrigins ?? Array.Empty<string>()).Select(ListedOrigin).ToList();
        if (HttpTransport.IsPath(address))
        {
            return; // joined to the base URL when the request is built
        }
        if (Uri.TryCreate(address, UriKind.Absolute, out var target)
            && ((Uri.TryCreate(baseUrl, UriKind.Absolute, out var own) && SameOrigin(own, target)) || listed.Any(origin => SameOrigin(origin, target))))
        {
            return;
        }
        throw new LumoAuthValidationException(
            "this request has an address outside LumoAuth, so it was not sent: it would carry an access token. "
            + "List the origin in the allowed origins when this API may get the token");
    }

    /// <summary>An entry of a list of origins: a scheme, a host and an optional port, and nothing else.</summary>
    private static Uri ListedOrigin(string? entry)
    {
        var start = entry?.IndexOf("://", StringComparison.Ordinal) ?? -1;
        if (start > 0 && entry!.IndexOfAny(new[] { '/', '?', '#', '@', '\\', '*', ' ', '\t', '\r', '\n' }, start + 3) < 0
            && Uri.TryCreate(entry, UriKind.Absolute, out var origin) && origin.Host.Length > 0 && IsSecure(origin))
        {
            return origin;
        }
        throw new LumoAuthValidationException(
            "an allowed origin must be an origin such as https://api.example.com, without a path (http only on this machine)");
    }

    /// <summary>The scheme, host and port of an address, for a message or an approver.</summary>
    public static string Origin(Uri uri) => uri.Scheme + "://" + uri.Authority;

    /// <summary>Switches off redirects on an HTTP handler that has the setting, below any delegating handlers.</summary>
    public static void RefuseRedirects(HttpMessageHandler? handler)
    {
        while (handler is DelegatingHandler outer)
        {
            handler = outer.InnerHandler;
        }
        switch (handler)
        {
            case SocketsHttpHandler sockets when sockets.AllowAutoRedirect:
                sockets.AllowAutoRedirect = false;
                break;
            case HttpClientHandler client when client.AllowAutoRedirect:
                client.AllowAutoRedirect = false;
                break;
        }
    }
}

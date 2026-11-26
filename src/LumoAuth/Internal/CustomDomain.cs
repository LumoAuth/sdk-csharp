using LumoAuth.Errors;

namespace LumoAuth.Internal;

/// <summary>
/// The value of the <c>CustomDomain</c> option: an organization's own domain, such as
/// <c>auth.acme.com</c>. <see cref="HttpTransport"/> applies it to every address.
/// </summary>
public static class CustomDomain
{
    /// <summary>
    /// Normalizes a custom domain to <c>https://&lt;lower-case host&gt;[:port]</c> without a trailing
    /// slash. The value is a host name or an <c>https://</c> origin; <c>http://</c> is accepted only
    /// for <c>localhost</c>, <c>127.0.0.1</c> and <c>[::1]</c>. Null, empty and blank mean "not
    /// set" and give null.
    /// </summary>
    /// <exception cref="LumoAuthConfigException">the value has a path, a query, a fragment or credentials, or it is not a host name or an origin</exception>
    public static string? Normalize(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return null;
        }
        var text = value.Trim();
        var scheme = "https";
        var schemeEnd = text.IndexOf("://", StringComparison.Ordinal);
        if (schemeEnd >= 0)
        {
            scheme = text[..schemeEnd].ToLowerInvariant();
            text = text[(schemeEnd + 3)..];
        }
        if (scheme is not ("https" or "http"))
        {
            throw Invalid();
        }
        if (text.EndsWith('/'))
        {
            text = text[..^1];
        }
        // What is left must be a host and an optional port: no path, query, fragment or credentials.
        if (text.Length == 0 || text.Any(c => c is '/' or '?' or '#' or '@' or '\\' || char.IsWhiteSpace(c) || char.IsControl(c)))
        {
            throw Invalid();
        }
        if (!Uri.TryCreate(scheme + "://" + text, UriKind.Absolute, out var uri)
            || string.IsNullOrEmpty(uri.Host)
            || uri.UserInfo.Length > 0
            || uri.AbsolutePath != "/"
            || Uri.CheckHostName(uri.Host.Trim('[', ']')) == UriHostNameType.Unknown)
        {
            throw Invalid();
        }
        var host = uri.Host.ToLowerInvariant();
        if (scheme == "http" && host is not ("localhost" or "127.0.0.1" or "[::1]"))
        {
            throw Invalid();
        }
        return scheme + "://" + host + (uri.IsDefaultPort ? "" : ":" + uri.Port.ToString(System.Globalization.CultureInfo.InvariantCulture));
    }

    // The message does not quote the value: a value with credentials would put them in a log.
    private static LumoAuthConfigException Invalid() => new(
        "the custom domain must be a host name or an https:// origin without a path, a query, a fragment or credentials, "
        + "for example \"auth.acme.com\" (http:// only for localhost, 127.0.0.1 and [::1])");
}

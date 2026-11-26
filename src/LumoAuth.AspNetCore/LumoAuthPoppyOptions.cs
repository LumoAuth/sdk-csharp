using LumoAuth.Errors;

namespace LumoAuth.AspNetCore;

/// <summary>
/// Settings for the routes that personal agents call (Personal Agent Protocol), bound from the
/// <c>LumoAuth:Poppy</c> configuration section.
/// <code>
/// "LumoAuth": {
///   "OrgId": "acme-corp",
///   "ClientId": "...",
///   "ClientSecret": "...",
///   "Poppy": { "PublicOrigin": "https://shop.example.com" }
/// }
/// </code>
/// </summary>
public sealed class LumoAuthPoppyOptions
{
    /// <summary>
    /// The address that personal agents call, for example <c>https://shop.example.com</c>. Required.
    /// It may carry a base path (<c>https://example.com/shop</c>). The URL that LumoAuth verifies is
    /// this value followed by the raw path of the request. It is never built from the <c>Host</c> or
    /// <c>X-Forwarded-*</c> headers.
    /// </summary>
    public string? PublicOrigin { get; set; }

    /// <summary>The public origin without trailing slashes.</summary>
    /// <exception cref="LumoAuthConfigException">the origin is missing or is not an absolute http(s) address</exception>
    internal string RequirePublicOrigin()
    {
        const string Hint = "set LumoAuth:Poppy:PublicOrigin to the address that personal agents call, for example \"https://shop.example.com\"";
        if (string.IsNullOrWhiteSpace(PublicOrigin))
        {
            throw new LumoAuthConfigException("a public origin is required for Personal Agent Protocol routes: " + Hint);
        }
        var origin = PublicOrigin.Trim().TrimEnd('/');
        if (!Uri.TryCreate(origin, UriKind.Absolute, out var uri)
            || (uri.Scheme != Uri.UriSchemeHttps && uri.Scheme != Uri.UriSchemeHttp)
            || string.IsNullOrEmpty(uri.Host)
            || uri.UserInfo.Length > 0
            || origin.Contains('?')
            || origin.Contains('#'))
        {
            throw new LumoAuthConfigException("the public origin for Personal Agent Protocol routes must be an absolute http(s) address without a query: " + Hint);
        }
        return origin;
    }
}

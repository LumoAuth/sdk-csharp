using System.Net;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;

namespace LumoAuth.AspNetCore.Authentication;

/// <summary>Settings of the sign-out endpoint of <see cref="LumoAuthSignOutEndpoint.MapLumoAuthSignOut"/>.</summary>
public sealed class LumoAuthSignOutOptions
{
    /// <summary>Where the browser lands after LumoAuth ended its session. Default: <c>/</c>.</summary>
    public string RedirectUri { get; set; } = "/";

    /// <summary>The scheme to sign out of. Default: the default sign-out scheme (LumoAuth's OpenID Connect scheme, which also ends the cookie session).</summary>
    public string? Scheme { get; set; }

    /// <summary>
    /// Other origins (<c>https://host[:port]</c>) whose pages may sign the person out with a POST that carries no
    /// antiforgery token. Empty by default: only the app's own pages can.
    /// </summary>
    public IList<string> AllowedOrigins { get; } = new List<string>();
}

/// <summary>
/// The app's sign-out route, safe against cross-site requests (logout CSRF):
/// <list type="bullet">
/// <item><c>GET</c> signs out at once only when the browser says that the request is not cross-site (<c>Sec-Fetch-Site</c>
/// <c>same-origin</c>, or <c>none</c> for a typed address or a bookmark). Otherwise (a link or an image on another site, or
/// no header) it answers a small page that asks the person to confirm, with a button that posts to the same route; nothing
/// changes until then.</item>
/// <item><c>POST</c> signs out when it carries ASP.NET Core's antiforgery token (the page above has one; a Razor form with
/// the form tag helper too), or comes from one of <see cref="LumoAuthSignOutOptions.AllowedOrigins"/>. Anything else gets
/// 403.</item>
/// </list>
/// The sign-out ends the app's session and LumoAuth's, with <c>id_token_hint</c> (RP-initiated logout).
/// </summary>
public static class LumoAuthSignOutEndpoint
{
    /// <summary>Maps the sign-out route (GET and POST) at <paramref name="pattern"/>.</summary>
    public static IEndpointConventionBuilder MapLumoAuthSignOut(this IEndpointRouteBuilder endpoints, string pattern = "/logout", Action<LumoAuthSignOutOptions>? configure = null)
    {
        ArgumentNullException.ThrowIfNull(endpoints);
        var options = new LumoAuthSignOutOptions();
        configure?.Invoke(options);
        var allowed = options.AllowedOrigins.Select(Origin).ToHashSet(StringComparer.OrdinalIgnoreCase);
        return endpoints.MapMethods(pattern, new[] { HttpMethods.Get, HttpMethods.Post }, async (HttpContext context) =>
        {
            var antiforgery = context.RequestServices.GetRequiredService<IAntiforgery>();
            if (HttpMethods.IsGet(context.Request.Method))
            {
                var site = context.Request.Headers["Sec-Fetch-Site"].ToString();
                if (site is "same-origin" or "none")
                {
                    await SignOutAsync(context, options).ConfigureAwait(false);
                    return;
                }
                await ConfirmationPageAsync(context, antiforgery).ConfigureAwait(false);
                return;
            }
            // "Origin: null" (a sandboxed frame, a no-referrer page, a redirect) is no origin: it never matches the list.
            var origin = context.Request.Headers.Origin.ToString().TrimEnd('/');
            var fromAllowedOrigin = allowed.Count > 0 && origin.Length > 0 && origin != "null" && allowed.Contains(origin);
            if (fromAllowedOrigin || await antiforgery.IsRequestValidAsync(context).ConfigureAwait(false))
            {
                await SignOutAsync(context, options).ConfigureAwait(false);
                return;
            }
            context.Response.StatusCode = StatusCodes.Status403Forbidden;
            context.Response.Headers.CacheControl = "no-store";
        });
    }

    /// <summary>An allowed origin as the browser sends it: <c>scheme://host[:port]</c>, http or https, nothing else.</summary>
    private static string Origin(string value)
    {
        if (!Uri.TryCreate(value, UriKind.Absolute, out var uri) || (uri.Scheme != Uri.UriSchemeHttps && uri.Scheme != Uri.UriSchemeHttp)
            || uri.PathAndQuery != "/" || !string.IsNullOrEmpty(uri.Fragment) || !string.IsNullOrEmpty(uri.UserInfo))
        {
            throw new ArgumentException($"AllowedOrigins: \"{value}\" is not an origin such as https://portal.example.com", nameof(value));
        }
        return uri.GetLeftPart(UriPartial.Authority);
    }

    private static Task SignOutAsync(HttpContext context, LumoAuthSignOutOptions options)
    {
        var properties = new AuthenticationProperties { RedirectUri = options.RedirectUri };
        return string.IsNullOrEmpty(options.Scheme) ? context.SignOutAsync(properties) : context.SignOutAsync(options.Scheme, properties);
    }

    private static async Task ConfirmationPageAsync(HttpContext context, IAntiforgery antiforgery)
    {
        var tokens = antiforgery.GetAndStoreTokens(context);
        var headers = context.Response.Headers;
        headers.CacheControl = "no-store";
        headers["X-Content-Type-Options"] = "nosniff";
        headers["X-Frame-Options"] = "DENY";
        // same-origin, not no-referrer: with no-referrer browsers send "Origin: null" on the page's POST.
        headers["Referrer-Policy"] = "same-origin";
        // No form-action directive: browsers apply it to every redirect after the form is sent, which would block the
        // redirect to LumoAuth's end-session endpoint (the app session would end, LumoAuth's would not).
        headers["Content-Security-Policy"] = "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'";
        context.Response.ContentType = "text/html; charset=utf-8";
        var action = WebUtility.HtmlEncode(context.Request.PathBase + context.Request.Path);
        var field = WebUtility.HtmlEncode(tokens.FormFieldName);
        var value = WebUtility.HtmlEncode(tokens.RequestToken ?? "");
        await context.Response.WriteAsync(
            "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
            + "<title>Sign out</title><style>body{font-family:system-ui,sans-serif;max-width:32rem;margin:4rem auto;padding:0 1rem}</style></head><body>"
            + "<p>Do you want to sign out?</p>"
            + $"<form method=\"post\" action=\"{action}\"><input type=\"hidden\" name=\"{field}\" value=\"{value}\"><button type=\"submit\">Sign out</button></form>"
            + "</body></html>").ConfigureAwait(false);
    }
}

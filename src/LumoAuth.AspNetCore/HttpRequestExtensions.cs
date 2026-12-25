using System.Security.Claims;
using LumoAuth.AAuth;
using Microsoft.AspNetCore.Http;

namespace LumoAuth.AspNetCore;

/// <summary>
/// Adapts an ASP.NET Core request for AAuth proof-of-possession verification:
/// <code>
/// var claims = await AAuthVerifier.VerifyAuthTokenAsync(bearer, await keys.VerifyOptionsAsync("https://api.example.com"));
/// claims.VerifyProofOfPossession(await Request.ToIncomingRequestAsync());
/// </code>
/// The body is read with buffering enabled and rewound, so model binding still sees it.
/// </summary>
public static class LumoAuthHttpRequestExtensions
{
    public static async Task<IncomingRequest> ToIncomingRequestAsync(this HttpRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        byte[]? body = null;
        if (request.ContentLength is > 0 || request.Headers.ContainsKey("Transfer-Encoding"))
        {
            request.EnableBuffering();
            using var buffer = new MemoryStream();
            await request.Body.CopyToAsync(buffer, cancellationToken).ConfigureAwait(false);
            request.Body.Position = 0;
            body = buffer.ToArray();
        }
        var headers = request.Headers.Select(h => new KeyValuePair<string, string>(h.Key, h.Value.ToString()));
        var url = $"{request.Scheme}://{request.Host}{request.PathBase}{request.Path}{request.QueryString}";
        return new IncomingRequest(request.Method, new Uri(url), headers, body);
    }

    /// <summary>The bearer token of a request, or null when the Authorization header is absent or not a bearer credential.</summary>
    public static string? GetBearerToken(this HttpRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        string header = request.Headers.Authorization.ToString();
        return header.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase) && header.Length > 7 ? header[7..].Trim() : null;
    }
}

/// <summary>LumoAuth-specific reads on the signed-in <see cref="ClaimsPrincipal"/>.</summary>
public static class LumoAuthClaimsPrincipalExtensions
{
    /// <summary>The LumoAuth subject (<c>sub</c>) of the principal, or null.</summary>
    public static string? GetLumoAuthSubject(this ClaimsPrincipal principal)
        => principal?.FindFirst(LumoAuthDefaults.NameClaimType)?.Value ?? principal?.FindFirst(ClaimTypes.NameIdentifier)?.Value;

    /// <summary>The agent capability slugs issued to the principal.</summary>
    public static IReadOnlyList<string> GetCapabilities(this ClaimsPrincipal principal)
        => principal?.FindAll(LumoAuthDefaults.CapabilityClaimType).Select(c => c.Value).ToArray() ?? Array.Empty<string>();

    /// <summary>
    /// Whether the principal's capabilities cover a capability. Names match as on the server
    /// (<c>web.search</c> matches <c>web:search</c>; <c>invoices:*</c> covers
    /// <c>invoices:read</c>); see <see cref="AgentCapability.Covers"/>.
    /// </summary>
    public static bool HasCapability(this ClaimsPrincipal principal, string capability)
        => principal is not null && AgentCapability.AnyCovers(principal.GetCapabilities(), capability);

    /// <summary>The scopes of the verified access token that signed the principal in (the bearer scheme issues one <c>scope</c> claim for each).</summary>
    public static IReadOnlyList<string> GetScopes(this ClaimsPrincipal principal)
        => principal?.FindAll(LumoAuthDefaults.ScopeClaimType).SelectMany(c => c.Value.Split(' ', StringSplitOptions.RemoveEmptyEntries)).Distinct(StringComparer.Ordinal).ToArray() ?? Array.Empty<string>();

    /// <summary>Whether the principal's access token carries a scope. Scopes compare exactly, as OAuth compares them.</summary>
    public static bool HasScope(this ClaimsPrincipal principal, string scope)
        => principal is not null && principal.GetScopes().Contains(scope, StringComparer.Ordinal);

    /// <summary>Whether the principal is an agent (carries an <c>agent_id</c>).</summary>
    public static bool IsLumoAgent(this ClaimsPrincipal principal)
        => principal?.FindFirst(LumoAuthDefaults.AgentIdClaimType)?.Value is { Length: > 0 };
}

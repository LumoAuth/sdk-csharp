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
/// The body is read with buffering enabled and rewound, so model binding still sees it. A body above 1 MiB is
/// refused with status 413; the overload with a limit takes a larger one.
/// </summary>
public static class LumoAuthHttpRequestExtensions
{
    /// <summary>The largest body that <see cref="ToIncomingRequestAsync(HttpRequest, CancellationToken)"/> reads: 1 MiB.</summary>
    public const long DefaultMaxBodyBytes = 1024 * 1024;

    /// <summary>The request with its body, up to 1 MiB.</summary>
    /// <exception cref="BadHttpRequestException">The body is larger (status 413).</exception>
    public static Task<IncomingRequest> ToIncomingRequestAsync(this HttpRequest request, CancellationToken cancellationToken = default)
        => ToIncomingRequestAsync(request, DefaultMaxBodyBytes, cancellationToken);

    /// <summary>The request with its body, up to <paramref name="maxBodyBytes"/>. The body is in memory once, so keep the limit low.</summary>
    /// <exception cref="BadHttpRequestException">The body is larger (status 413).</exception>
    public static async Task<IncomingRequest> ToIncomingRequestAsync(this HttpRequest request, long maxBodyBytes, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        byte[]? body = null;
        // An HTTP/2 request can have a body and no length, so only a stated length of zero skips the read.
        if (request.ContentLength is not 0)
        {
            if (request.ContentLength > maxBodyBytes)
            {
                throw TooLarge(maxBodyBytes);
            }
            request.EnableBuffering();
            using var buffer = new MemoryStream();
            var part = new byte[16 * 1024];
            int count;
            while ((count = await request.Body.ReadAsync(part, cancellationToken).ConfigureAwait(false)) > 0)
            {
                if (buffer.Length + count > maxBodyBytes)
                {
                    throw TooLarge(maxBodyBytes);
                }
                buffer.Write(part, 0, count);
            }
            request.Body.Position = 0;
            body = buffer.ToArray();
        }
        var headers = request.Headers.Select(h => new KeyValuePair<string, string>(h.Key, h.Value.ToString()));
        var url = $"{request.Scheme}://{request.Host}{request.PathBase}{request.Path}{request.QueryString}";
        return new IncomingRequest(request.Method, new Uri(url), headers, body);
    }

    private static BadHttpRequestException TooLarge(long limit) => new($"the request body is larger than {limit} bytes", StatusCodes.Status413PayloadTooLarge);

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

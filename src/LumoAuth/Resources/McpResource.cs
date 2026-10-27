using LumoAuth.Errors;
using LumoAuth.Internal;
using LumoAuth.Models;

namespace LumoAuth.Resources;

/// <summary>
/// Exchanges the caller's token for one bound to a secured MCP server (RFC 8693 token exchange).
/// <para>The server ID is the MCP server's https URL, its RFC 8707 resource identifier. The SDK
/// sends it as <c>resource</c> (and as <c>audience</c>), and LumoAuth sets the token's <c>aud</c> from
/// <c>resource</c> only. Plain <c>http</c> works only for localhost and private hosts.</para>
/// <code>
/// string token = await lumo.Mcp.TokenAsync("https://mcp.example.com/mcp");
/// </code>
/// </summary>
public sealed class McpResource
{
    private readonly HttpTransport _http;
    private readonly AuthResource _auth;

    public McpResource(HttpTransport http, AuthResource auth)
    {
        _http = http;
        _auth = auth;
    }

    /// <summary>An access token scoped to one MCP server, exchanging the client's own bearer token (or the given subject token).</summary>
    public async Task<string> TokenAsync(string serverId, string? subjectToken = null, CancellationToken cancellationToken = default)
    {
        return (await TokenDetailedAsync(serverId, subjectToken, cancellationToken).ConfigureAwait(false)).AccessToken;
    }

    /// <summary><see cref="TokenAsync"/> with the full response: lifetime, type, and granted scope.</summary>
    public async Task<McpToken> TokenDetailedAsync(string serverId, string? subjectToken = null, CancellationToken cancellationToken = default)
    {
        ValidateServerId(serverId);
        var token = subjectToken;
        if (string.IsNullOrWhiteSpace(token))
        {
            token = await _http.GetBearerTokenAsync(cancellationToken).ConfigureAwait(false)
                    ?? throw new LumoAuthConfigException("MCP token exchange needs a subject token - authenticate first, or pass one explicitly");
        }
        var response = await _auth.TokenExchangeAsync(new TokenExchangeRequest(token) { Resource = serverId, Audience = serverId }, cancellationToken).ConfigureAwait(false);
        return new McpToken(response.AccessToken, response.TokenType, response.ExpiresIn, response.Scope);
    }

    private static void ValidateServerId(string? serverId)
    {
        const string hint = "the MCP server ID must be the server's https URL (its RFC 8707 resource identifier), e.g. \"https://mcp.example.com/mcp\"";
        if (string.IsNullOrWhiteSpace(serverId))
        {
            throw new LumoAuthValidationException("a server ID is required: " + hint);
        }
        if (!Uri.TryCreate(serverId, UriKind.Absolute, out var uri)
            || (uri.Scheme != Uri.UriSchemeHttps && uri.Scheme != Uri.UriSchemeHttp)
            || string.IsNullOrEmpty(uri.Host)
            || serverId.Contains('#'))
        {
            throw new LumoAuthValidationException($"invalid MCP server ID \"{serverId}\": {hint}");
        }
    }
}

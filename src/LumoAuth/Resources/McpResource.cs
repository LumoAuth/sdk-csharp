using LumoAuth.Errors;
using LumoAuth.Internal;
using LumoAuth.Models;

namespace LumoAuth.Resources;

/// <summary>
/// Exchanges the caller's token for one scoped to a secured MCP server (RFC 8693, with the
/// server id as the audience).
/// <code>
/// string token = await lumo.Mcp.TokenAsync("urn:mcp:financial-data");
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
        if (string.IsNullOrWhiteSpace(serverId))
        {
            throw new LumoAuthValidationException("a server ID is required (the MCP server's audience, e.g. \"urn:mcp:financial-data\")");
        }
        var token = subjectToken;
        if (string.IsNullOrWhiteSpace(token))
        {
            token = await _http.GetBearerTokenAsync(cancellationToken).ConfigureAwait(false)
                    ?? throw new LumoAuthConfigException("MCP token exchange needs a subject token - authenticate first, or pass one explicitly");
        }
        var response = await _auth.TokenExchangeAsync(new TokenExchangeRequest(token) { Audience = serverId }, cancellationToken).ConfigureAwait(false);
        return new McpToken(response.AccessToken, response.TokenType, response.ExpiresIn, response.Scope);
    }
}

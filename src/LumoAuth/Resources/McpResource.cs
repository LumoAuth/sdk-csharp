using System.Text.Json;
using LumoAuth.Errors;
using LumoAuth.Internal;
using LumoAuth.Models;

namespace LumoAuth.Resources;

/// <summary>
/// MCP support: tokens for one MCP server, and per-tool checks.
/// <para><see cref="TokenAsync"/> exchanges the caller's token for one bound to a secured MCP server
/// (RFC 8693 token exchange). The token names exactly one MCP server. The server ID is the
/// server's registered Resource URI (its RFC 8707 resource identifier), and the SDK sends it as
/// <c>resource</c> (and as <c>audience</c>, which LumoAuth ignores). LumoAuth sets the token's <c>aud</c> from <c>resource</c> only. The token works only at
/// that MCP server, and LumoAuth's own API rejects it. With a DPoP signer in the client's options the exchange
/// carries a proof and the token is bound to its key (<c>TokenType == "DPoP"</c>), as a server that requires DPoP
/// needs. Plain <c>http</c> works only for localhost and private hosts. <see cref="Mcp.McpAuthHandler"/> puts the
/// token on the requests of the official MCP SDK.</para>
/// <code>
/// string token = await lumo.Mcp.TokenAsync("https://mcp.example.com/mcp");
/// </code>
/// <para><see cref="AuthorizeToolAsync"/> is for the MCP server itself. The server asks with its own
/// client-credentials token (scope <c>mcp:authorize</c>) and never forwards the caller's token.</para>
/// <code>
/// McpToolDecision decision = await lumo.Mcp.AuthorizeToolAsync("mcp_0123456789abcdef01234567", McpSubjectType.User, sub, "search_web");
/// if (!decision.Allowed) { /* refuse the tool call */ }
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

    /// <summary>
    /// An access token for one MCP server, exchanging the client's own bearer token (or the given
    /// subject token). The token works only at that MCP server; LumoAuth's own API rejects it.
    /// </summary>
    /// <param name="serverId">The MCP server's registered Resource URI, for example <c>https://mcp.example.com/mcp</c>.</param>
    /// <param name="subjectToken">The token to exchange; defaults to the client's bearer token.</param>
    /// <param name="cancellationToken">Cancels the request.</param>
    public async Task<string> TokenAsync(string serverId, string? subjectToken = null, CancellationToken cancellationToken = default)
    {
        return (await TokenDetailedAsync(serverId, subjectToken, cancellationToken).ConfigureAwait(false)).AccessToken;
    }

    /// <summary><see cref="TokenAsync"/> with the full response: lifetime, type, and granted scope.</summary>
    public async Task<McpToken> TokenDetailedAsync(string serverId, string? subjectToken = null, CancellationToken cancellationToken = default)
    {
        ValidateServerId(serverId);
        SafeValues.RefuseBlank(subjectToken, nameof(subjectToken));
        var token = subjectToken;
        if (token is null)
        {
            if (_http.HasAgentApiKey)
            {
                throw new LumoAuthConfigException(
                    "an MCP token needs an access token of the agent, and this agent has an API key and no access token. "
                    + "Give the agent a private key or an enrollment, or pass the subject token of the user");
            }
            token = await _http.GetBearerTokenAsync(cancellationToken).ConfigureAwait(false)
                    ?? throw new LumoAuthConfigException("MCP token exchange needs a subject token - authenticate first, or pass one explicitly");
        }
        var response = await _auth.TokenExchangeAsync(new TokenExchangeRequest(token) { Resource = serverId, Audience = serverId }, cancellationToken).ConfigureAwait(false);
        return new McpToken(response.AccessToken, response.TokenType, response.ExpiresIn, response.Scope);
    }

    /// <summary>
    /// Asks whether a caller may run one tool on a registered MCP server. The MCP server calls this
    /// after it has verified the caller's token.
    /// <para>The client must authenticate with the MCP server's own client-credentials token, with
    /// scope <c>mcp:authorize</c>, and its client must be a tool authorizer of the server. Never pass
    /// the caller's token: the MCP specification forbids token passthrough.</para>
    /// <para>A deny comes back as a result with <see cref="McpToolDecision.Allowed"/> set to false. It
    /// does not throw. Other 403 responses, such as <c>insufficient_scope</c> or <c>forbidden</c>,
    /// throw <see cref="LumoAuthPermissionDeniedException"/>.</para>
    /// </summary>
    /// <param name="serverId">The registered MCP server ID, for example <c>mcp_0123456789abcdef01234567</c>. Not the resource URI.</param>
    /// <param name="subjectType"><see cref="McpSubjectType.User"/> or <see cref="McpSubjectType.Agent"/>.</param>
    /// <param name="subjectId">The <c>sub</c> of the verified MCP token. For an agent, the agent ID works too.</param>
    /// <param name="tool">The tool name.</param>
    /// <param name="cancellationToken">Cancels the request.</param>
    /// <exception cref="LumoAuthValidationException">an argument is empty or malformed; no request is sent</exception>
    public async Task<McpToolDecision> AuthorizeToolAsync(string serverId, string subjectType, string subjectId, string tool, CancellationToken cancellationToken = default)
    {
        if (subjectType is not (McpSubjectType.User or McpSubjectType.Agent))
        {
            throw new LumoAuthValidationException($"subject type must be \"user\" or \"agent\", got \"{subjectType}\"");
        }
        if (string.IsNullOrWhiteSpace(subjectId))
        {
            throw new LumoAuthValidationException("a subject ID is required");
        }
        ValidateToolTarget(serverId, tool);
        var body = new Dictionary<string, object?>(StringComparer.Ordinal)
        {
            ["subject"] = new Dictionary<string, object?>(StringComparer.Ordinal) { ["type"] = subjectType, ["id"] = subjectId },
            ["tool"] = tool,
        };
        var parameters = new Dictionary<string, string>(StringComparer.Ordinal) { ["serverId"] = serverId };
        var element = await DecisionAsync(_http, Routes.McpAuthorizeTool, parameters, body, cancellationToken).ConfigureAwait(false);
        return Json.Convert<McpToolDecision>(element, Routes.McpAuthorizeTool)
               ?? throw new LumoAuthValidationException("the MCP tool authorize endpoint returned no body");
    }

    /// <summary>
    /// Checks the server ID and tool name of a per-tool check: both non-empty, neither containing
    /// <c>/</c>, <c>:</c>, <c>#</c>, <c>*</c> or a control character, and each at most 80 bytes as UTF-8. A space is
    /// allowed. The SDK never cuts a name.
    /// </summary>
    internal static void ValidateToolTarget(string? serverId, string? tool)
    {
        if (string.IsNullOrWhiteSpace(serverId))
        {
            throw new LumoAuthValidationException("an MCP server ID is required (the registered ID, for example \"mcp_0123456789abcdef01234567\")");
        }
        if (serverId.IndexOfAny(ReservedToolChars) >= 0)
        {
            throw new LumoAuthValidationException($"invalid MCP server ID \"{serverId}\": pass the registered server ID, not its URL; it must not contain '/', ':', '#' or '*'");
        }
        if (string.IsNullOrWhiteSpace(tool))
        {
            throw new LumoAuthValidationException("a tool name is required");
        }
        // Every character of the Unicode category Cc: U+0000 to U+001F and U+007F to U+009F. The message does not repeat the value.
        if (serverId.Any(char.IsControl))
        {
            throw new LumoAuthValidationException("the MCP server ID contains a control character, such as a line break or a tab");
        }
        if (tool.Any(char.IsControl))
        {
            throw new LumoAuthValidationException("the tool name contains a control character, such as a line break or a tab");
        }
        if (tool.IndexOfAny(ReservedToolChars) >= 0)
        {
            throw new LumoAuthValidationException($"invalid tool name \"{tool}\": it must not contain '/', ':', '#' or '*'");
        }
        // LumoAuth counts the bytes of the UTF-8 text, so a name with letters outside ASCII is full sooner.
        if (System.Text.Encoding.UTF8.GetByteCount(tool) > MaxToolBytes)
        {
            throw new LumoAuthValidationException($"the tool name is {System.Text.Encoding.UTF8.GetByteCount(tool)} bytes long as UTF-8; the limit is {MaxToolBytes}");
        }
        if (System.Text.Encoding.UTF8.GetByteCount(serverId) > MaxToolBytes)
        {
            throw new LumoAuthValidationException($"the MCP server ID is longer than {MaxToolBytes} bytes as UTF-8");
        }
    }

    /// <summary>
    /// Calls a per-tool route and returns the decision body. A 403 whose JSON body has
    /// <c>"allowed": false</c> is a deny decision and is returned. Every other error status throws as usual.
    /// </summary>
    internal static async Task<JsonElement?> DecisionAsync(HttpTransport http, string route, IReadOnlyDictionary<string, string>? parameters, object body, CancellationToken cancellationToken, string? traceparent = null)
    {
        try
        {
            return await http.CallElementAsync(route, parameters, ApiRequest.Json(body).Header("traceparent", traceparent), cancellationToken).ConfigureAwait(false);
        }
        catch (LumoAuthPermissionDeniedException e) when (e.StatusCode == 403
                                                          && e.Body is { ValueKind: JsonValueKind.Object } denied
                                                          && denied.TryGetProperty("allowed", out var allowed)
                                                          && allowed.ValueKind == JsonValueKind.False)
        {
            return denied;
        }
    }

    private const int MaxToolBytes = 80;

    private static readonly char[] ReservedToolChars = { '/', ':', '#', '*' };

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

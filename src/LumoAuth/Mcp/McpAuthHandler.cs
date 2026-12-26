using System.Net;
using System.Net.Http.Headers;
using System.Text.Json;
using System.Text.RegularExpressions;
using LumoAuth.Errors;
using LumoAuth.Internal;
using LumoAuth.Jose;
using LumoAuth.Models;

namespace LumoAuth.Mcp;

/// <summary>Settings of a <see cref="McpAuthHandler"/>.</summary>
public sealed record McpAuthHandlerOptions
{
    /// <summary>Renew the MCP token this long before it expires. Default: 60 seconds.</summary>
    public TimeSpan RenewBefore { get; init; } = TimeSpan.FromSeconds(60);

    /// <summary>The clock. Default: the system clock.</summary>
    public TimeProvider? TimeProvider { get; init; }
}

/// <summary>
/// The HTTP layer that LumoAuth adds to the official MCP SDK for .NET (<c>ModelContextProtocol</c>): a
/// <see cref="DelegatingHandler"/> for the <see cref="HttpClient"/> of its HTTP transport. It is not an MCP client.
/// <code>
/// using var agent = LumoAgent.FromEnvironment();                    // add Dpop = DpopProofSigner.Generate() for "Require DPoP"
/// using var http = McpAuthHandler.CreateHttpClient(agent, "https://mcp.example.com/mcp");
/// var transport = new HttpClientTransport(new HttpClientTransportOptions { Endpoint = new Uri("https://mcp.example.com/mcp") }, http);
/// await using var mcp = await McpClient.CreateAsync(transport);
/// var tools = await mcp.ListToolsAsync();
/// </code>
/// For every request it
/// <list type="bullet">
/// <item>gets the agent's MCP token for the resource (a token exchange with <c>resource</c>), keeps it, and renews it a
/// minute before it expires;</item>
/// <item>sends it as <c>Authorization: Bearer</c>, or for a DPoP-bound token as <c>Authorization: DPoP</c> with a new
/// proof (<c>ath</c>, and the server's nonce after a <c>use_dpop_nonce</c> answer, retried once);</item>
/// <item>on a 401 whose <c>WWW-Authenticate</c> names <c>resource_metadata</c>, reads that document once (only from the MCP
/// server's own origin). When its <c>resource</c> is the configured one, it gets a new token and sends the request once
/// more; when it names another resource, it sends nothing more, so no token for another server ever goes to this one.</item>
/// </list>
/// The token goes only to the origin (scheme, host and port) of the resource. A request to another origin throws
/// <see cref="LumoAuthValidationException"/> before a token is asked for, and no redirect is followed: the handler
/// switches redirects off on its inner <see cref="SocketsHttpHandler"/> or <see cref="HttpClientHandler"/>.
/// The token never appears in a log or in <see cref="object.ToString"/>.
/// </summary>
public sealed class McpAuthHandler : DelegatingHandler
{
    private static readonly Regex ResourceMetadataPattern = new("resource_metadata=\"([^\"]+)\"", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    private readonly Func<string, CancellationToken, Task<McpToken>> _tokens;
    private readonly IDpopProofProvider? _dpop;
    private readonly McpAuthHandlerOptions _options;
    private readonly TimeProvider _time;
    private readonly Uri _resourceUri;
    private volatile bool _redirectsOff;
    private readonly SemaphoreSlim _lock = new(1, 1);
    private McpToken? _token;
    private DateTimeOffset _renewAt = DateTimeOffset.MinValue;
    private int _metadataState; // 0 not read, 1 matches, 2 another resource

    /// <summary>A handler that gets tokens for <paramref name="resource"/> from <paramref name="agent"/> (and signs proofs with its DPoP signer).</summary>
    public McpAuthHandler(LumoAgent agent, string resource, McpAuthHandlerOptions? options = null)
        : this((r, ct) => (agent ?? throw new ArgumentNullException(nameof(agent))).Mcp.TokenDetailedAsync(r, null, ct), resource, agent?.Dpop, options)
    {
        agent?.RequireOAuthCredential("McpAuthHandler");
    }

    /// <summary>
    /// A handler over any source of MCP tokens, for example <c>(r, ct) =&gt; lumo.Mcp.TokenDetailedAsync(r, userToken, ct)</c>
    /// for a user's delegated token. Pass the <paramref name="dpop"/> signer that the tokens are bound to.
    /// </summary>
    public McpAuthHandler(Func<string, CancellationToken, Task<McpToken>> tokenSource, string resource, IDpopProofProvider? dpop = null, McpAuthHandlerOptions? options = null)
    {
        _tokens = tokenSource ?? throw new ArgumentNullException(nameof(tokenSource));
        if (string.IsNullOrWhiteSpace(resource) || !Uri.TryCreate(resource, UriKind.Absolute, out var parsed) || (parsed.Scheme != Uri.UriSchemeHttps && parsed.Scheme != Uri.UriSchemeHttp))
        {
            throw new LumoAuthConfigException("the resource must be the MCP server's resource URI, for example https://mcp.example.com/mcp");
        }
        Resource = resource;
        _resourceUri = parsed;
        _dpop = dpop;
        _options = options ?? new McpAuthHandlerOptions();
        _time = _options.TimeProvider ?? TimeProvider.System;
    }

    /// <summary>An <see cref="HttpClient"/> with this handler in front of <paramref name="inner"/> (default: a new <see cref="SocketsHttpHandler"/>). It follows no redirect.</summary>
    public static HttpClient CreateHttpClient(LumoAgent agent, string resource, HttpMessageHandler? inner = null, McpAuthHandlerOptions? options = null)
        => new(new McpAuthHandler(agent, resource, options) { InnerHandler = inner ?? new SocketsHttpHandler() });

    /// <summary>The MCP server's resource URI: the <c>aud</c> of the tokens.</summary>
    public string Resource { get; }

    /// <summary>The protected resource metadata that a 401 pointed to, once it was read; otherwise null.</summary>
    public JsonElement? ResourceMetadata { get; private set; }

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (request.RequestUri is not { IsAbsoluteUri: true } target || !SafeValues.SameOrigin(target, _resourceUri))
        {
            throw new LumoAuthValidationException(
                $"this HttpClient sends the MCP token only to {SafeValues.Origin(_resourceUri)}, the origin of its resource. Use another HttpClient for other servers");
        }
        RefuseRedirects();
        if (request.Content is not null)
        {
            // The request may go out twice (a nonce or a new token), so its body must be readable twice.
            await request.Content.LoadIntoBufferAsync().ConfigureAwait(false);
        }
        var token = await TokenAsync(forceNew: false, cancellationToken).ConfigureAwait(false);
        var response = await SendWithTokenAsync(request, token, null, cancellationToken).ConfigureAwait(false);
        if (response.StatusCode != HttpStatusCode.Unauthorized)
        {
            return response;
        }
        var challenge = string.Join(", ", response.Headers.WwwAuthenticate.Select(h => h.ToString()));
        if (IsDpop(token) && challenge.Contains(DpopProofSigner.UseDpopNonce, StringComparison.OrdinalIgnoreCase)
            && response.Headers.TryGetValues(DpopProofSigner.NonceHeader, out var nonces) && nonces.FirstOrDefault() is { Length: > 0 } nonce)
        {
            response.Dispose();
            return await SendWithTokenAsync(request, token, nonce, cancellationToken).ConfigureAwait(false);
        }
        if (!await MetadataAllowsRetryAsync(request.RequestUri, challenge, cancellationToken).ConfigureAwait(false))
        {
            return response;
        }
        response.Dispose();
        token = await TokenAsync(forceNew: true, cancellationToken).ConfigureAwait(false);
        return await SendWithTokenAsync(request, token, null, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>A redirect would take the token or the body to an address that nobody checked.</summary>
    private void RefuseRedirects()
    {
        if (_redirectsOff)
        {
            return;
        }
        try
        {
            SafeValues.RefuseRedirects(InnerHandler);
        }
        catch (InvalidOperationException e)
        {
            throw new LumoAuthConfigException("the inner handler of McpAuthHandler follows redirects and was used before, so this cannot be changed: set AllowAutoRedirect = false on it", e);
        }
        _redirectsOff = true;
    }

    private bool IsDpop(McpToken token)
        => _dpop is not null && string.Equals(token.TokenType, DpopProofSigner.Scheme, StringComparison.OrdinalIgnoreCase);

    private async Task<HttpResponseMessage> SendWithTokenAsync(HttpRequestMessage request, McpToken token, string? nonce, CancellationToken cancellationToken)
    {
        if (!SafeValues.FitsHeader(token.AccessToken))
        {
            throw new LumoAuthValidationException(SafeValues.BadCredential("the MCP token"));
        }
        request.Headers.Remove("DPoP");
        if (IsDpop(token))
        {
            request.Headers.Authorization = new AuthenticationHeaderValue(DpopProofSigner.Scheme, token.AccessToken);
            request.Headers.TryAddWithoutValidation("DPoP", _dpop!.CreateProof(request.Method.Method, request.RequestUri!.ToString(), token.AccessToken, nonce));
        }
        else
        {
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token.AccessToken);
        }
        var response = await base.SendAsync(request, cancellationToken).ConfigureAwait(false);
        if (_dpop is not null && response.Headers.TryGetValues(DpopProofSigner.NonceHeader, out var values) && values.FirstOrDefault() is { Length: > 0 } fresh)
        {
            _dpop.SetNonce(request.RequestUri!.ToString(), fresh);
        }
        return response;
    }

    private async Task<McpToken> TokenAsync(bool forceNew, CancellationToken cancellationToken)
    {
        if (!forceNew && _token is { } cached && _time.GetUtcNow() < _renewAt)
        {
            return cached;
        }
        await _lock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (!forceNew && _token is { } again && _time.GetUtcNow() < _renewAt)
            {
                return again;
            }
            var fresh = await _tokens(Resource, cancellationToken).ConfigureAwait(false);
            var lifetime = TimeSpan.FromSeconds(fresh.ExpiresIn > 0 ? fresh.ExpiresIn : 300);
            var renewBefore = _options.RenewBefore < lifetime ? _options.RenewBefore : lifetime / 2;
            _token = fresh;
            _renewAt = _time.GetUtcNow() + lifetime - renewBefore;
            return fresh;
        }
        finally
        {
            _lock.Release();
        }
    }

    /// <summary>
    /// Reads the protected resource metadata of a 401 once (RFC 9728), from the MCP server's own origin only. True when a
    /// retry with a new token is safe: the metadata names the configured resource, or the challenge names no metadata.
    /// </summary>
    private async Task<bool> MetadataAllowsRetryAsync(Uri? requestUri, string challenge, CancellationToken cancellationToken)
    {
        var match = ResourceMetadataPattern.Match(challenge);
        if (!match.Success)
        {
            return _metadataState != 2;
        }
        if (_metadataState != 0)
        {
            return _metadataState == 1;
        }
        _metadataState = 2;
        if (requestUri is null || !Uri.TryCreate(match.Groups[1].Value, UriKind.Absolute, out var metadataUri)
            || !string.Equals(metadataUri.GetLeftPart(UriPartial.Authority), requestUri.GetLeftPart(UriPartial.Authority), StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }
        using var metadataRequest = new HttpRequestMessage(HttpMethod.Get, metadataUri);
        metadataRequest.Headers.Accept.ParseAdd("application/json");
        using var answer = await base.SendAsync(metadataRequest, cancellationToken).ConfigureAwait(false);
        if (!answer.IsSuccessStatusCode)
        {
            return false;
        }
        byte[] document;
        try
        {
            document = await HttpTransport.ReadLimitedAsync(answer.Content, HttpTransport.MaxDocumentBytes, metadataUri, cancellationToken).ConfigureAwait(false);
        }
        catch (LumoAuthNetworkException)
        {
            return false;
        }
        var metadata = Json.TryParse(document);
        ResourceMetadata = metadata;
        var resource = Json.GetString(metadata, "resource");
        if (resource is not null && resource.TrimEnd('/') == Resource.TrimEnd('/'))
        {
            _metadataState = 1;
            return true;
        }
        return false;
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            _lock.Dispose();
        }
        base.Dispose(disposing);
    }

    public override string ToString() => $"McpAuthHandler {{ Resource = {Resource}, Dpop = {(_dpop is null ? "absent" : "present")} }}";
}

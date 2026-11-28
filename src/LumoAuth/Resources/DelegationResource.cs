using System.Text.Json;
using LumoAuth.Errors;
using LumoAuth.Internal;
using LumoAuth.Models;

namespace LumoAuth.Resources;

/// <summary>
/// The RFC 8693 delegation primitives: the raw operations behind the Chain of Agency. For
/// session-tracked delegation with consent handling and refresh use <see cref="DelegationChain"/>,
/// which wraps this.
/// </summary>
public sealed class DelegationResource
{
    /// <summary>
    /// The most actors that a delegated token may carry: LumoAuth refuses an exchange whose <c>act</c> chain would
    /// nest more deeply (400 <c>invalid_request</c>, "Delegation chain too deep").
    /// </summary>
    public const int MaxDelegationDepth = 5;

    private readonly AuthResource _auth;

    public DelegationResource(AuthResource auth)
    {
        _auth = auth;
    }

    /// <summary>The URL where a user grants an agent delegated access. Requests offline access so the agent receives a refresh token.</summary>
    public string ConsentUrl(ConsentUrlRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        return _auth.AuthorizationUrl(new AuthorizationUrlRequest(request.ClientId, request.RedirectUri)
        {
            Scope = ModelHelpers.JoinScopes(request.Scopes),
            State = request.State,
            Prompt = "consent",
            AccessType = "offline",
        });
    }

    /// <summary>Trades a consent callback code for the user's tokens.</summary>
    public Task<TokenResponse> ExchangeCodeAsync(CodeExchangeRequest request, CancellationToken cancellationToken = default)
        => _auth.ExchangeCodeAsync(request, cancellationToken);

    /// <summary>Refreshes a user's delegated access token.</summary>
    public Task<TokenResponse> RefreshUserTokenAsync(RefreshTokenRequest request, CancellationToken cancellationToken = default)
        => _auth.RefreshTokenAsync(request, cancellationToken);

    /// <summary>
    /// Combines a subject token (the user) with an actor token (the agent) into a delegated token
    /// whose <c>act</c> claim records the chain. The token is bound to the acting agent; use
    /// <see cref="ExchangeForResourceAsync"/> to bind it to the API it will be sent to.
    /// </summary>
    public Task<TokenResponse> ExchangeAsync(string subjectToken, string actorToken, IEnumerable<string>? scopes = null, CancellationToken cancellationToken = default)
        => ExchangeForResourceAsync(subjectToken, actorToken, null, scopes, cancellationToken);

    /// <summary>
    /// <see cref="ExchangeAsync"/> with an RFC 8707 resource indicator: the https URL in
    /// <paramref name="resource"/> becomes the delegated token's <c>aud</c>.
    /// </summary>
    public Task<TokenResponse> ExchangeForResourceAsync(string subjectToken, string actorToken, string? resource, IEnumerable<string>? scopes = null, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(subjectToken))
        {
            throw new LumoAuthValidationException("a subject token is required");
        }
        if (string.IsNullOrWhiteSpace(actorToken))
        {
            throw new LumoAuthValidationException("an actor token is required");
        }
        return _auth.TokenExchangeAsync(new TokenExchangeRequest(subjectToken)
        {
            ActorToken = actorToken,
            Resource = resource,
            Scopes = scopes?.ToArray() ?? Array.Empty<string>(),
        }, cancellationToken);
    }

    /// <summary>Invalidates a delegation's refresh token, and with it every token derived from it.</summary>
    public Task RevokeAsync(RevokeRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        var effective = request.TokenTypeHint is null ? request with { TokenTypeHint = RevokeRequest.HintRefreshToken } : request;
        return _auth.RevokeAsync(effective, cancellationToken);
    }

    /// <summary>
    /// The <c>sub</c> of each nested <c>act</c> claim in a delegated JWT, outermost first. Decoded
    /// WITHOUT signature verification: display and audit only.
    /// </summary>
    public static IReadOnlyList<string> ParseActorChain(string token)
    {
        var claims = DecodeJwtPayload(token);
        var actors = new List<string>();
        JsonElement? act = claims.TryGetValue("act", out var first) ? first : null;
        while (act is { ValueKind: JsonValueKind.Object } map)
        {
            var sub = Json.GetString(map, "sub");
            if (sub is not null)
            {
                actors.Add(sub);
            }
            act = map.TryGetProperty("act", out var next) ? next : null;
        }
        return actors;
    }

    /// <summary>A JWT's <c>sub</c> claim. Decoded WITHOUT signature verification: display and audit only.</summary>
    public static string? TokenSubject(string token)
    {
        return DecodeJwtPayload(token).TryGetValue("sub", out var sub) && sub.ValueKind == JsonValueKind.String ? ModelHelpers.BlankToNull(sub.GetString()) : null;
    }

    /// <summary>Base64url-decodes a JWT's claims segment WITHOUT verifying the signature.</summary>
    public static IReadOnlyDictionary<string, JsonElement> DecodeJwtPayload(string? token)
    {
        if (token is null)
        {
            throw new LumoAuthValidationException("not a JWT: expected at least two dot-separated segments");
        }
        var parts = token.Split('.');
        if (parts.Length < 2)
        {
            throw new LumoAuthValidationException("not a JWT: expected at least two dot-separated segments");
        }
        byte[] decoded;
        try
        {
            decoded = Base64Url.Decode(parts[1]);
        }
        catch (FormatException e)
        {
            throw new LumoAuthValidationException($"could not base64url-decode the JWT payload: {e.Message}", e);
        }
        return Json.ToDictionary(Json.Parse(decoded, "JWT payload"));
    }
}

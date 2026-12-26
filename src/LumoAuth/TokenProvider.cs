namespace LumoAuth;

/// <summary>
/// Supplies the bearer token for a request. It is called once per request, so an implementation
/// can refresh transparently; returning null means "no bearer token", and the client falls back
/// to its API key. An empty string is an error, and so is a value with a line break or a character outside ASCII.
/// <code>
/// var lumo = new LumoAuthClient(new LumoAuthOptions
/// {
///     TokenProvider = ct => tokenCache.GetAccessTokenAsync(ct),
/// });
/// </code>
/// </summary>
public delegate ValueTask<string?> TokenProvider(CancellationToken cancellationToken);

/// <summary>Factories for common <see cref="TokenProvider"/> shapes.</summary>
public static class TokenProviders
{
    /// <summary>A provider for a token that never changes.</summary>
    public static TokenProvider Fixed(string? token) => _ => new ValueTask<string?>(token);

    /// <summary>A provider over a synchronous function.</summary>
    public static TokenProvider FromFunc(Func<string?> token) => _ => new ValueTask<string?>(token());
}

/// <summary>
/// The minimal contract the JIT and delegation helpers need: where the instance lives, which org
/// it belongs to, and a bearer token that stays fresh. <see cref="LumoAgent"/> satisfies it.
/// </summary>
public interface ITokenSource
{
    string BaseUrl { get; }

    string? OrgId { get; }

    /// <summary>
    /// The organization's custom domain, or null. When it is set, requests go to that domain without
    /// <c>/orgs/{orgId}</c> in the path. The default is null, so an existing implementation keeps
    /// the platform form.
    /// </summary>
    string? CustomDomain => null;

    /// <summary>A valid access token, authenticating or refreshing as needed.</summary>
    ValueTask<string> GetAccessTokenAsync(CancellationToken cancellationToken = default);
}

/// <summary>
/// What <see cref="DelegationChain"/> needs from an agent: a token source plus the OAuth client
/// credentials the consent-code exchange and revocation require. <see cref="LumoAgent"/> satisfies it.
/// </summary>
public interface IConfidentialClient : ITokenSource
{
    string ClientId { get; }

    string ClientSecret { get; }
}

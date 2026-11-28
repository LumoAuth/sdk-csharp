using LumoAuth.Errors;

namespace LumoAuth.Models;

/// <summary>
/// The application whose sign-in a person uses to let an agent act for them. An agent never starts a sign-in: the
/// person consents to an application of the organization, the application redeems the code and holds the person's
/// tokens, and the agent exchanges the person's access token (RFC 8693).
/// </summary>
public sealed record ConsentApplication
{
    /// <param name="clientId">the application's client ID (not the agent's <c>agt_…</c> ID). Required.</param>
    /// <param name="redirectUri">one of the application's registered redirect URIs. Required.</param>
    /// <param name="clientSecret">the application's secret when it is confidential; null for a public application, which relies on PKCE alone</param>
    public ConsentApplication(string clientId, string redirectUri, string? clientSecret = null)
    {
        if (string.IsNullOrWhiteSpace(clientId))
        {
            throw new LumoAuthConfigException("the application's client ID is required for the consent flow");
        }
        if (string.IsNullOrWhiteSpace(redirectUri))
        {
            throw new LumoAuthConfigException("a registered redirect URI of the application is required for the consent flow");
        }
        ClientId = clientId;
        RedirectUri = redirectUri;
        ClientSecret = string.IsNullOrWhiteSpace(clientSecret) ? null : clientSecret;
    }

    public string ClientId { get; }

    public string RedirectUri { get; }

    public string? ClientSecret { get; }

    /// <summary>
    /// Whether to ask for <c>offline_access</c> (default true): the application then gets a refresh token, which
    /// renews the person's token and lets <c>DelegationChain.RevokeAsync</c> end the grant.
    /// </summary>
    public bool OfflineAccess { get; init; } = true;

    /// <summary>Without the secret: it shows only as present or absent.</summary>
    public override string ToString()
        => $"ConsentApplication {{ ClientId = {ClientId}, RedirectUri = {RedirectUri}, ClientSecret = {(ClientSecret is null ? "absent" : "present")}, OfflineAccess = {OfflineAccess} }}";
}

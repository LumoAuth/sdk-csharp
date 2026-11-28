using System.Security.Cryptography;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.Caching.Distributed;

namespace LumoAuth.AspNetCore.Authentication;

/// <summary>
/// Keeps the sign-in data of the OpenID Connect handler on the server and sends only a random key as
/// <c>state</c>. The handler's default format puts that data (the return address, the PKCE verifier, the
/// correlation ID) into <c>state</c>, encrypted: 300 to 900 characters, while LumoAuth accepts a
/// <c>state</c> of at most 255 characters. This format sends 32 characters.
/// </summary>
/// <remarks>
/// The data is encrypted with ASP.NET Core data protection and kept in the app's
/// <see cref="IDistributedCache"/> until the sign-in returns, at most for the handler's
/// <c>RemoteAuthenticationTimeout</c>. Each key works once. The handler still checks its correlation cookie,
/// so a key is of no use in another browser. An app that runs on more than one server needs a shared
/// <see cref="IDistributedCache"/> (Redis or SQL Server, for example) and shared data protection keys.
/// </remarks>
public sealed class ServerSideStateDataFormat : ISecureDataFormat<AuthenticationProperties>
{
    private const string CacheKeyPrefix = "LumoAuth.AspNetCore.OidcState:";
    private const int KeyBytes = 16;

    private readonly IDistributedCache _cache;
    private readonly ISecureDataFormat<AuthenticationProperties> _protected;
    private readonly Func<TimeSpan> _lifetime;

    /// <param name="cache">where the sign-in data waits for the callback</param>
    /// <param name="protector">encrypts the sign-in data in the cache</param>
    /// <param name="lifetime">how long a sign-in may take</param>
    public ServerSideStateDataFormat(IDistributedCache cache, IDataProtector protector, Func<TimeSpan> lifetime)
    {
        ArgumentNullException.ThrowIfNull(cache);
        ArgumentNullException.ThrowIfNull(protector);
        ArgumentNullException.ThrowIfNull(lifetime);
        _cache = cache;
        _protected = new PropertiesDataFormat(protector);
        _lifetime = lifetime;
    }

    public string Protect(AuthenticationProperties data) => Protect(data, null);

    /// <summary>The item of the sign-in data that holds a key chosen before <see cref="Protect(AuthenticationProperties)"/>.</summary>
    internal const string ReservedKeyItem = ".lumoauth.state";

    /// <summary>The item that marks reserved sign-in data whose <c>state</c> travels in a pushed request only.</summary>
    internal const string PushedItem = ".lumoauth.state.pushed";

    /// <summary>
    /// Chooses the key under which the next <see cref="Protect(AuthenticationProperties)"/> keeps these sign-in data, for a
    /// pushed authorization request that carries the <c>state</c> before the handler protects the data. That
    /// <c>Protect</c> then returns null: the key travels in the pushed request only, and the redirect carries no
    /// <c>state</c> (a FAPI client may send nothing but <c>client_id</c> and <c>request_uri</c> to the authorization endpoint).
    /// </summary>
    public string ReserveForPushedRequest(AuthenticationProperties data)
    {
        ArgumentNullException.ThrowIfNull(data);
        var key = NewKey();
        data.Items[ReservedKeyItem] = key;
        data.Items[PushedItem] = "1";
        return key;
    }

    public string Protect(AuthenticationProperties data, string? purpose)
    {
        ArgumentNullException.ThrowIfNull(data);
        var key = data.Items.TryGetValue(ReservedKeyItem, out var reserved) && IsKey(reserved) ? reserved! : NewKey();
        var pushed = data.Items.Remove(PushedItem) && key == reserved;
        data.Items.Remove(ReservedKeyItem);
        var lifetime = _lifetime();
        _cache.SetString(CacheKeyPrefix + key, _protected.Protect(data, purpose), new DistributedCacheEntryOptions
        {
            AbsoluteExpirationRelativeToNow = lifetime > TimeSpan.Zero ? lifetime : TimeSpan.FromMinutes(15),
        });
        // A pushed request carried the key already: the handler then sends no state through the browser.
        return pushed ? null! : key;
    }

    public AuthenticationProperties? Unprotect(string? protectedText) => Unprotect(protectedText, null);

    public AuthenticationProperties? Unprotect(string? protectedText, string? purpose)
    {
        if (!IsKey(protectedText))
        {
            return null;
        }
        var cacheKey = CacheKeyPrefix + protectedText;
        var stored = _cache.GetString(cacheKey);
        if (stored is null)
        {
            return null;
        }
        // Each key works once, so a callback cannot be replayed.
        _cache.Remove(cacheKey);
        return _protected.Unprotect(stored, purpose);
    }

    private static string NewKey() => Convert.ToHexString(RandomNumberGenerator.GetBytes(KeyBytes)).ToLowerInvariant();

    private static bool IsKey(string? text)
    {
        if (text is null || text.Length != KeyBytes * 2)
        {
            return false;
        }
        foreach (var c in text)
        {
            if (c is not (>= '0' and <= '9' or >= 'a' and <= 'f'))
            {
                return false;
            }
        }
        return true;
    }
}

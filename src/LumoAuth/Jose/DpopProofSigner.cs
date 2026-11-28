using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using LumoAuth.AAuth;
using LumoAuth.Errors;
using LumoAuth.Internal;

namespace LumoAuth.Jose;

/// <summary>
/// Something that signs RFC 9449 DPoP proofs. <see cref="DpopProofSigner"/> implements it; an implementation of your
/// own can sign with a key in a hardware module.
/// </summary>
public interface IDpopProofProvider
{
    /// <summary>
    /// One proof JWT for a request. <paramref name="accessToken"/> is set on a resource request (the proof then carries
    /// <c>ath</c>) and null at the token endpoint. Without <paramref name="nonce"/>, a provider that remembers nonces
    /// uses the latest one it saw for the URL's origin.
    /// </summary>
    string CreateProof(string method, string url, string? accessToken = null, string? nonce = null);

    /// <summary>Remembers the latest server nonce (<c>DPoP-Nonce</c>) for the origin of <paramref name="url"/>.</summary>
    void SetNonce(string url, string nonce);
}

/// <summary>
/// Signs RFC 9449 DPoP proofs, so that tokens are bound to a key (<c>cnf.jkt</c>) and a copied token is of no use.
/// <code>
/// using var dpop = DpopProofSigner.Generate();                       // ES256
/// using var agent = new LumoAgent(new LumoAgentOptions { Dpop = dpop });
/// // The agent's token, its MCP tokens and every request are now DPoP-bound.
/// </code>
/// A proof carries what LumoAuth checks: header <c>typ: dpop+jwt</c>, <c>alg</c> and <c>jwk</c> (public members only);
/// claims <c>jti</c> (random), <c>htm</c> (the method in upper case), <c>htu</c> (the URL without query and fragment),
/// <c>iat</c>, <c>ath</c> = base64url(SHA-256(access token)) on a resource request, and <c>nonce</c> when the server handed
/// one out. The signer remembers the latest nonce per origin, so the SDK retries a <c>use_dpop_nonce</c> answer once.
/// Algorithms: ES256 (the default), ES384, ES512, EdDSA, RS256 to RS512 and PS256 to PS512.
/// </summary>
public sealed class DpopProofSigner : IDpopProofProvider, IDisposable
{
    /// <summary>The <c>typ</c> of a DPoP proof.</summary>
    public const string ProofTyp = "dpop+jwt";

    /// <summary>The authorization scheme of a DPoP-bound token.</summary>
    public const string Scheme = "DPoP";

    /// <summary>The response header that carries a server nonce.</summary>
    public const string NonceHeader = "DPoP-Nonce";

    /// <summary>The OAuth error that asks for a retry with a nonce.</summary>
    public const string UseDpopNonce = "use_dpop_nonce";

    private readonly TimeProvider _time;
    private readonly ConcurrentDictionary<string, string> _nonces = new(StringComparer.Ordinal);

    /// <summary>A signer over a key. The key's <c>kid</c> is not used: a proof carries the public key itself.</summary>
    public DpopProofSigner(JwtSigningKey key, TimeProvider? timeProvider = null)
    {
        Key = key ?? throw new ArgumentNullException(nameof(key));
        _time = timeProvider ?? TimeProvider.System;
        Jwk = key.PublicJwk with { Kid = null, Alg = null, Use = null };
        Thumbprint = key.Thumbprint;
    }

    /// <summary>A signer with a new key (ES256 by default).</summary>
    public static DpopProofSigner Generate(string algorithm = "ES256") => new(JwtSigningKey.Generate(algorithm));

    /// <summary>A signer over a PEM private key (see <see cref="JwtSigningKey.FromPem"/>).</summary>
    public static DpopProofSigner FromPem(string pem, string? algorithm = null) => new(JwtSigningKey.FromPem(pem, null, algorithm));

    /// <summary>The signing key.</summary>
    public JwtSigningKey Key { get; }

    /// <summary>The JWS algorithm of the proofs.</summary>
    public string Algorithm => Key.Algorithm;

    /// <summary>The public key as it goes into each proof (public members only).</summary>
    public Jwk Jwk { get; }

    /// <summary>The RFC 7638 thumbprint of the key: the <c>cnf.jkt</c> of the tokens bound to it.</summary>
    public string Thumbprint { get; }

    /// <inheritdoc />
    public string CreateProof(string method, string url, string? accessToken = null, string? nonce = null)
    {
        if (string.IsNullOrWhiteSpace(method))
        {
            throw new LumoAuthValidationException("a method is required for a DPoP proof");
        }
        var claims = new Dictionary<string, object?>(StringComparer.Ordinal)
        {
            ["jti"] = Jws.NewJti(),
            ["htm"] = method.ToUpperInvariant(),
            ["htu"] = Htu(url),
            ["iat"] = _time.GetUtcNow().ToUnixTimeSeconds(),
        };
        if (!string.IsNullOrEmpty(accessToken))
        {
            claims["ath"] = AccessTokenHash(accessToken);
        }
        var effectiveNonce = nonce ?? GetNonce(url);
        if (!string.IsNullOrEmpty(effectiveNonce))
        {
            claims["nonce"] = effectiveNonce;
        }
        return Key.CreateJwt(new Dictionary<string, object?> { ["typ"] = ProofTyp, ["kid"] = null, ["jwk"] = Jwk }, claims);
    }

    /// <inheritdoc />
    public void SetNonce(string url, string nonce)
    {
        if (!string.IsNullOrEmpty(nonce) && OriginOf(url) is { } origin)
        {
            _nonces[origin] = nonce;
        }
    }

    /// <summary>The remembered nonce for the origin of <paramref name="url"/>, or null.</summary>
    public string? GetNonce(string url) => OriginOf(url) is { } origin && _nonces.TryGetValue(origin, out var nonce) ? nonce : null;

    /// <summary>Forgets every remembered nonce.</summary>
    public void ClearNonces() => _nonces.Clear();

    /// <summary>The private key as PKCS#8 PEM, for your secret store.</summary>
    public string ExportPrivateKeyPem() => Key.ExportPrivateKeyPem();

    /// <summary><c>ath</c> for an access token: base64url(SHA-256(token)).</summary>
    public static string AccessTokenHash(string accessToken)
    {
        ArgumentNullException.ThrowIfNull(accessToken);
        return Base64Url.Encode(SHA256.HashData(Encoding.ASCII.GetBytes(accessToken)));
    }

    /// <summary>The <c>htu</c> of a URL: scheme, host, port (when not the default) and path, without query and fragment (RFC 9449 §4.2).</summary>
    /// <exception cref="LumoAuthValidationException">the URL is not absolute</exception>
    public static string Htu(string url)
    {
        // On Unix "/path" parses as an absolute file URI: only http and https are request URLs.
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri) || (uri.Scheme != Uri.UriSchemeHttps && uri.Scheme != Uri.UriSchemeHttp))
        {
            throw new LumoAuthValidationException("a DPoP proof needs the absolute URL of the request");
        }
        return uri.GetLeftPart(UriPartial.Path);
    }

    public override string ToString() => $"DpopProofSigner {{ Algorithm = {Algorithm}, Thumbprint = {Thumbprint} }}";

    public void Dispose() => Key.Dispose();

    private static string? OriginOf(string url)
        => Uri.TryCreate(url, UriKind.Absolute, out var uri) && (uri.Scheme == Uri.UriSchemeHttps || uri.Scheme == Uri.UriSchemeHttp) ? uri.GetLeftPart(UriPartial.Authority) : null;
}

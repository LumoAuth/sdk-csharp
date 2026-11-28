using System.Security.Cryptography;
using System.Text;
using LumoAuth.Errors;
using LumoAuth.Internal;

namespace LumoAuth.AAuth;

/// <summary>
/// Options for <see cref="AAuthSigner.SignRequest(AAuthPrivateKey, string, string, SignOptions?)"/>.
/// </summary>
public sealed record SignOptions
{
    public static readonly SignOptions None = new();

    /// <summary>The exact request body being signed; null or empty means no body.</summary>
    public byte[]? Body { get; init; }

    /// <summary>The media type of the body; defaults to <c>application/json</c>.</summary>
    public string? ContentType { get; init; }

    /// <summary>The <c>agent+jwt</c> presented in the Agent-Auth header (travels outside the signature).</summary>
    public string? AgentToken { get; init; }

    /// <summary>The value of a covered Authorization header, when the request carries one.</summary>
    public string? Authorization { get; init; }

    /// <summary>The value of a covered Signature-Key header.</summary>
    public string? SignatureKey { get; init; }

    /// <summary>Overrides the signature timestamp (seconds). Testing only.</summary>
    public long Created { get; init; }

    /// <summary>Overrides the generated nonce. Testing only.</summary>
    public string? Nonce { get; init; }

    public static SignOptions ForBody(byte[]? body) => new() { Body = body };

    private bool PrintMembers(StringBuilder builder)
    {
        builder.Append("Body = ").Append(Body is null ? "absent" : Body.Length + " bytes").Append(", ContentType = ").Append(ContentType)
            .Append(", AgentToken = ").Append(Models.ModelHelpers.Presence(AgentToken))
            .Append(", Authorization = ").Append(Models.ModelHelpers.Presence(Authorization))
            .Append(", SignatureKey = ").Append(SignatureKey).Append(", Created = ").Append(Created).Append(", Nonce = ").Append(Nonce);
        return true;
    }
}

/// <summary>
/// RFC 9421 HTTP Message Signing, profiled for AAuth.
/// <para>The LumoAuth agent token endpoint enforces a strict profile (AAuth 1.0 §4):</para>
/// <list type="bullet">
///   <item>Covered components: <c>@method @authority @path signature-key content-digest content-type authorization</c>,
///     plus <c>@query</c> if and only if the target URI has a query string.</item>
///   <item>Signature-Input parameters: exactly <c>created</c> (within ±60s of the server clock) and a fresh
///     <c>nonce</c> (at least 12 bytes of entropy, base64url).</item>
///   <item>Content-Digest per RFC 9530 using STANDARD base64 (<c>sha-256=:...:</c>).</item>
///   <item>The Signature value is base64url-encoded (<c>label=:...:</c>).</item>
///   <item>Algorithms are dispatched by key type: Ed25519, or RSA-PSS-SHA512 (MGF1-SHA512, 64-byte salt).
///     No <c>alg</c> parameter is declared.</item>
/// </list>
/// The output is byte-compatible with the other LumoAuth SDKs and verified against the shared
/// conformance vector.
/// </summary>
public static class AAuthSigner
{
    /// <summary>The components the agent token endpoint requires, in order; <c>@query</c> is inserted after <c>@path</c> when needed.</summary>
    public static readonly IReadOnlyList<string> CoveredComponents = new[]
    {
        "@method", "@authority", "@path", "signature-key", "content-digest", "content-type", "authorization",
    };

    internal const string SignatureLabel = "sig1";

    /// <summary>An RFC 9530 Content-Digest value over exact body bytes, using standard base64.</summary>
    public static string ContentDigestSha256(ReadOnlySpan<byte> body)
    {
        return "sha-256=:" + Convert.ToBase64String(SHA256.HashData(body)) + ":";
    }

    /// <summary>A fresh signature nonce: base64url of 16 random bytes.</summary>
    public static string GenerateNonce() => Base64Url.Encode(RandomNumberGenerator.GetBytes(16));

    /// <summary>The <c>(...);created=...;nonce="..."</c> string shared by the signature base and Signature-Input.</summary>
    public static string SignatureParams(IReadOnlyList<string> components, long created, string nonce)
    {
        var output = new StringBuilder("(");
        for (var i = 0; i < components.Count; i++)
        {
            if (i > 0)
            {
                output.Append(' ');
            }
            output.Append('"').Append(components[i]).Append('"');
        }
        return output.Append(");created=").Append(created).Append(";nonce=\"").Append(nonce).Append('"').ToString();
    }

    /// <summary>The RFC 9421 signature base: one <c>"&lt;component&gt;": &lt;value&gt;</c> line per component, then <c>@signature-params</c>.</summary>
    public static string BuildSignatureBase(IReadOnlyList<string> components, IReadOnlyDictionary<string, string> values, long created, string nonce)
    {
        var output = new StringBuilder();
        foreach (var component in components)
        {
            values.TryGetValue(component, out var value);
            output.Append('"').Append(component).Append("\": ").Append(value ?? "").Append('\n');
        }
        return output.Append("\"@signature-params\": ").Append(SignatureParams(components, created, nonce)).ToString();
    }

    /// <summary>Signs a signature base and returns the base64url signature. Ed25519 keys sign directly; RSA keys use RSA-PSS-SHA512.</summary>
    public static string SignSignatureBase(string signatureBase, AAuthPrivateKey key)
    {
        ArgumentNullException.ThrowIfNull(key);
        return Base64Url.Encode(key.Sign(Encoding.UTF8.GetBytes(signatureBase)));
    }

    /// <summary>Checks a base64url signature over a signature base against the key in a token's <c>cnf.jwk</c>.</summary>
    public static bool VerifySignatureBase(string signatureBase, string signatureB64Url, AAuthPublicKey key)
    {
        ArgumentNullException.ThrowIfNull(key);
        byte[] signature;
        try
        {
            signature = Base64Url.Decode(signatureB64Url);
        }
        catch (FormatException)
        {
            return false;
        }
        return key.Verify(Encoding.UTF8.GetBytes(signatureBase), signature);
    }

    /// <summary>
    /// Builds the RFC 9421 signature headers for a request under the AAuth profile: Content-Digest,
    /// Content-Type, Signature-Input, Signature, and, when an agent token is supplied, Agent-Auth.
    /// <code>
    /// var headers = AAuthSigner.SignRequest(privateKey, "POST", url, new SignOptions { Body = bodyBytes, AgentToken = agentToken });
    /// </code>
    /// </summary>
    public static Dictionary<string, string> SignRequest(AAuthPrivateKey key, string method, string targetUrl, SignOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(key);
        var opts = options ?? SignOptions.None;
        if (!Uri.TryCreate(targetUrl, UriKind.Absolute, out var uri) || string.IsNullOrEmpty(uri.Host))
        {
            throw new LumoAuthValidationException($"could not parse the target URL \"{targetUrl}\": no host");
        }
        var (authority, path, query) = Components(uri);

        var contentType = string.IsNullOrEmpty(opts.ContentType) ? "application/json" : opts.ContentType;
        var contentDigest = ContentDigestSha256(opts.Body ?? Array.Empty<byte>());
        var created = opts.Created != 0 ? opts.Created : DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var nonce = string.IsNullOrEmpty(opts.Nonce) ? GenerateNonce() : opts.Nonce;

        // @query is covered if and only if the target URI has a query string.
        var components = new List<string> { "@method", "@authority", "@path" };
        if (query.Length > 0)
        {
            components.Add("@query");
        }
        components.AddRange(new[] { "signature-key", "content-digest", "content-type", "authorization" });

        var values = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["@method"] = method.ToUpperInvariant(),
            ["@authority"] = authority,
            ["@path"] = path,
            ["@query"] = query,
            ["signature-key"] = opts.SignatureKey ?? "",
            ["content-digest"] = contentDigest,
            ["content-type"] = contentType,
            ["authorization"] = opts.Authorization ?? "",
        };

        var signature = SignSignatureBase(BuildSignatureBase(components, values, created, nonce), key);

        var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["Content-Digest"] = contentDigest,
            ["Content-Type"] = contentType,
            ["Signature-Input"] = SignatureLabel + "=" + SignatureParams(components, created, nonce),
            ["Signature"] = SignatureLabel + "=:" + signature + ":",
        };
        if (!string.IsNullOrEmpty(opts.AgentToken))
        {
            headers["Agent-Auth"] = "agent_token=" + opts.AgentToken;
        }
        if (!string.IsNullOrEmpty(opts.SignatureKey))
        {
            headers["Signature-Key"] = opts.SignatureKey;
        }
        return headers;
    }

    /// <summary><see cref="SignRequest(AAuthPrivateKey, string, string, SignOptions?)"/> for a PEM private key.</summary>
    public static Dictionary<string, string> SignRequest(string privateKeyPem, string method, string targetUrl, SignOptions? options = null)
    {
        using var key = AAuthPrivateKey.FromPem(privateKeyPem);
        return SignRequest(key, method, targetUrl, options);
    }

    /// <summary>The derived components the AAuth profile signs: a lowercase authority, the raw path (at least "/"), and the query with its "?" or empty.</summary>
    internal static (string Authority, string Path, string Query) Components(Uri uri)
    {
        var authority = uri.Host.ToLowerInvariant() + (uri.IsDefaultPort ? "" : ":" + uri.Port);
        var path = uri.GetComponents(UriComponents.Path | UriComponents.KeepDelimiter, UriFormat.UriEscaped);
        if (string.IsNullOrEmpty(path))
        {
            path = "/";
        }
        var query = uri.GetComponents(UriComponents.Query | UriComponents.KeepDelimiter, UriFormat.UriEscaped);
        return (authority, path, query);
    }
}

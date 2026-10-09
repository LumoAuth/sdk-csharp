using System.Text.Json;
using LumoAuth.Errors;
using LumoAuth.Models;

namespace LumoAuth.AAuth;

/// <summary>
/// The claims carried by a verified <c>auth+jwt</c>.
/// <para>AAuth auth tokens are proof-of-possession tokens: after verifying the JWT, a resource MUST
/// also call <see cref="VerifyProofOfPossession"/> on the incoming request, or a stolen token would
/// be replayable.</para>
/// </summary>
public sealed record AAuthClaims
{
    public string? Issuer { get; init; }
    public string? Audience { get; init; }
    public long Expires { get; init; }
    public long IssuedAt { get; init; }
    public string? Jti { get; init; }
    public string? Subject { get; init; }
    public string? Agent { get; init; }
    public string? AgentDelegate { get; init; }
    public string? Scope { get; init; }

    /// <summary>The key the token is bound to (RFC 7800 <c>cnf.jwk</c>).</summary>
    public Jwk? Confirmation { get; init; }

    /// <summary>The delegation chain, when there is one.</summary>
    public JsonElement? Act { get; init; }

    /// <summary>Every claim in the token, including ones not modelled here.</summary>
    public JsonElement Raw { get; init; }

    /// <summary>The space-separated scope claim, split.</summary>
    public IReadOnlyList<string> Scopes => ModelHelpers.SplitScopes(Scope);

    public bool HasScope(string wanted) => Scopes.Contains(wanted, StringComparer.Ordinal);

    /// <summary>Any claim by name, or null.</summary>
    public JsonElement? Claim(string name)
        => Raw.ValueKind == JsonValueKind.Object && Raw.TryGetProperty(name, out var value) ? value : null;

    /// <summary>
    /// Checks that an incoming request was signed by the key the token is bound to (<c>cnf.jwk</c>):
    /// the second half of AAuth verification. <see cref="IncomingRequest.Body"/> must be the exact
    /// bytes received, since Content-Digest is computed over them.
    /// </summary>
    /// <exception cref="LumoAuthValidationException">the signature is missing, malformed, or does not verify</exception>
    public void VerifyProofOfPossession(IncomingRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (Confirmation?.Kty is null)
        {
            throw new LumoAuthValidationException("the token has no cnf.jwk claim to verify against");
        }
        var signatureInput = request.Header("Signature-Input");
        var signatureHeader = request.Header("Signature");
        if (string.IsNullOrWhiteSpace(signatureInput) || string.IsNullOrWhiteSpace(signatureHeader))
        {
            throw new LumoAuthValidationException("the request carries no RFC 9421 signature");
        }
        var parsed = ParseSignatureInput(signatureInput);
        var signature = ParseSignatureHeader(signatureHeader);

        // Content-Digest must match the body actually received, or an attacker could replay a
        // signature over different content.
        var digest = request.Header("Content-Digest");
        if (!string.IsNullOrWhiteSpace(digest) && digest != AAuthSigner.ContentDigestSha256(request.Body ?? Array.Empty<byte>()))
        {
            throw new LumoAuthValidationException("Content-Digest does not match the request body");
        }

        var (_, path, query) = AAuthSigner.Components(request.Uri);
        var values = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["@method"] = request.Method.ToUpperInvariant(),
            ["@authority"] = request.Authority(),
            ["@path"] = path,
            ["@query"] = query,
            ["signature-key"] = request.Header("Signature-Key") ?? "",
            ["content-digest"] = digest ?? "",
            ["content-type"] = request.Header("Content-Type") ?? "",
            ["authorization"] = request.Header("Authorization") ?? "",
        };

        using var key = Confirmation.ToPublicKey();
        var signatureBase = AAuthSigner.BuildSignatureBase(parsed.Components, values, parsed.Created, parsed.Nonce);
        if (!AAuthSigner.VerifySignatureBase(signatureBase, signature, key))
        {
            throw new LumoAuthValidationException("proof-of-possession signature verification failed");
        }
    }

    internal sealed record ParsedSignatureInput(IReadOnlyList<string> Components, long Created, string Nonce);

    /// <summary>Reads <c>sig1=("@method" "@authority" ...);created=1700000000;nonce="..."</c>.</summary>
    internal static ParsedSignatureInput ParseSignatureInput(string header)
    {
        var open = header.IndexOf('(', StringComparison.Ordinal);
        var close = header.IndexOf(')', StringComparison.Ordinal);
        if (open < 0 || close < open)
        {
            throw new LumoAuthValidationException("malformed Signature-Input: no covered component list");
        }
        var components = header.Substring(open + 1, close - open - 1)
            .Split(' ', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Select(field => field.Replace("\"", "", StringComparison.Ordinal))
            .ToArray();
        long created = 0;
        string? nonce = null;
        foreach (var param in header[(close + 1)..].Split(';'))
        {
            var trimmed = param.Trim();
            var eq = trimmed.IndexOf('=', StringComparison.Ordinal);
            if (eq < 0)
            {
                continue;
            }
            var name = trimmed[..eq];
            var value = trimmed[(eq + 1)..].Replace("\"", "", StringComparison.Ordinal);
            if (name == "created")
            {
                if (!long.TryParse(value, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out created))
                {
                    throw new LumoAuthValidationException("malformed Signature-Input: non-numeric created");
                }
            }
            else if (name == "nonce")
            {
                nonce = value;
            }
        }
        if (created == 0 || string.IsNullOrWhiteSpace(nonce))
        {
            throw new LumoAuthValidationException("malformed Signature-Input: created and nonce are both required");
        }
        return new ParsedSignatureInput(components, created, nonce);
    }

    /// <summary>Reads <c>sig1=:&lt;base64url&gt;:</c>.</summary>
    internal static string ParseSignatureHeader(string header)
    {
        var eq = header.IndexOf('=', StringComparison.Ordinal);
        if (eq < 0)
        {
            throw new LumoAuthValidationException("malformed Signature header");
        }
        var value = header[(eq + 1)..].Trim();
        if (value.Length < 2 || !value.StartsWith(':') || !value.EndsWith(':'))
        {
            throw new LumoAuthValidationException("malformed Signature header: expected a :...: byte sequence");
        }
        return value[1..^1];
    }
}

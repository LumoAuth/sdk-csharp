using System.Text.Json;
using LumoAuth.Errors;
using LumoAuth.Models;

namespace LumoAuth.AAuth;

/// <summary>Settings of <see cref="AAuthClaims.VerifyProofOfPossession(IncomingRequest, ProofOfPossessionOptions)"/>.</summary>
public sealed record ProofOfPossessionOptions
{
    /// <summary>The highest age of a signature. Default: 300 seconds. A signature may be 30 seconds ahead of this clock.</summary>
    public TimeSpan MaxAge { get; init; } = TimeSpan.FromSeconds(300);

    /// <summary>
    /// Remembers the signatures that were accepted. Default: one cache in the memory of this process. An API that runs
    /// as several instances needs a shared store, or a request can be used once at each of them.
    /// </summary>
    public Tokens.IDpopReplayCache? ReplayCache { get; init; }

    /// <summary>The clock. Default: the system clock.</summary>
    public TimeProvider? TimeProvider { get; init; }
}

/// <summary>
/// The claims carried by a verified <c>auth+jwt</c>.
/// <para>AAuth auth tokens are proof-of-possession tokens: after verifying the JWT, a resource MUST
/// also call <see cref="VerifyProofOfPossession(IncomingRequest)"/> on the incoming request, or a stolen token would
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

    private const long FutureSkewSeconds = 30;

    /// <summary>The least number of random bytes in a nonce, as LumoAuth itself requires.</summary>
    private const int MinNonceBytes = 12;

    private const int MaxNonceCharacters = 512;

    /// <summary>The signatures that this process accepted, for every token and every caller of the default overload.</summary>
    private static readonly Tokens.InMemoryDpopReplayCache SeenInThisProcess = new();

    /// <summary>
    /// Checks that an incoming request was signed by the key the token is bound to (<c>cnf.jwk</c>):
    /// the second half of AAuth verification. <see cref="IncomingRequest.Body"/> must be the exact
    /// bytes received, since Content-Digest is computed over them.
    /// <para>The signature must cover the method, the authority, the path, the query when there is one, and the
    /// <c>Signature-Key</c>, <c>Content-Digest</c>, <c>Content-Type</c> and <c>Authorization</c> headers, as
    /// <see cref="AAuthSigner"/> signs them. It must be at most 300 seconds old, and each signature is accepted once, so
    /// call this method once per request.</para>
    /// </summary>
    /// <exception cref="LumoAuthValidationException">the signature is missing, malformed, incomplete, too old, used before, or does not verify</exception>
    public void VerifyProofOfPossession(IncomingRequest request) => VerifyProofOfPossession(request, new ProofOfPossessionOptions());

    /// <summary><see cref="VerifyProofOfPossession(IncomingRequest)"/> with another age, clock or store of used signatures.</summary>
    /// <exception cref="LumoAuthValidationException">the signature is missing, malformed, incomplete, too old, used before, or does not verify</exception>
    /// <exception cref="LumoAuthConfigException"><see cref="ProofOfPossessionOptions.MaxAge"/> is not positive</exception>
    public void VerifyProofOfPossession(IncomingRequest request, ProofOfPossessionOptions options)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(options);
        if (options.MaxAge <= TimeSpan.Zero)
        {
            throw new LumoAuthConfigException("MaxAge of a proof of possession must be positive");
        }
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

        var (_, path, query) = AAuthSigner.Components(request.Uri);
        RequireCoverage(parsed.Components, query.Length > 0);
        RequireNonce(parsed.Nonce);
        var age = (options.TimeProvider ?? TimeProvider.System).GetUtcNow().ToUnixTimeSeconds() - parsed.Created;
        if (age > (long)options.MaxAge.TotalSeconds)
        {
            throw new LumoAuthValidationException("the request signature is too old");
        }
        if (age < -FutureSkewSeconds)
        {
            throw new LumoAuthValidationException("the request signature has a time in the future");
        }

        // Content-Digest must match the body actually received, or an attacker could replay a
        // signature over different content.
        var digest = request.Header("Content-Digest");
        if (string.IsNullOrWhiteSpace(digest))
        {
            throw new LumoAuthValidationException("the request has no Content-Digest header");
        }
        if (digest != AAuthSigner.ContentDigestSha256(request.Body ?? Array.Empty<byte>()))
        {
            throw new LumoAuthValidationException("Content-Digest does not match the request body");
        }

        var authority = request.Authority();
        var values = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["@method"] = request.Method.ToUpperInvariant(),
            ["@authority"] = authority,
            ["@path"] = path,
            ["@query"] = query,
            ["signature-key"] = request.Header("Signature-Key") ?? "",
            ["content-digest"] = digest,
            ["content-type"] = request.Header("Content-Type") ?? "",
            ["authorization"] = request.Header("Authorization") ?? "",
        };

        using var key = Confirmation.ToPublicKey();
        var signatureBase = AAuthSigner.BuildSignatureBase(parsed.Components, values, parsed.Created, parsed.Nonce);
        if (!AAuthSigner.VerifySignatureBase(signatureBase, signature, key))
        {
            throw new LumoAuthValidationException("proof-of-possession signature verification failed");
        }
        // Recorded only after the signature verified, so nobody else can use up a nonce or fill the store.
        bool isNew;
        try
        {
            isNew = (options.ReplayCache ?? SeenInThisProcess).TryAdd(
                $"aauth|{authority}|{Confirmation.Thumbprint()}|{parsed.Nonce}", options.MaxAge + TimeSpan.FromSeconds(2 * FutureSkewSeconds));
        }
        catch (Exception e)
        {
            throw new LumoAuthValidationException("the request signature could not be recorded, so it is not accepted", e);
        }
        if (!isNew)
        {
            throw new LumoAuthValidationException("the request signature was used before, or the store of used signatures is full");
        }
    }

    /// <summary>The covered components must be the ones that the signer signs, each once, with <c>@query</c> exactly when there is a query.</summary>
    private static void RequireCoverage(IReadOnlyList<string> components, bool hasQuery)
    {
        foreach (var name in AAuthSigner.CoveredComponents)
        {
            if (!components.Contains(name, StringComparer.Ordinal))
            {
                throw new LumoAuthValidationException($"the request signature does not cover {name}");
            }
        }
        if (components.Contains("@query", StringComparer.Ordinal) != hasQuery)
        {
            throw new LumoAuthValidationException("the request signature must cover @query when the URL has a query, and only then");
        }
        if (components.Count != AAuthSigner.CoveredComponents.Count + (hasQuery ? 1 : 0))
        {
            throw new LumoAuthValidationException("the request signature covers a component twice, or one that is not supported");
        }
    }

    private static void RequireNonce(string nonce)
    {
        try
        {
            if (nonce.Length <= MaxNonceCharacters && Internal.Base64Url.Decode(nonce).Length >= MinNonceBytes)
            {
                return;
            }
        }
        catch (FormatException)
        {
            // Not base64url: the message below says what is expected.
        }
        throw new LumoAuthValidationException($"the nonce of the request signature must be base64url with at least {MinNonceBytes} bytes");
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

    private bool PrintMembers(System.Text.StringBuilder builder) => Models.ModelHelpers.PrintWithoutJson(this, builder);
}

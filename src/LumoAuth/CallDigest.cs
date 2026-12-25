using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using LumoAuth.Errors;
using LumoAuth.Internal;

namespace LumoAuth;

/// <summary>
/// The digest of one exact call (<c>call_sha256</c>): the name of a tool or an action together with its arguments.
/// LumoAuth computes the same value, so an approval or a JIT grant that carries the digest can be redeemed for this
/// call and for no other.
/// <code>
/// string digest = CallDigest.Of("create_refund", new { order_id = "order_8841", amount = "50.00", currency = "USD" });
/// </code>
/// <para>The digest is the lower-case hex SHA-256 of the UTF-8 bytes of the RFC 8785 form of
/// <c>{"arguments": A, "name": N}</c>. The order of the members and white space do not change it. A changed name,
/// value or array order does.</para>
/// <para>Numbers are doubles, as in JSON. Write every amount of money, and an integer above 2^53 - 1, as a string:
/// <c>amount = "50.00"</c>, not <c>50.00m</c>.</para>
/// </summary>
public static class CallDigest
{
    /// <summary>The digest of the call <paramref name="name"/> with <paramref name="arguments"/>: 64 lower-case hex characters.</summary>
    /// <param name="name">The name of the tool or the action, exactly as the code that runs it receives it. Nothing is trimmed.</param>
    /// <param name="arguments">
    /// The arguments as one JSON object: an anonymous object, a dictionary, a <see cref="JsonElement"/> or a
    /// <c>JsonObject</c>. Null means a call without arguments and counts as the empty object.
    /// </param>
    /// <exception cref="LumoAuthValidationException">
    /// The name is null, or the arguments are not a JSON object, or they hold a value that cannot be digested (a
    /// number that is not finite, or text with half of a surrogate pair).
    /// </exception>
    public static string Of(string name, object? arguments = null)
        => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(Canonical(name, arguments)))).ToLowerInvariant();

    /// <summary>The canonical text that <see cref="Of"/> hashes. Compare it with another implementation's text to find a difference.</summary>
    /// <exception cref="LumoAuthValidationException">As <see cref="Of"/>.</exception>
    public static string Canonical(string name, object? arguments = null)
    {
        if (name is null)
        {
            throw new LumoAuthValidationException("the name of a call is required for its digest");
        }
        try
        {
            var text = new StringBuilder("{\"arguments\":");
            var element = ArgumentsOf(arguments);
            if (element is { } given)
            {
                CanonicalJson.Write(given, text, strict: true);
            }
            else
            {
                text.Append("{}");
            }
            text.Append(",\"name\":");
            CanonicalJson.WriteString(name, text, strict: true);
            return text.Append('}').ToString();
        }
        catch (Exception e) when (e is JsonException or NotSupportedException or InvalidOperationException or ArgumentException or FormatException or OverflowException)
        {
            // The values of a call are never part of a message.
            throw new LumoAuthValidationException(
                "the arguments of the call cannot be digested: they must have a JSON form, every number must be finite, and text must be valid Unicode");
        }
    }

    /// <summary>True for 64 lower-case hexadecimal characters, the form of a digest.</summary>
    public static bool IsDigest(string? value)
        => value is { Length: 64 } && value.All(c => c is (>= '0' and <= '9') or (>= 'a' and <= 'f'));

    private static JsonElement? ArgumentsOf(object? arguments)
    {
        if (arguments is null)
        {
            return null;
        }
        var element = arguments is JsonElement given ? given : JsonSerializer.SerializeToElement(arguments, arguments.GetType());
        if (element.ValueKind is JsonValueKind.Null or JsonValueKind.Undefined)
        {
            return null;
        }
        if (element.ValueKind != JsonValueKind.Object)
        {
            throw new LumoAuthValidationException(
                "the arguments of a call are one JSON object, for example new { order_id = \"order_8841\" }. Parse JSON text with JsonDocument.Parse(text).RootElement");
        }
        return element;
    }
}

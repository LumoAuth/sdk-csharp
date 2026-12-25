using System.Globalization;
using System.Text;
using System.Text.Json;

namespace LumoAuth.Internal;

/// <summary>
/// The one canonical JSON routine of the SDK (RFC 8785, the JSON Canonicalization Scheme): no white space, the
/// members of every object sorted by their names as UTF-16 code units, strings escaped as ECMAScript's
/// <c>JSON.stringify</c> escapes them, and numbers written as ECMAScript writes a double. The call digest
/// (<see cref="CallDigest"/>) and the arguments digest of a tool-call receipt both use it.
/// </summary>
internal static class CanonicalJson
{
    /// <summary>The canonical text of a JSON value.</summary>
    /// <param name="element">The value.</param>
    /// <param name="strict">
    /// True for RFC 8785: a string with a lone surrogate has no canonical form and throws. False writes such a code
    /// unit as <c>\udXXX</c>, as <c>JSON.stringify</c> does.
    /// </param>
    /// <exception cref="FormatException">A number that is not finite, or with <paramref name="strict"/> a lone surrogate.</exception>
    public static string Of(JsonElement element, bool strict)
    {
        var text = new StringBuilder();
        Write(element, text, strict);
        return text.ToString();
    }

    public static void Write(JsonElement element, StringBuilder text, bool strict)
    {
        switch (element.ValueKind)
        {
            case JsonValueKind.Object:
                text.Append('{');
                var first = true;
                // Ordinal comparison of .NET strings is the comparison of UTF-16 code units.
                foreach (var member in element.EnumerateObject().OrderBy(m => m.Name, StringComparer.Ordinal))
                {
                    if (!first)
                    {
                        text.Append(',');
                    }
                    first = false;
                    WriteString(member.Name, text, strict);
                    text.Append(':');
                    Write(member.Value, text, strict);
                }
                text.Append('}');
                break;
            case JsonValueKind.Array:
                text.Append('[');
                var index = 0;
                foreach (var item in element.EnumerateArray())
                {
                    if (index++ > 0)
                    {
                        text.Append(',');
                    }
                    Write(item, text, strict);
                }
                text.Append(']');
                break;
            case JsonValueKind.String:
                WriteString(element.GetString()!, text, strict);
                break;
            case JsonValueKind.Number:
                text.Append(EcmaNumber(element.GetDouble()));
                break;
            case JsonValueKind.True:
                text.Append("true");
                break;
            case JsonValueKind.False:
                text.Append("false");
                break;
            default:
                text.Append("null");
                break;
        }
    }

    public static void WriteString(string value, StringBuilder text, bool strict)
    {
        text.Append('"');
        for (var i = 0; i < value.Length; i++)
        {
            var c = value[i];
            switch (c)
            {
                case '"': text.Append("\\\""); break;
                case '\\': text.Append("\\\\"); break;
                case '\b': text.Append("\\b"); break;
                case '\f': text.Append("\\f"); break;
                case '\n': text.Append("\\n"); break;
                case '\r': text.Append("\\r"); break;
                case '\t': text.Append("\\t"); break;
                default:
                    var lone = char.IsSurrogate(c) && !((char.IsHighSurrogate(c) && i + 1 < value.Length && char.IsLowSurrogate(value[i + 1]))
                                                         || (char.IsLowSurrogate(c) && i > 0 && char.IsHighSurrogate(value[i - 1])));
                    if (lone && strict)
                    {
                        throw new FormatException("a string with half of a surrogate pair has no canonical JSON form");
                    }
                    if (c < 0x20 || lone)
                    {
                        text.Append("\\u").Append(((int)c).ToString("x4", CultureInfo.InvariantCulture));
                    }
                    else
                    {
                        text.Append(c);
                    }
                    break;
            }
        }
        text.Append('"');
    }

    /// <summary>A number as ECMAScript writes it (Number::toString): the shortest digits that give the same value.</summary>
    public static string EcmaNumber(double value)
    {
        if (!double.IsFinite(value))
        {
            throw new FormatException("a number that is not finite has no JSON form");
        }
        if (value == 0)
        {
            return "0";
        }
        // The shortest round-trip form, as digits and a decimal exponent.
        var shortest = Math.Abs(value).ToString("R", CultureInfo.InvariantCulture);
        var e = shortest.IndexOf('E', StringComparison.Ordinal);
        var mantissa = e < 0 ? shortest : shortest[..e];
        var power = e < 0 ? 0 : int.Parse(shortest[(e + 1)..], CultureInfo.InvariantCulture);
        var point = mantissa.IndexOf('.', StringComparison.Ordinal);
        var whole = point < 0 ? mantissa : mantissa[..point];
        var fraction = point < 0 ? "" : mantissa[(point + 1)..];
        var all = whole + fraction;
        var digits = all.TrimStart('0');
        // The value is 0.d1d2d3… × 10^n.
        var n = whole.Length + power - (all.Length - digits.Length);
        digits = digits.TrimEnd('0');
        var k = digits.Length;
        var text = new StringBuilder();
        if (value < 0)
        {
            text.Append('-');
        }
        if (k <= n && n <= 21)
        {
            text.Append(digits).Append('0', n - k);
        }
        else if (0 < n && n <= 21)
        {
            text.Append(digits, 0, n).Append('.').Append(digits, n, k - n);
        }
        else if (-6 < n && n <= 0)
        {
            text.Append("0.").Append('0', -n).Append(digits);
        }
        else
        {
            text.Append(digits[0]);
            if (k > 1)
            {
                text.Append('.').Append(digits, 1, k - 1);
            }
            text.Append('e').Append(n - 1 >= 0 ? '+' : '-').Append(Math.Abs(n - 1).ToString(CultureInfo.InvariantCulture));
        }
        return text.ToString();
    }
}

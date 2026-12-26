using System.Text.Json;
using LumoAuth.Internal;

namespace LumoAuth.Tokens;

/// <summary>
/// The allow-list of <c>JitContext.CallWithEscalationAsync</c>. A resource server chose the request, so the request must
/// be no broader than one allowed entry. This is not the coverage rule of <see cref="JitTokenVerifier.Covers"/>, which asks
/// whether a token that LumoAuth issued is enough for a call.
/// </summary>
internal static class AllowedDetails
{
    /// <summary>The members of RFC 9396. A name that differs from one of them only by case is a mistake or a trick.</summary>
    private static readonly string[] KnownNames = { "type", "actions", "locations", "datatypes", "identifier", "privileges" };

    /// <summary>
    /// Whether <paramref name="requested"/> asks for nothing beyond <paramref name="allowed"/>: the same <c>type</c>, no
    /// member that the entry does not name, every member that the entry has, each list a part of the allowed list, and
    /// every other value equal. <c>*</c> is a value like any other. A malformed entry permits nothing, and a malformed
    /// request is never permitted.
    /// </summary>
    public static bool Permits(JsonElement allowed, JsonElement requested)
    {
        if (!IsWellFormed(allowed) || !IsWellFormed(requested))
        {
            return false;
        }
        foreach (var limit in allowed.EnumerateObject())
        {
            if (!requested.TryGetProperty(limit.Name, out _))
            {
                return false;
            }
        }
        return requested.EnumerateObject().All(member => allowed.TryGetProperty(member.Name, out var value)
            && Within(member.Value, value));
    }

    /// <summary>An object with a <c>type</c>, no name twice, no empty value, and the types that RFC 9396 gives its members.</summary>
    private static bool IsWellFormed(JsonElement entry)
    {
        if (entry.ValueKind != JsonValueKind.Object || string.IsNullOrWhiteSpace(Json.GetString(entry, "type")))
        {
            return false;
        }
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var member in entry.EnumerateObject())
        {
            var known = KnownNames.FirstOrDefault(n => string.Equals(n, member.Name, StringComparison.OrdinalIgnoreCase));
            if (!names.Add(member.Name) || (known is not null && known != member.Name) || !HasValue(member.Value))
            {
                return false;
            }
            var fits = known switch
            {
                "type" or "identifier" => member.Value.ValueKind == JsonValueKind.String,
                null => true,
                _ => member.Value.ValueKind == JsonValueKind.Array && member.Value.EnumerateArray().All(v => v.ValueKind == JsonValueKind.String && HasValue(v)),
            };
            if (!fits)
            {
                return false;
            }
        }
        return true;
    }

    /// <summary>An empty value can mean "none" or "all", so it is not accepted.</summary>
    private static bool HasValue(JsonElement value) => value.ValueKind switch
    {
        JsonValueKind.Null or JsonValueKind.Undefined => false,
        JsonValueKind.String => !string.IsNullOrWhiteSpace(value.GetString()),
        JsonValueKind.Array => value.GetArrayLength() > 0,
        JsonValueKind.Object => value.EnumerateObject().Any(),
        _ => true,
    };

    private static bool Within(JsonElement requested, JsonElement allowed)
        => requested.ValueKind == JsonValueKind.Array && allowed.ValueKind == JsonValueKind.Array
            ? requested.EnumerateArray().All(item => allowed.EnumerateArray().Any(entry => Same(item, entry)))
            : Same(requested, allowed);

    /// <summary>Deep equality. Numbers are compared exactly, and an object with one name twice equals nothing.</summary>
    private static bool Same(JsonElement a, JsonElement b)
    {
        if (a.ValueKind != b.ValueKind)
        {
            return false;
        }
        switch (a.ValueKind)
        {
            case JsonValueKind.String:
                return a.GetString() == b.GetString();
            case JsonValueKind.Number:
                return a.GetRawText() == b.GetRawText() || (a.TryGetDecimal(out var x) && b.TryGetDecimal(out var y) && x == y);
            case JsonValueKind.Array:
                return a.GetArrayLength() == b.GetArrayLength() && a.EnumerateArray().Zip(b.EnumerateArray()).All(pair => Same(pair.First, pair.Second));
            case JsonValueKind.Object:
                var left = a.EnumerateObject().ToList();
                var right = b.EnumerateObject().ToList();
                return left.Count == right.Count
                    && left.Select(m => m.Name).Distinct(StringComparer.Ordinal).Count() == left.Count
                    && left.All(m => b.TryGetProperty(m.Name, out var value) && Same(m.Value, value));
            default:
                return true;
        }
    }
}

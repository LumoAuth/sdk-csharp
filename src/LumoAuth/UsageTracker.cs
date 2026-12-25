using System.Collections;
using System.Reflection;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace LumoAuth;

/// <summary>
/// Reads the token count of a model answer for <c>LumoAgent.TrackUsage</c>. It reads only the numeric usage members
/// of the answer and keeps no reference to the answer. It never reads the text of a prompt or of an answer.
/// </summary>
public static class UsageTracker
{
    /// <summary>The time after which a pending total is reported, counted from the first usage that is still pending.</summary>
    public static readonly TimeSpan ReportAfter = TimeSpan.FromSeconds(60);

    /// <summary>The pending token count at which the total is reported at once.</summary>
    public const long ReportAtTokens = 100_000;

    /// <summary>
    /// The total token count of a model answer, or 0 when the answer has none of the known forms. The forms, in this
    /// order: <c>usage.total_tokens</c>; <c>usage.input_tokens</c> + <c>usage.output_tokens</c>;
    /// <c>usage.prompt_tokens</c> + <c>usage.completion_tokens</c>; <c>usageMetadata.totalTokenCount</c>;
    /// <c>usage_metadata.total_tokens</c>; <c>usage_metadata.input_tokens</c> + <c>usage_metadata.output_tokens</c>;
    /// and, for the answer types of .NET libraries, <c>Usage.TotalTokenCount</c> and
    /// <c>Usage.InputTokenCount</c> + <c>Usage.OutputTokenCount</c>. A form counts when its members are whole numbers
    /// that are not negative.
    /// <para>The answer can be a <see cref="JsonElement"/>, a <see cref="JsonNode"/>, a dictionary with string keys,
    /// or an object: a member name matches a property or a field whatever its case and its underscores, so
    /// <c>total_tokens</c> also reads <c>TotalTokens</c>.</para>
    /// </summary>
    public static long TokensFrom(object? answer)
    {
        if (answer is null)
        {
            return 0;
        }
        var usage = Member(answer, "usage");
        var camel = Member(answer, "usageMetadata", exactForObjects: true);
        var snake = Member(answer, "usage_metadata", exactForObjects: true);
        return One(usage, "total_tokens")
               ?? Sum(usage, "input_tokens", "output_tokens")
               ?? Sum(usage, "prompt_tokens", "completion_tokens")
               ?? One(camel, "totalTokenCount")
               ?? One(snake, "total_tokens")
               ?? Sum(snake, "input_tokens", "output_tokens")
               // The answer types of .NET libraries name the same counts in this way.
               ?? One(usage, "totalTokenCount")
               ?? Sum(usage, "inputTokenCount", "outputTokenCount")
               ?? One(Member(answer, "usageMetadata"), "totalTokenCount")
               ?? 0;
    }

    private static long? One(object? holder, string name) => holder is null ? null : Whole(Member(holder, name));

    private static long? Sum(object? holder, string first, string second)
    {
        if (holder is null || Whole(Member(holder, first)) is not { } a || Whole(Member(holder, second)) is not { } b)
        {
            return null;
        }
        return a > long.MaxValue - b ? null : a + b;
    }

    /// <summary>A whole number that is not negative, or null.</summary>
    private static long? Whole(object? value)
    {
        long? number = value switch
        {
            JsonElement { ValueKind: JsonValueKind.Number } element => element.TryGetInt64(out var whole) ? whole
                : element.TryGetDouble(out var real) && real == Math.Floor(real) && Math.Abs(real) < 9e15 ? (long)real : null,
            JsonValue node => node.TryGetValue<long>(out var whole) ? whole
                : node.TryGetValue<int>(out var small) ? small
                : node.TryGetValue<JsonElement>(out var inner) ? Whole(inner)
                : node.TryGetValue<double>(out var real) && real == Math.Floor(real) && Math.Abs(real) < 9e15 ? (long)real : null,
            sbyte or byte or short or ushort or int or uint or long => Convert.ToInt64(value, System.Globalization.CultureInfo.InvariantCulture),
            ulong big => big <= long.MaxValue ? (long)big : null,
            double real => real == Math.Floor(real) && Math.Abs(real) < 9e15 ? (long)real : null,
            float real => real == Math.Floor(real) && Math.Abs(real) < 9e15 ? (long)real : null,
            decimal real => real == Math.Floor(real) && Math.Abs(real) < 9e15m ? (long)real : null,
            _ => null,
        };
        return number is >= 0 ? number : null;
    }

    /// <summary>A member of a JSON object, of a dictionary or of an object. Null when there is none.</summary>
    private static object? Member(object holder, string name, bool exactForObjects = false)
    {
        switch (holder)
        {
            case JsonElement element:
                return element.ValueKind == JsonValueKind.Object && element.TryGetProperty(name, out var value) ? value : null;
            case JsonObject node:
                return node.TryGetPropertyValue(name, out var child) ? child : null;
            case JsonNode:
                return null;
            case IDictionary<string, object?> map:
                return map.TryGetValue(name, out var entry) ? entry : null;
            case IDictionary<string, JsonElement> elements:
                return elements.TryGetValue(name, out var found) ? found : null;
            case IDictionary dictionary:
                return dictionary.Contains(name) ? dictionary[name] : null;
            case string or ValueType:
                return null;
        }
        try
        {
            var wanted = exactForObjects ? name : Plain(name);
            var type = holder.GetType();
            foreach (var property in type.GetProperties(BindingFlags.Public | BindingFlags.Instance))
            {
                if (property.GetIndexParameters().Length == 0 && property.CanRead && (exactForObjects ? property.Name : Plain(property.Name)) == wanted)
                {
                    return property.GetValue(holder);
                }
            }
            foreach (var field in type.GetFields(BindingFlags.Public | BindingFlags.Instance))
            {
                if ((exactForObjects ? field.Name : Plain(field.Name)) == wanted)
                {
                    return field.GetValue(holder);
                }
            }
        }
        catch (Exception e) when (e is TargetInvocationException or MemberAccessException or NotSupportedException or AmbiguousMatchException)
        {
            // A member that cannot be read counts as absent.
        }
        return null;
    }

    private static string Plain(string name) => name.Replace("_", "", StringComparison.Ordinal).ToLowerInvariant();
}

using System.Text.Json;
using System.Text.Json.Serialization;
using LumoAuth.Errors;
using LumoAuth.Models;

namespace LumoAuth.Internal;

/// <summary>
/// The SDK's JSON codec. Internal: the configured <see cref="JsonSerializerOptions"/> is private to
/// the SDK so an application's own serializer settings can never change what goes on the wire.
/// </summary>
public static class Json
{
    /// <summary>The options the SDK encodes and decodes with: snake_case is declared per property, unknown members are ignored, nulls are omitted.</summary>
    public static JsonSerializerOptions Options { get; } = new(JsonSerializerDefaults.Web)
    {
        PropertyNamingPolicy = null,
        PropertyNameCaseInsensitive = false,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        NumberHandling = JsonNumberHandling.AllowReadingFromString,
        Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
        Converters = { new NullAsEmptyCollectionConverter(), new LenientDateTimeOffsetConverter() },
    };

    /// <summary>Encodes a value as UTF-8 JSON bytes.</summary>
    public static byte[] Encode(object? value)
    {
        try
        {
            return JsonSerializer.SerializeToUtf8Bytes(value, value?.GetType() ?? typeof(object), Options);
        }
        catch (Exception e) when (e is JsonException or NotSupportedException)
        {
            throw new LumoAuthValidationException($"could not encode the request body: {e.Message}", e);
        }
    }

    /// <summary>Encodes a value as a JSON string.</summary>
    public static string EncodeToString(object? value) => System.Text.Encoding.UTF8.GetString(Encode(value));

    /// <summary>Parses JSON bytes into an element; a syntax error is a validation exception.</summary>
    public static JsonElement Parse(ReadOnlyMemory<byte> body, string context)
    {
        try
        {
            using var document = JsonDocument.Parse(body);
            return document.RootElement.Clone();
        }
        catch (JsonException e)
        {
            throw new LumoAuthValidationException($"could not decode the response from {context}: {e.Message}", e);
        }
    }

    /// <summary>Parses JSON bytes, returning null rather than throwing on malformed input.</summary>
    public static JsonElement? TryParse(ReadOnlyMemory<byte> body)
    {
        try
        {
            using var document = JsonDocument.Parse(body);
            return document.RootElement.Clone();
        }
        catch (JsonException)
        {
            return null;
        }
    }

    /// <summary>
    /// Converts an element into a typed value. Types implementing <see cref="IRawPayload{T}"/>
    /// additionally receive the complete decoded object, so fields the SDK does not model yet stay
    /// reachable.
    /// </summary>
    public static T? Convert<T>(JsonElement? element, string context) where T : class
    {
        if (element is not { } node || node.ValueKind is JsonValueKind.Null or JsonValueKind.Undefined)
        {
            return null;
        }
        try
        {
            var value = node.Deserialize<T>(Options);
            if (value is IRawPayload<T> raw && node.ValueKind == JsonValueKind.Object)
            {
                value = raw.WithRaw(node);
            }
            return value;
        }
        catch (Exception e) when (e is JsonException or NotSupportedException or InvalidOperationException)
        {
            throw UnreadableAnswer.Error($"could not decode the response from {context}: {e.Message}", e);
        }
    }

    /// <summary>A JSON object as a dictionary of elements; empty for anything that is not an object.</summary>
    public static IReadOnlyDictionary<string, JsonElement> ToDictionary(JsonElement? element)
    {
        if (element is not { ValueKind: JsonValueKind.Object } node)
        {
            return EmptyObject;
        }
        var map = new Dictionary<string, JsonElement>(StringComparer.Ordinal);
        foreach (var property in node.EnumerateObject())
        {
            map[property.Name] = property.Value;
        }
        return map;
    }

    /// <summary>A JSON array as a list of elements; empty for anything that is not an array.</summary>
    public static IReadOnlyList<JsonElement> ToList(JsonElement? element)
    {
        if (element is not { ValueKind: JsonValueKind.Array } node)
        {
            return Array.Empty<JsonElement>();
        }
        return node.EnumerateArray().ToArray();
    }

    /// <summary>A string property of an object element, or null when absent, null or not a string.</summary>
    public static string? GetString(JsonElement? element, string name)
    {
        if (element is { ValueKind: JsonValueKind.Object } node
            && node.TryGetProperty(name, out var value)
            && value.ValueKind == JsonValueKind.String)
        {
            var text = value.GetString();
            return string.IsNullOrEmpty(text) ? null : text;
        }
        return null;
    }

    /// <summary>An integer property of an object element, or 0 when absent or not a number.</summary>
    public static int GetInt(JsonElement? element, string name)
    {
        if (element is { ValueKind: JsonValueKind.Object } node
            && node.TryGetProperty(name, out var value)
            && value.ValueKind == JsonValueKind.Number
            && value.TryGetInt32(out var number))
        {
            return number;
        }
        return 0;
    }

    /// <summary>A property of an object element, or null when absent.</summary>
    public static JsonElement? GetProperty(JsonElement? element, string name)
    {
        return element is { ValueKind: JsonValueKind.Object } node && node.TryGetProperty(name, out var value) ? value : null;
    }

    /// <summary>A plain .NET value for a JSON element: string, long, double, bool, null, a list, or a dictionary.</summary>
    public static object? ToValue(JsonElement element)
    {
        return element.ValueKind switch
        {
            JsonValueKind.String => element.GetString(),
            JsonValueKind.Number => element.TryGetInt64(out var l) ? l : element.GetDouble(),
            JsonValueKind.True => true,
            JsonValueKind.False => false,
            JsonValueKind.Array => element.EnumerateArray().Select(ToValue).ToList(),
            JsonValueKind.Object => element.EnumerateObject().ToDictionary(p => p.Name, p => ToValue(p.Value), StringComparer.Ordinal),
            _ => null,
        };
    }

    /// <summary>Wraps a .NET value (dictionary, list, record, primitive) as a JSON element.</summary>
    public static JsonElement ToElement(object? value)
    {
        return JsonSerializer.SerializeToElement(value, value?.GetType() ?? typeof(object), Options);
    }

    private static readonly IReadOnlyDictionary<string, JsonElement> EmptyObject = new Dictionary<string, JsonElement>();
}

/// <summary>
/// Answers that the SDK cannot read as the expected type. The caller of a detailed call gets a
/// <see cref="LumoAuthValidationException"/>. The yes/no helpers of the SDK answer false for it: an answer that
/// cannot be read is never permission.
/// </summary>
internal static class UnreadableAnswer
{
    /// <summary>The exception for an answer that cannot be read.</summary>
    public static LumoAuthValidationException Error(string message, Exception? innerException = null)
        => new(message, innerException) { IsUnreadableAnswer = true };

    /// <summary>
    /// Reduces a decision to a boolean. True only when <paramref name="decision"/> completed and
    /// <paramref name="allowed"/> is true for it. An answer that cannot be read is false. Every other error
    /// (an argument error, an API error, a transport error) is thrown.
    /// </summary>
    public static async Task<bool> IsFalse<T>(Task<T> decision, Func<T, bool> allowed)
    {
        try
        {
            return allowed(await decision.ConfigureAwait(false));
        }
        catch (LumoAuthValidationException e) when (e.IsUnreadableAnswer)
        {
            return false;
        }
    }
}

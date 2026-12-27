using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace LumoAuth.Models;

/// <summary>
/// A response type that keeps the complete decoded object alongside its typed fields. The LumoAuth
/// API is still growing response fields, so a field this SDK does not model yet is still reachable
/// through <see cref="Raw"/> without dropping to the escape hatch.
/// </summary>
public interface IRawPayload<out T>
{
    /// <summary>The complete decoded response object (<see cref="JsonValueKind.Undefined"/> when unknown).</summary>
    JsonElement Raw { get; }

    /// <summary>A copy carrying the given raw object. Called by the SDK after decoding.</summary>
    T WithRaw(JsonElement raw);
}

/// <summary>
/// Polling parameters for blocking waits (approvals and JIT requests).
/// </summary>
/// <param name="PollInterval">the delay between status polls</param>
/// <param name="Timeout">the longest total wait</param>
public sealed record WaitOptions(TimeSpan PollInterval, TimeSpan Timeout)
{
    /// <summary>
    /// Approval defaults: 1.5s polls, 125s deadline. A request without <c>ExpiresIn</c> stays open for 120 seconds, and
    /// 5 seconds more let the SDK read an answer of the last second.
    /// </summary>
    public static readonly WaitOptions ApprovalDefaults = new(TimeSpan.FromMilliseconds(1500), TimeSpan.FromSeconds(125));

    /// <summary>The approval defaults for a request that stays open for this many seconds. LumoAuth raises a value below 60 to 60.</summary>
    internal static WaitOptions ApprovalDefaultsFor(int? expiresIn)
        => expiresIn is { } seconds ? ApprovalDefaults with { Timeout = TimeSpan.FromSeconds(Math.Max(seconds, 60) + 5.0) } : ApprovalDefaults;

    /// <summary>JIT defaults: 5s polls, 5 minute deadline.</summary>
    public static readonly WaitOptions JitDefaults = new(TimeSpan.FromSeconds(5), TimeSpan.FromMinutes(5));

    /// <summary>Options with the default interval and the default wait: <c>new WaitOptions { Redeem = false }</c>.</summary>
    public WaitOptions() : this(TimeSpan.Zero, TimeSpan.Zero)
    {
    }

    /// <summary>
    /// Whether <c>Approvals.RequireAsync</c> redeems one use of the approval before it returns. Default: true. Set it
    /// to false for an approval with <c>max_uses</c> above 1 and for code that runs the action in another process,
    /// and call <c>Approvals.RedeemAsync</c> right before each run. No other call reads this option.
    /// </summary>
    public bool Redeem { get; init; } = true;

    /// <summary>
    /// Called once by <c>Approvals.RequireAsync</c> and <c>RequestAndWaitAsync</c> with the answer of the create call,
    /// before the wait starts. Use it to show <c>ApprovalUrl</c>, the page where the agent's owner answers. It is not
    /// called when the request reached no one.
    /// </summary>
    public Action<ApprovalResult>? OnCreated { get; init; }

    /// <summary>This instance with any non-positive value replaced by the given defaults.</summary>
    public WaitOptions OrDefaults(WaitOptions defaults)
    {
        var interval = PollInterval > TimeSpan.Zero ? PollInterval : defaults.PollInterval;
        var limit = Timeout > TimeSpan.Zero ? Timeout : defaults.Timeout;
        return this with { PollInterval = interval, Timeout = limit };
    }
}

/// <summary>Small helpers shared by the model types.</summary>
public static class ModelHelpers
{
    /// <summary>Null for blank strings, so <c>is null</c> works on wire values.</summary>
    public static string? BlankToNull(string? value) => string.IsNullOrWhiteSpace(value) ? null : value;

    /// <summary>Splits a space-separated OAuth scope string, dropping empties.</summary>
    public static IReadOnlyList<string> SplitScopes(string? scope)
    {
        return string.IsNullOrWhiteSpace(scope)
            ? Array.Empty<string>()
            : scope.Split(' ', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
    }

    /// <summary>For <c>ToString()</c>: "present" or "absent", never the value of a secret.</summary>
    public static string Presence(string? value) => string.IsNullOrEmpty(value) ? "absent" : "present";

    /// <summary>For <c>ToString()</c>: the names of headers, without their values.</summary>
    public static string HeaderNames(IEnumerable<KeyValuePair<string, string>>? headers)
        => headers is null ? "[]" : "[" + string.Join(", ", headers.Select(h => h.Key)) + "]";

    /// <summary>
    /// The members of a record for <c>ToString()</c>, as the compiler prints them, but with the complete JSON of an answer
    /// or a token (<c>Raw</c>, <c>Claims</c>, <c>Header</c>) as "present" or "absent". That JSON can hold anything that
    /// LumoAuth sent, so it does not belong in a log line.
    /// </summary>
    internal static bool PrintWithoutJson(object record, System.Text.StringBuilder builder, params string[] secrets)
    {
        var first = true;
        foreach (var property in record.GetType().GetProperties(System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.Public))
        {
            if (property.GetIndexParameters().Length > 0)
            {
                continue;
            }
            var value = property.GetValue(record);
            if (secrets.Contains(property.Name, StringComparer.Ordinal))
            {
                value = Presence(value?.ToString());
            }
            else if (property.Name is "Raw" or "Claims" or "Header" && value is null or JsonElement)
            {
                value = value is JsonElement { ValueKind: not JsonValueKind.Undefined } ? "present" : "absent";
            }
            builder.Append(first ? "" : ", ").Append(property.Name).Append(" = ").Append(value);
            first = false;
        }
        return !first;
    }

    /// <summary>Renders scopes for the wire.</summary>
    public static string JoinScopes(IEnumerable<string>? scopes) => scopes is null ? "" : string.Join(' ', scopes);

    /// <summary>Parses an ISO-8601 timestamp (with offset or <c>Z</c>) the server sent; null when it does not parse.</summary>
    public static DateTimeOffset? ParseInstant(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return null;
        }
        return DateTimeOffset.TryParse(value, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var parsed)
            ? parsed
            : null;
    }
}

/// <summary>Reads a timestamp the server sent, tolerating formats System.Text.Json would reject; unparseable values read as null.</summary>
public sealed class LenientDateTimeOffsetConverter : JsonConverter<DateTimeOffset?>
{
    public override bool HandleNull => true;

    public override DateTimeOffset? Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        if (reader.TokenType == JsonTokenType.String)
        {
            return ModelHelpers.ParseInstant(reader.GetString());
        }
        if (reader.TokenType == JsonTokenType.Number && reader.TryGetInt64(out var seconds))
        {
            return DateTimeOffset.FromUnixTimeSeconds(seconds);
        }
        return null;
    }

    public override void Write(Utf8JsonWriter writer, DateTimeOffset? value, JsonSerializerOptions options)
    {
        if (value is { } v)
        {
            writer.WriteStringValue(v.ToString("O", CultureInfo.InvariantCulture));
        }
        else
        {
            writer.WriteNullValue();
        }
    }
}

/// <summary>
/// Reads the answer of an authorization question. The value is true only for the JSON boolean <c>true</c>.
/// The string <c>"true"</c>, the number <c>1</c>, <c>null</c>, an object and an array all read as false, so an answer
/// of another type is never read as permission.
/// </summary>
public sealed class StrictTrueConverter : JsonConverter<bool>
{
    public override bool HandleNull => true;

    public override bool Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        if (reader.TokenType == JsonTokenType.True)
        {
            return true;
        }
        if (reader.TokenType is JsonTokenType.StartObject or JsonTokenType.StartArray)
        {
            reader.Skip();
        }
        return false;
    }

    public override void Write(Utf8JsonWriter writer, bool value, JsonSerializerOptions options)
    {
        writer.WriteBooleanValue(value);
    }
}

/// <summary>Reads a JSON string, and reads a value of every other type as null. Used for a status that must not fail the whole answer.</summary>
public sealed class StringOrNullConverter : JsonConverter<string?>
{
    public override bool HandleNull => true;

    public override string? Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        if (reader.TokenType == JsonTokenType.String)
        {
            return reader.GetString();
        }
        if (reader.TokenType is JsonTokenType.StartObject or JsonTokenType.StartArray)
        {
            reader.Skip();
        }
        return null;
    }

    public override void Write(Utf8JsonWriter writer, string? value, JsonSerializerOptions options)
    {
        if (value is null)
        {
            writer.WriteNullValue();
        }
        else
        {
            writer.WriteStringValue(value);
        }
    }
}

/// <summary>
/// Reads an ID as text whether the server sends it as a JSON number or a string, so a numeric ID
/// such as <c>81</c> reads as <c>"81"</c>. Writes the text as a JSON string.
/// </summary>
/// <summary>Reads a list of strings. A value that is not a list reads as empty, and an entry that is not a string is left out.</summary>
public sealed class StringListOrEmptyConverter : JsonConverter<IReadOnlyList<string>>
{
    public override bool HandleNull => true;

    public override IReadOnlyList<string> Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        using var document = JsonDocument.ParseValue(ref reader);
        if (document.RootElement.ValueKind != JsonValueKind.Array)
        {
            return Array.Empty<string>();
        }
        return document.RootElement.EnumerateArray().Where(e => e.ValueKind == JsonValueKind.String).Select(e => e.GetString()!).ToArray();
    }

    public override void Write(Utf8JsonWriter writer, IReadOnlyList<string> value, JsonSerializerOptions options)
        => JsonSerializer.Serialize(writer, value ?? Array.Empty<string>(), typeof(IEnumerable<string>), options);
}

/// <summary>Reads a whole number. A value of another type, or a number with a fraction, reads as null.</summary>
public sealed class WholeNumberOrNullConverter : JsonConverter<int?>
{
    public override bool HandleNull => true;

    public override int? Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        using var document = JsonDocument.ParseValue(ref reader);
        return document.RootElement.ValueKind == JsonValueKind.Number && document.RootElement.TryGetInt32(out var number) ? number : null;
    }

    public override void Write(Utf8JsonWriter writer, int? value, JsonSerializerOptions options)
    {
        if (value is { } number)
        {
            writer.WriteNumberValue(number);
        }
        else
        {
            writer.WriteNullValue();
        }
    }
}

public sealed class IdAsStringConverter : JsonConverter<string?>
{
    public override bool HandleNull => true;

    public override string? Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        return reader.TokenType switch
        {
            JsonTokenType.Null => null,
            JsonTokenType.String => reader.GetString(),
            // The digits exactly as sent: no rounding through a floating-point type.
            JsonTokenType.Number => System.Text.Encoding.UTF8.GetString(reader.HasValueSequence ? System.Buffers.BuffersExtensions.ToArray(reader.ValueSequence) : reader.ValueSpan.ToArray()),
            _ => throw new JsonException($"an ID must be a string or a number, not {reader.TokenType}"),
        };
    }

    public override void Write(Utf8JsonWriter writer, string? value, JsonSerializerOptions options)
    {
        if (value is null)
        {
            writer.WriteNullValue();
        }
        else
        {
            writer.WriteStringValue(value);
        }
    }
}

/// <summary>
/// Makes <see cref="IReadOnlyList{T}"/> and <see cref="IReadOnlyDictionary{TKey,TValue}"/> members read
/// a JSON <c>null</c> (or an absent member) as an empty collection, so model properties never need a
/// null check.
/// </summary>
public sealed class NullAsEmptyCollectionConverter : JsonConverterFactory
{
    public override bool CanConvert(Type typeToConvert)
    {
        if (!typeToConvert.IsGenericType)
        {
            return false;
        }
        var definition = typeToConvert.GetGenericTypeDefinition();
        return definition == typeof(IReadOnlyList<>) || definition == typeof(IReadOnlyDictionary<,>);
    }

    public override JsonConverter? CreateConverter(Type typeToConvert, JsonSerializerOptions options)
    {
        var arguments = typeToConvert.GetGenericArguments();
        var converterType = arguments.Length == 1
            ? typeof(ListConverter<>).MakeGenericType(arguments[0])
            : typeof(DictionaryConverter<,>).MakeGenericType(arguments[0], arguments[1]);
        return (JsonConverter?)Activator.CreateInstance(converterType);
    }

    private sealed class ListConverter<T> : JsonConverter<IReadOnlyList<T>>
    {
        public override bool HandleNull => true;

        public override IReadOnlyList<T> Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
        {
            if (reader.TokenType == JsonTokenType.Null)
            {
                return Array.Empty<T>();
            }
            return JsonSerializer.Deserialize<List<T>>(ref reader, options) ?? (IReadOnlyList<T>)Array.Empty<T>();
        }

        public override void Write(Utf8JsonWriter writer, IReadOnlyList<T> value, JsonSerializerOptions options)
        {
            JsonSerializer.Serialize(writer, (IEnumerable<T>)value, options);
        }
    }

    private sealed class DictionaryConverter<TKey, TValue> : JsonConverter<IReadOnlyDictionary<TKey, TValue>> where TKey : notnull
    {
        public override bool HandleNull => true;

        public override IReadOnlyDictionary<TKey, TValue> Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
        {
            if (reader.TokenType == JsonTokenType.Null)
            {
                return new Dictionary<TKey, TValue>();
            }
            return JsonSerializer.Deserialize<Dictionary<TKey, TValue>>(ref reader, options) ?? new Dictionary<TKey, TValue>();
        }

        public override void Write(Utf8JsonWriter writer, IReadOnlyDictionary<TKey, TValue> value, JsonSerializerOptions options)
        {
            JsonSerializer.Serialize(writer, (IEnumerable<KeyValuePair<TKey, TValue>>)value, options);
        }
    }
}

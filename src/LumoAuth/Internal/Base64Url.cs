namespace LumoAuth.Internal;

/// <summary>Base64url (RFC 4648 §5) without padding, as JOSE and RFC 9421 use it.</summary>
public static class Base64Url
{
    public static string Encode(ReadOnlySpan<byte> data)
    {
        return Convert.ToBase64String(data).TrimEnd('=').Replace('+', '-').Replace('/', '_');
    }

    /// <summary>Decodes with or without padding; a malformed value throws <see cref="FormatException"/>.</summary>
    public static byte[] Decode(string value)
    {
        var s = value.Trim().TrimEnd('=').Replace('-', '+').Replace('_', '/');
        switch (s.Length % 4)
        {
            case 2: s += "=="; break;
            case 3: s += "="; break;
            case 1: throw new FormatException("invalid base64url length");
        }
        return Convert.FromBase64String(s);
    }
}

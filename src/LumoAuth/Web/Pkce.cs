using System.Security.Cryptography;
using System.Text;
using LumoAuth.Internal;

namespace LumoAuth.Web;

/// <summary>RFC 7636 PKCE: a verifier and its S256 challenge, plus random state tokens.</summary>
public static class Pkce
{
    /// <summary>A generated verifier/challenge pair.</summary>
    public sealed record Pair(string Verifier, string Challenge)
    {
        private bool PrintMembers(StringBuilder builder)
        {
            builder.Append("Verifier = ").Append(Models.ModelHelpers.Presence(Verifier)).Append(", Challenge = ").Append(Challenge);
            return true;
        }
    }

    /// <summary>A fresh 48-byte verifier and its S256 challenge.</summary>
    public static Pair Generate()
    {
        var verifier = RandomToken(48);
        return new Pair(verifier, Challenge(verifier));
    }

    /// <summary>The S256 challenge for a verifier.</summary>
    public static string Challenge(string verifier) => Base64Url.Encode(SHA256.HashData(Encoding.ASCII.GetBytes(verifier)));

    /// <summary><paramref name="byteLength"/> random bytes, base64url-encoded without padding (an OAuth state, for instance).</summary>
    public static string RandomToken(int byteLength) => Base64Url.Encode(RandomNumberGenerator.GetBytes(byteLength));
}

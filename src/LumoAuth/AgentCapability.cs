using System.Text;

namespace LumoAuth;

/// <summary>
/// Agent capability matching, exactly as the LumoAuth server does it.
/// </summary>
/// <remarks>
/// <para>
/// The server stores every capability in one form and matches it with two wildcards, so
/// comparing capability strings with <c>==</c> gets both wrong: <c>tool:search_web</c> is
/// stored as <c>tool.search_web</c>, and <c>invoices.*</c> covers <c>invoices.read</c>.
/// </para>
/// <list type="bullet">
/// <item><description><b>Stored form.</b> Trimmed, ASCII letters lower-cased, <c>:</c> and
/// <c>-</c> turned into <c>.</c>, runs of <c>.</c> collapsed, <c>.</c> trimmed from both
/// ends.</description></item>
/// <item><description><b>Wildcards.</b> <c>*</c> covers every action. A name that ends in
/// <c>.*</c> covers every action under that prefix, at any depth, but not the prefix itself:
/// <c>invoices.*</c> covers <c>invoices.read</c>, never <c>invoices</c>. A <c>*</c> anywhere
/// else is an ordinary character.</description></item>
/// </list>
/// <para>
/// The cases in <c>sdk-contract/vectors/agent-capabilities.json</c> are checked against the
/// server's own matcher, and <c>AgentCapabilityTests</c> checks this class against the same cases.
/// </para>
/// </remarks>
public static class AgentCapability
{
    /// <summary>The bare wildcard that covers every action.</summary>
    public const string Wildcard = "*";

    /// <summary>
    /// Returns a capability in the form that the server stores it: <c>"Invoices:Read"</c> and
    /// <c>"invoices-read"</c> both become <c>"invoices.read"</c>. Only ASCII letters are
    /// lower-cased, as on the server.
    /// </summary>
    public static string Normalize(string? capability)
    {
        if (string.IsNullOrEmpty(capability))
        {
            return string.Empty;
        }
        var start = 0;
        var end = capability.Length;
        while (start < end && IsTrimmed(capability[start]))
        {
            start++;
        }
        while (end > start && IsTrimmed(capability[end - 1]))
        {
            end--;
        }
        var builder = new StringBuilder(end - start);
        var lastDot = false;
        for (var i = start; i < end; i++)
        {
            var c = capability[i];
            if (c is >= 'A' and <= 'Z')
            {
                c = (char)(c + ('a' - 'A'));
            }
            else if (c is ':' or '-')
            {
                c = '.';
            }
            if (c == '.')
            {
                if (lastDot)
                {
                    continue;
                }
                lastDot = true;
            }
            else
            {
                lastDot = false;
            }
            builder.Append(c);
        }
        return builder.ToString().Trim('.');
    }

    /// <summary>
    /// Whether one capability covers an action, in any spelling of either.
    /// <c>Covers("users:*", "USERS-DELETE")</c> is true; <c>Covers("invoices.*", "invoices")</c> is false.
    /// </summary>
    public static bool Covers(string? capability, string? action)
    {
        var cap = Normalize(capability);
        var act = Normalize(action);
        if (cap.Length == 0 || act.Length == 0)
        {
            return false;
        }
        if (cap == Wildcard || cap == act)
        {
            return true;
        }
        if (cap.EndsWith(".*", StringComparison.Ordinal))
        {
            return act.StartsWith(cap[..^1], StringComparison.Ordinal);
        }
        return false;
    }

    /// <summary>Whether any capability in the list covers the action. Null entries are ignored.</summary>
    public static bool AnyCovers(IEnumerable<string?>? capabilities, string? action)
        => capabilities is not null && capabilities.Any(capability => capability is not null && Covers(capability, action));

    /// <summary>PHP's trim() default set: space, tab, LF, CR, NUL, vertical tab.</summary>
    private static bool IsTrimmed(char c) => c is ' ' or '\t' or '\n' or '\r' or '\0' or '\v';
}

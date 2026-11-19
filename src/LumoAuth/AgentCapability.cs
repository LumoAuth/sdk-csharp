using System.Text;

namespace LumoAuth;

/// <summary>
/// Agent capability matching, exactly as the LumoAuth server does it.
/// </summary>
/// <remarks>
/// <para>
/// A capability is one of the agent's OAuth scope values, in the form
/// <c>&lt;resource&gt;:&lt;action&gt;</c> (<c>invoices:read</c>, <c>web:search</c>).
/// LumoAuth refuses the dot form (<c>invoices.read</c>) when a capability is registered or a
/// scope is requested for its API. The server compares capabilities in one canonical form with
/// two wildcards, so comparing capability strings with <c>==</c> gets both wrong: a dotted
/// permission slug such as <c>invoices.read</c> compares equal to <c>invoices:read</c>, and
/// <c>invoices:*</c> covers <c>invoices:read</c>.
/// </para>
/// <list type="bullet">
/// <item><description><b>Canonical form</b> (used only to compare). Trimmed, ASCII letters lower-cased, <c>.</c> turned
/// into <c>:</c>, runs of <c>:</c> collapsed, <c>:</c> trimmed from both ends. A <c>-</c> is
/// part of a name (<c>pull-requests:comment</c>), not a separator.</description></item>
/// <item><description><b>Wildcards.</b> <c>*</c> covers every action. A name that ends in
/// <c>:*</c> covers every action under that prefix, at any depth, but not the prefix itself:
/// <c>invoices:*</c> covers <c>invoices:read</c>, never <c>invoices</c>. A <c>*</c> anywhere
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

    /// <summary>Separates the resource from the action, and further parts.</summary>
    private const char Separator = ':';

    /// <summary>
    /// Returns a capability in the canonical form that the server compares: <c>"Invoices.Read"</c> and
    /// <c>"invoices::read"</c> both become <c>"invoices:read"</c>, while <c>"invoices-read"</c>
    /// stays as it is. Only ASCII letters are lower-cased, as on the server.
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
        var lastSeparator = false;
        for (var i = start; i < end; i++)
        {
            var c = capability[i];
            if (c is >= 'A' and <= 'Z')
            {
                c = (char)(c + ('a' - 'A'));
            }
            else if (c == '.')
            {
                c = Separator;
            }
            if (c == Separator)
            {
                if (lastSeparator)
                {
                    continue;
                }
                lastSeparator = true;
            }
            else
            {
                lastSeparator = false;
            }
            builder.Append(c);
        }
        return builder.ToString().Trim(Separator);
    }

    /// <summary>
    /// Whether one capability covers an action, in any spelling of either.
    /// <c>Covers("users:*", "USERS.DELETE")</c> is true; <c>Covers("invoices:*", "invoices")</c>
    /// and <c>Covers("invoices:read", "invoices-read")</c> are false.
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
        if (cap.EndsWith(":*", StringComparison.Ordinal))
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

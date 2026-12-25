using System.Collections.Concurrent;

namespace LumoAuth;

/// <summary>
/// The environment variables that the SDK reads, and the one place that reads them. Every name starts with
/// <c>LUMOAUTH_</c>. A name that an earlier release read is still read when the standard name is unset or empty.
/// An explicit option always has priority over the environment.
/// </summary>
public static class LumoAuthEnvironment
{
    /// <summary>The base URL of the LumoAuth region. Default: <c>https://app.lumoauth.dev</c>.</summary>
    public const string Url = "LUMOAUTH_URL";

    /// <summary>The organization's slug.</summary>
    public const string OrgId = "LUMOAUTH_ORG_ID";

    /// <summary>The organization's custom domain.</summary>
    public const string CustomDomain = "LUMOAUTH_CUSTOM_DOMAIN";

    /// <summary>An organization API key, for the client of an application's back end.</summary>
    public const string ApiKey = "LUMOAUTH_API_KEY";

    /// <summary>The client ID of a confidential application.</summary>
    public const string ClientId = "LUMOAUTH_CLIENT_ID";

    /// <summary>The client secret of that application.</summary>
    public const string ClientSecret = "LUMOAUTH_CLIENT_SECRET";

    /// <summary>The agent's registry ID (<c>agt_…</c>), for calls that name the agent in the path, such as workload attestation.</summary>
    public const string AgentId = "LUMOAUTH_AGENT_ID";

    /// <summary>The client ID that the agent client sends to the token endpoint.</summary>
    public const string AgentClientId = "LUMOAUTH_AGENT_CLIENT_ID";

    /// <summary>The agent's client secret. An enrolled agent has none.</summary>
    public const string AgentClientSecret = "LUMOAUTH_AGENT_CLIENT_SECRET";

    /// <summary>The PEM private key of an agent that authenticates with <c>private_key_jwt</c>.</summary>
    public const string AgentPrivateKey = "LUMOAUTH_AGENT_PRIVATE_KEY";

    /// <summary>The <c>kid</c> of that key.</summary>
    public const string AgentKeyId = "LUMOAUTH_AGENT_KEY_ID";

    /// <summary>An agent API key (<c>agk_…</c>).</summary>
    public const string AgentApiKey = "LUMOAUTH_AGENT_API_KEY";

    /// <summary>The name of the stored enrollment that the agent client loads. Default: <c>default</c>.</summary>
    public const string AgentProfile = "LUMOAUTH_AGENT_PROFILE";

    /// <summary>The directory of LumoAuth's files on this machine. Default: <c>.lumoauth</c> in the user's home directory.</summary>
    public const string Home = "LUMOAUTH_HOME";

    /// <summary>The resource identifier of an API that verifies LumoAuth access tokens (read by <c>LumoAuth.AspNetCore</c>).</summary>
    public const string Audience = "LUMOAUTH_AUDIENCE";

    /// <summary><c>1</c> or <c>true</c> switches on usage tracking of the agent client.</summary>
    public const string ReportUsage = "LUMOAUTH_REPORT_USAGE";

    /// <summary>
    /// The names that an earlier release read, for each standard name. A legacy name is read only when the standard
    /// name is unset or empty.
    /// </summary>
    public static IReadOnlyDictionary<string, IReadOnlyList<string>> LegacyNames { get; } = new Dictionary<string, IReadOnlyList<string>>(StringComparer.Ordinal)
    {
        [OrgId] = new[] { "LUMO_ORG_ID" },
        [ClientId] = new[] { "LUMO_CLIENT_ID" },
        [ClientSecret] = new[] { "LUMO_CLIENT_SECRET" },
        [AgentClientId] = new[] { "AGENT_CLIENT_ID" },
        [AgentClientSecret] = new[] { "AGENT_CLIENT_SECRET" },
        [AgentPrivateKey] = new[] { "AGENT_PRIVATE_KEY" },
        [AgentKeyId] = new[] { "AGENT_KEY_ID" },
    };

    /// <summary>
    /// The value of a standard name: the standard name when it is set and not empty, otherwise the first legacy
    /// name that is. Null when none has a value. When both are set with different values, the SDK writes one warning
    /// for each process to the standard error stream. It gives the two names and never a value.
    /// </summary>
    public static string? Get(string name) => Get(name, Environment.GetEnvironmentVariable);

    /// <summary><see cref="Get(string)"/> over another source of values, such as an application's configuration.</summary>
    public static string? Get(string name, Func<string, string?> source)
    {
        ArgumentNullException.ThrowIfNull(name);
        ArgumentNullException.ThrowIfNull(source);
        var value = source(name) is { } standard && !string.IsNullOrWhiteSpace(standard) ? standard : null;
        if (LegacyNames.TryGetValue(name, out var legacy))
        {
            foreach (var old in legacy)
            {
                if (source(old) is not { } earlier || string.IsNullOrWhiteSpace(earlier))
                {
                    continue;
                }
                if (value is null)
                {
                    return earlier;
                }
                if (!string.Equals(earlier, value, StringComparison.Ordinal) && ConflictsLogged.TryAdd((name, old), true))
                {
                    Warn($"LumoAuth: {name} and {old} are both set, with different values. {name} is used: remove {old}.");
                }
            }
        }
        return value;
    }

    /// <summary>The pairs of names that this process has warned about.</summary>
    internal static ConcurrentDictionary<(string Name, string Legacy), bool> ConflictsLogged { get; } = new();

    /// <summary>Writes a warning. The core package has no logging dependency.</summary>
    internal static Action<string> Warn { get; set; } = message => Console.Error.WriteLine(message);

    /// <summary>Whether a switch such as <see cref="ReportUsage"/> is on: only for the values <c>1</c>, <c>true</c>, <c>TRUE</c> and <c>True</c>.</summary>
    public static bool IsOn(string name) => IsOnValue(Get(name));

    /// <summary>Whether the value of a switch means "on": only <c>1</c>, <c>true</c>, <c>TRUE</c> and <c>True</c>.</summary>
    public static bool IsOnValue(string? value) => value is "1" or "true" or "TRUE" or "True";
}

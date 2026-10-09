using System.Reflection;

namespace LumoAuth;

/// <summary>SDK version and the default User-Agent.</summary>
public static class SdkVersion
{
    /// <summary>The version reported in the User-Agent header, read from the assembly's informational version.</summary>
    public static string Version { get; } = Load();

    /// <summary><c>lumoauth-dotnet/&lt;version&gt; (.NET &lt;runtime version&gt;)</c>.</summary>
    public static string UserAgent { get; } = $"lumoauth-dotnet/{Version} (.NET {Environment.Version})";

    private static string Load()
    {
        var informational = typeof(SdkVersion).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion;
        if (string.IsNullOrWhiteSpace(informational))
        {
            return typeof(SdkVersion).Assembly.GetName().Version?.ToString(3) ?? "0.0.0-dev";
        }
        // Strip the source-link commit hash: "1.0.0+abc123" -> "1.0.0".
        var plus = informational.IndexOf('+', StringComparison.Ordinal);
        return plus < 0 ? informational : informational[..plus];
    }
}

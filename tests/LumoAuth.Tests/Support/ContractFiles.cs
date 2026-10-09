using System.Text.Json;

namespace LumoAuth.Tests.Support;

/// <summary>Locates <c>sdk-contract/</c> (a sibling of sdk-csharp in the umbrella checkout, or <c>LUMO_SDK_CONTRACT</c>).</summary>
public static class ContractFiles
{
    public static string? Dir()
    {
        var env = Environment.GetEnvironmentVariable("LUMO_SDK_CONTRACT");
        if (!string.IsNullOrWhiteSpace(env) && File.Exists(Path.Combine(env, "routes.json")))
        {
            return env;
        }
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            var candidate = Path.Combine(dir.FullName, "sdk-contract");
            if (File.Exists(Path.Combine(candidate, "routes.json")))
            {
                return candidate;
            }
            dir = dir.Parent;
        }
        return null;
    }

    public static string RepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "LumoAuth.sln")))
        {
            dir = dir.Parent;
        }
        return dir?.FullName ?? throw new InvalidOperationException("sdk-csharp root not found");
    }

    public static JsonElement Load(string file)
    {
        var dir = Dir() ?? throw new InvalidOperationException("sdk-contract not found");
        using var document = JsonDocument.Parse(File.ReadAllBytes(Path.Combine(dir, file)));
        return document.RootElement.Clone();
    }
}

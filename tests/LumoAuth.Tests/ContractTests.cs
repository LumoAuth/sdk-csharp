using System.Text.Json;
using System.Text.RegularExpressions;
using LumoAuth.Errors;
using LumoAuth.Tests.Support;
using Xunit;

namespace LumoAuth.Tests;

/// <summary>
/// Conformance against the cross-SDK contract (<c>../sdk-contract</c>): every registered route
/// exists in routes.json with the same method; every contract route in a claimed namespace is
/// registered (or allowlisted); every error code in errors.json has an <see cref="ErrorCodes"/>
/// constant and a class. Skips when the contract is not checked out next to sdk-csharp.
/// </summary>
public class ContractTests
{
    private static string Key(string method, string path) => method + " " + Regex.Replace(path, @"\{[^}]+\}", "{}");

    private static bool HasContract => ContractFiles.Dir() is not null;

    [SkippableFact]
    public void EveryRegisteredRouteIsInTheContract()
    {
        Skip.IfNot(HasContract, "sdk-contract not found (set LUMO_SDK_CONTRACT)");
        var known = new Dictionary<string, JsonElement>();
        foreach (var route in ContractFiles.Load("routes.json").GetProperty("routes").EnumerateArray())
        {
            known[Key(route.GetProperty("method").GetString()!, route.GetProperty("path").GetString()!)] = route;
        }
        foreach (var (name, route) in Routes.All)
        {
            Assert.True(known.ContainsKey(Key(route.Method, route.Path)), $"{name} ({route.Method} {route.Path}) is in routes.json");
            Assert.Equal(name, known[Key(route.Method, route.Path)].GetProperty("name").GetString());
        }
    }

    [SkippableFact]
    public void EveryClaimedContractRouteIsRegistered()
    {
        Skip.IfNot(HasContract, "sdk-contract not found (set LUMO_SDK_CONTRACT)");
        var contract = ContractFiles.Load("routes.json");
        var me = ContractFiles.Load("features.json").GetProperty("sdks").GetProperty("csharp");
        var claimed = me.GetProperty("namespaces").EnumerateArray().Select(n => n.GetString()!).ToHashSet();
        var allowed = me.TryGetProperty("known_missing_routes", out var a) ? a : default;
        var have = Routes.All.Values.Select(r => Key(r.Method, r.Path)).ToHashSet();
        foreach (var route in contract.GetProperty("routes").EnumerateArray())
        {
            if (!claimed.Contains(route.GetProperty("namespace").GetString()!))
            {
                continue;
            }
            var name = route.GetProperty("name").GetString()!;
            var present = have.Contains(Key(route.GetProperty("method").GetString()!, route.GetProperty("path").GetString()!));
            if (allowed.ValueKind == JsonValueKind.Object && allowed.TryGetProperty(name, out _))
            {
                Assert.False(present, $"{name} is listed in known_missing_routes but Routes has it");
                continue;
            }
            Assert.True(present, $"contract route {name} is registered");
        }
    }

    [SkippableFact]
    public void EveryContractErrorCodeHasAConstantAndAClass()
    {
        Skip.IfNot(HasContract, "sdk-contract not found (set LUMO_SDK_CONTRACT)");
        var codes = typeof(ErrorCodes).GetFields(System.Reflection.BindingFlags.Public | System.Reflection.BindingFlags.Static)
            .Where(f => f.IsLiteral && f.FieldType == typeof(string))
            .Select(f => (string)f.GetRawConstantValue()!)
            .ToHashSet();
        var errors = ContractFiles.Load("errors.json").GetProperty("errors");
        foreach (var error in errors.EnumerateArray())
        {
            Assert.Contains(error.GetProperty("code").GetString()!, codes);
            Assert.True(error.TryGetProperty("csharp", out var cs), $"{error.GetProperty("name").GetString()} names its C# class");
            var type = typeof(LumoAuthException).Assembly.GetType("LumoAuth.Errors." + cs.GetString());
            Assert.True(type is not null, $"LumoAuth.Errors.{cs.GetString()} exists");
            Assert.True(typeof(LumoAuthException).IsAssignableFrom(type), $"{cs.GetString()} extends LumoAuthException");
        }
        Assert.Equal(errors.GetArrayLength(), codes.Count);
    }

    [SkippableFact]
    public void ErrorClassesFollowTheParentsAndTheMapsOfTheContract()
    {
        Skip.IfNot(HasContract, "sdk-contract not found (set LUMO_SDK_CONTRACT)");
        var contract = ContractFiles.Load("errors.json");
        var byName = contract.GetProperty("errors").EnumerateArray().ToDictionary(e => e.GetProperty("name").GetString()!);
        Type ClassOf(JsonElement error) => typeof(LumoAuthException).Assembly.GetType("LumoAuth.Errors." + error.GetProperty("csharp").GetString())!;
        foreach (var error in byName.Values)
        {
            if (error.GetProperty("parent").ValueKind == JsonValueKind.Null)
            {
                continue;
            }
            var parent = ClassOf(byName[error.GetProperty("parent").GetString()!]);
            Assert.True(ClassOf(error).BaseType == parent, $"{ClassOf(error).Name} extends {parent.Name}");
        }
        foreach (var entry in contract.GetProperty("http_status_map").EnumerateObject())
        {
            var raised = LumoAuthApiException.Create(int.Parse(entry.Name, System.Globalization.CultureInfo.InvariantCulture), null, "m", null);
            Assert.Equal(ClassOf(byName[entry.Value.GetString()!]), raised.GetType());
        }
        foreach (var entry in contract.GetProperty("body_code_map").EnumerateObject())
        {
            var error = byName[entry.Value.GetString()!];
            // The body code wins whatever the status: the class's own status, 400 (OAuth endpoints) and a 500.
            var statuses = new List<int> { 400, 500 };
            if (error.GetProperty("status").ValueKind == JsonValueKind.Number)
            {
                statuses.Add(error.GetProperty("status").GetInt32());
            }
            foreach (var status in statuses)
            {
                var raised = LumoAuthApiException.Create(status, entry.Name, "m", null);
                Assert.True(ClassOf(error) == raised.GetType(), $"{entry.Name} with status {status} raises {ClassOf(error).Name}, not {raised.GetType().Name}");
            }
        }
    }

    [SkippableFact]
    public void SdkVersionMatchesFeatures()
    {
        Skip.IfNot(HasContract, "sdk-contract not found (set LUMO_SDK_CONTRACT)");
        var me = ContractFiles.Load("features.json").GetProperty("sdks").GetProperty("csharp");
        Assert.Equal(me.GetProperty("version").GetString(), SdkVersion.Version);
    }

    [SkippableFact]
    public void RoutesFileIsCurrent()
    {
        Skip.IfNot(HasContract, "sdk-contract not found (set LUMO_SDK_CONTRACT)");
        // Routes.cs is gen-csharp-routes.py's output for the whole contract (CI diffs the two). A route that the SDK
        // does not implement yet is listed in known_missing_routes and stays out of the registry.
        var missing = ContractFiles.Load("features.json").GetProperty("sdks").GetProperty("csharp").TryGetProperty("known_missing_routes", out var allowed)
            ? allowed.EnumerateObject().Select(p => p.Name).ToHashSet(StringComparer.Ordinal)
            : new HashSet<string>(StringComparer.Ordinal);
        var contract = ContractFiles.Load("routes.json").GetProperty("routes").EnumerateArray()
            .Where(r => !missing.Contains(r.GetProperty("name").GetString()!))
            .Select(r => (r.GetProperty("name").GetString()!, r.GetProperty("method").GetString()!, r.GetProperty("path").GetString()!))
            .OrderBy(r => r.Item1, StringComparer.Ordinal).ToArray();
        var registry = Routes.All.Select(kv => (kv.Key, kv.Value.Method, kv.Value.Path)).OrderBy(r => r.Key, StringComparer.Ordinal).ToArray();
        Assert.Equal(contract, registry);
    }
}

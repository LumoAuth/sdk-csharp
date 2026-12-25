using System.Reflection;
using System.Text.Json;
using System.Text.RegularExpressions;
using LumoAuth.Errors;
using LumoAuth.Models;
using LumoAuth.Resources;
using LumoAuth.Tests.Support;
using Xunit;
using static LumoAuth.Tests.Support.FakeServer;

namespace LumoAuth.Tests;

/// <summary><c>sdk-contract/env.json</c>: the SDK reads the standard names first and the names of earlier releases second.</summary>
public sealed partial class EnvironmentVectorTests
{
    private readonly FakeServer _server = new();

    private static JsonElement Contract() => ContractFiles.Load("env.json");

    private static Dictionary<string, string> Constants()
        => typeof(LumoAuthEnvironment).GetFields(BindingFlags.Public | BindingFlags.Static)
            .Where(f => f.IsLiteral && f.FieldType == typeof(string))
            .ToDictionary(f => f.Name, f => (string)f.GetRawConstantValue()!);

    /// <summary>Runs a body with environment values and puts the earlier values back.</summary>
    private static void With(Dictionary<string, string?> values, Action body)
    {
        var before = values.Keys.ToDictionary(k => k, Environment.GetEnvironmentVariable);
        try
        {
            foreach (var (name, value) in values)
            {
                Environment.SetEnvironmentVariable(name, value);
            }
            body();
        }
        finally
        {
            foreach (var (name, value) in before)
            {
                Environment.SetEnvironmentVariable(name, value);
            }
        }
    }

    [SkippableFact]
    public void TheSdkKnowsExactlyTheNamesThatTheContractListsForIt()
    {
        Skip.IfNot(ContractFiles.Dir() is not null, "sdk-contract not found");
        var contract = Contract();
        var mine = contract.GetProperty("names").EnumerateArray()
            .Where(n => n.GetProperty("read_by").EnumerateArray().Any(l => l.GetString() == "csharp")).ToList();
        var known = Constants().Values.ToHashSet(StringComparer.Ordinal);
        Assert.Equal(mine.Select(n => n.GetProperty("name").GetString()!).OrderBy(n => n, StringComparer.Ordinal), known.OrderBy(n => n, StringComparer.Ordinal));
        foreach (var name in mine)
        {
            var standard = name.GetProperty("name").GetString()!;
            var legacy = name.GetProperty("legacy").EnumerateArray().Select(l => l.GetString()!).ToArray();
            Assert.Equal(legacy, LumoAuthEnvironment.LegacyNames.TryGetValue(standard, out var listed) ? listed : Array.Empty<string>());
        }
        // No legacy name of a value that this SDK does not read, and no retired name.
        var every = known.Concat(LumoAuthEnvironment.LegacyNames.Values.SelectMany(l => l)).ToHashSet(StringComparer.Ordinal);
        foreach (var retired in contract.GetProperty("retired").EnumerateArray())
        {
            Assert.DoesNotContain(retired.GetProperty("name").GetString()!, every);
        }
        foreach (var other in contract.GetProperty("names").EnumerateArray().Except(mine))
        {
            Assert.DoesNotContain(other.GetProperty("name").GetString()!, every);
            Assert.All(other.GetProperty("legacy").EnumerateArray(), l => Assert.DoesNotContain(l.GetString()!, every));
        }
    }

    [Fact]
    public void TwoDifferentValuesGiveOneWarningWithoutTheValues()
    {
        var pair = ("LUMOAUTH_AGENT_CLIENT_SECRET", "AGENT_CLIENT_SECRET");
        var before = LumoAuthEnvironment.Warn;
        var lines = new System.Collections.Concurrent.ConcurrentQueue<string>();
        LumoAuthEnvironment.ConflictsLogged.TryRemove(pair, out _);
        LumoAuthEnvironment.Warn = lines.Enqueue;
        try
        {
            string? Read(string standard, string old) => LumoAuthEnvironment.Get(pair.Item1, key => key == pair.Item1 ? standard : key == pair.Item2 ? old : null);
            Assert.Equal("same-value", Read("same-value", "same-value"));
            Assert.DoesNotContain(lines, l => l.Contains(pair.Item1));
            Assert.Equal("new-value", Read("new-value", "old-value"));
            Assert.Equal("new-value", Read("new-value", "old-value"));
        }
        finally
        {
            LumoAuthEnvironment.Warn = before;
        }
        Assert.Equal("LumoAuth: LUMOAUTH_AGENT_CLIENT_SECRET and AGENT_CLIENT_SECRET are both set, with different values. "
            + "LUMOAUTH_AGENT_CLIENT_SECRET is used: remove AGENT_CLIENT_SECRET.", Assert.Single(lines, l => l.Contains(pair.Item1)));
    }

    [SkippableFact]
    public void TheStandardNameWinsAndALegacyNameIsReadWhenTheStandardNameIsUnsetOrEmpty()
    {
        Skip.IfNot(ContractFiles.Dir() is not null, "sdk-contract not found");
        var ran = 0;
        foreach (var (standard, legacy) in LumoAuthEnvironment.LegacyNames)
        {
            foreach (var old in legacy)
            {
                With(new() { [standard] = "standard-value", [old] = "legacy-value" }, () => Assert.Equal("standard-value", LumoAuthEnvironment.Get(standard)));
                With(new() { [standard] = null, [old] = "legacy-value" }, () => Assert.Equal("legacy-value", LumoAuthEnvironment.Get(standard)));
                With(new() { [standard] = "", [old] = "legacy-value" }, () => Assert.Equal("legacy-value", LumoAuthEnvironment.Get(standard)));
                With(new() { [standard] = "  ", [old] = "legacy-value" }, () => Assert.Equal("legacy-value", LumoAuthEnvironment.Get(standard)));
                With(new() { [standard] = null, [old] = null }, () => Assert.Null(LumoAuthEnvironment.Get(standard)));
                ran++;
            }
        }
        Assert.True(ran >= 7);
        // A name that the contract retired is not a fallback of any credential.
        With(new() { ["LUMOAUTH_API_KEY"] = null, ["LUMOAUTH_CLIENT_SECRET"] = null, ["LUMO_CLIENT_SECRET"] = null, ["LUMOAUTH_SECRET_KEY"] = "retired-value" }, () =>
        {
            Assert.Null(LumoAuthEnvironment.Get(LumoAuthEnvironment.ApiKey));
            Assert.Null(LumoAuthEnvironment.Get(LumoAuthEnvironment.ClientSecret));
        });
    }

    [Fact]
    public void TheClientReadsItsOptionsFromTheStandardNamesAndAnOptionWins()
    {
        var names = new Dictionary<string, string?>
        {
            ["LUMOAUTH_URL"] = "https://eu.lumo.test/", ["LUMOAUTH_ORG_ID"] = "standard-org", ["LUMO_ORG_ID"] = "legacy-org",
            ["LUMOAUTH_API_KEY"] = "lmk_env", ["LUMOAUTH_CUSTOM_DOMAIN"] = null,
        };
        With(names, () =>
        {
            using var lumo = new LumoAuthClient(new LumoAuthOptions());
            Assert.Equal("https://eu.lumo.test", lumo.BaseUrl);
            Assert.Equal("standard-org", lumo.OrgId);
            using var named = new LumoAuthClient(new LumoAuthOptions { OrgId = "option-org", BaseUrl = "https://option.lumo.test" });
            Assert.Equal("option-org", named.OrgId);
            Assert.Equal("https://option.lumo.test", named.BaseUrl);
        });
        With(new() { ["LUMOAUTH_ORG_ID"] = "", ["LUMO_ORG_ID"] = "legacy-org", ["LUMOAUTH_API_KEY"] = "lmk_env" }, () =>
        {
            using var lumo = new LumoAuthClient(new LumoAuthOptions());
            Assert.Equal("legacy-org", lumo.OrgId);
        });
    }

    [Fact]
    public async Task TheApplicationCredentialComesFromTheStandardNames()
    {
        _server.On("/orgs/acme/api/v1/oauth/token", Reply.Json(new { access_token = "TXN", issued_token_type = AuthResource.TransactionTokenType }));
        var cases = new (Dictionary<string, string?> Env, string Id, string Secret)[]
        {
            (new() { ["LUMOAUTH_CLIENT_ID"] = "standard-app", ["LUMOAUTH_CLIENT_SECRET"] = "standard-secret", ["LUMO_CLIENT_ID"] = "legacy-app", ["LUMO_CLIENT_SECRET"] = "legacy-secret" }, "standard-app", "standard-secret"),
            (new() { ["LUMOAUTH_CLIENT_ID"] = null, ["LUMOAUTH_CLIENT_SECRET"] = null, ["LUMO_CLIENT_ID"] = "legacy-app", ["LUMO_CLIENT_SECRET"] = "legacy-secret" }, "legacy-app", "legacy-secret"),
            (new() { ["LUMOAUTH_CLIENT_ID"] = "", ["LUMOAUTH_CLIENT_SECRET"] = "", ["LUMO_CLIENT_ID"] = "legacy-app", ["LUMO_CLIENT_SECRET"] = "legacy-secret" }, "legacy-app", "legacy-secret"),
        };
        foreach (var (env, id, secret) in cases)
        {
            var before = env.Keys.ToDictionary(k => k, Environment.GetEnvironmentVariable);
            try
            {
                foreach (var (name, value) in env)
                {
                    Environment.SetEnvironmentVariable(name, value);
                }
                using var lumo = _server.NewClient();
                await lumo.Auth.RequestTransactionTokenAsync("USER_ACCESS_TOKEN");
                Assert.Equal(id, _server.Last.Form()["client_id"]);
                Assert.Equal(secret, _server.Last.Form()["client_secret"]);
                // An option wins over the environment.
                using var named = _server.NewClient(configure: o => { o.ClientId = "option-app"; o.ClientSecret = "option-secret"; });
                await named.Auth.RequestTransactionTokenAsync("USER_ACCESS_TOKEN");
                Assert.Equal("option-app", _server.Last.Form()["client_id"]);
                Assert.Equal("option-secret", _server.Last.Form()["client_secret"]);
            }
            finally
            {
                foreach (var (name, value) in before)
                {
                    Environment.SetEnvironmentVariable(name, value);
                }
            }
        }
    }

    [Fact]
    public void TheAgentReadsItsCredentialFromTheStandardNamesFirst()
    {
        var home = Path.Combine(Path.GetTempPath(), "lumoauth-env-" + Guid.NewGuid().ToString("N"));
        var clear = new Dictionary<string, string?>
        {
            ["LUMOAUTH_AGENT_CLIENT_ID"] = null, ["LUMOAUTH_AGENT_CLIENT_SECRET"] = null, ["LUMOAUTH_AGENT_PRIVATE_KEY"] = null, ["LUMOAUTH_AGENT_KEY_ID"] = null,
            ["LUMOAUTH_AGENT_API_KEY"] = null, ["AGENT_CLIENT_ID"] = null, ["AGENT_CLIENT_SECRET"] = null, ["AGENT_PRIVATE_KEY"] = null, ["AGENT_KEY_ID"] = null,
        };
        LumoAgent Agent() => new(new LumoAgentOptions { BaseUrl = Url, OrgId = "acme", Home = home });
        With(new(clear) { ["LUMOAUTH_AGENT_CLIENT_ID"] = "standard-agent", ["LUMOAUTH_AGENT_CLIENT_SECRET"] = "standard-secret", ["AGENT_CLIENT_ID"] = "legacy-agent", ["AGENT_CLIENT_SECRET"] = "legacy-secret" }, () =>
        {
            using var agent = Agent();
            Assert.Equal("standard-agent", agent.ClientId);
            Assert.Equal("standard-secret", agent.ClientSecret);
        });
        With(new(clear) { ["AGENT_CLIENT_ID"] = "legacy-agent", ["AGENT_CLIENT_SECRET"] = "legacy-secret" }, () =>
        {
            using var agent = Agent();
            Assert.Equal("legacy-agent", agent.ClientId);
            Assert.Equal("legacy-secret", agent.ClientSecret);
        });
        With(new(clear) { ["LUMOAUTH_AGENT_CLIENT_ID"] = "", ["LUMOAUTH_AGENT_CLIENT_SECRET"] = "", ["AGENT_CLIENT_ID"] = "legacy-agent", ["AGENT_CLIENT_SECRET"] = "legacy-secret" }, () =>
        {
            using var agent = Agent();
            Assert.Equal("legacy-agent", agent.ClientId);
            Assert.Equal("legacy-secret", agent.ClientSecret);
        });
        using var key = LumoAuth.Jose.JwtSigningKey.Generate("ES256");
        With(new(clear) { ["LUMOAUTH_AGENT_CLIENT_ID"] = "agt_1", ["AGENT_PRIVATE_KEY"] = key.ExportPrivateKeyPem(), ["AGENT_KEY_ID"] = "legacy-kid" }, () =>
        {
            using var agent = Agent();
            Assert.Equal("legacy-kid", agent.ClientAssertionSigner!.KeyId);
        });
        With(new(clear) { ["LUMOAUTH_AGENT_API_KEY"] = "agk_from_env" }, () =>
        {
            using var agent = Agent();
            Assert.True(agent.UsesApiKey);
        });
    }

    [Fact]
    public async Task TheAgentIdOfAnAttestationComesFromTheStandardName()
    {
        _server.On("/orgs/acme/api/v1/agents/agt_env/attest", Reply.Json(new { access_token = "T", token_type = "Bearer", expires_in = 900 }));
        _server.On("/orgs/acme/api/v1/agents/agt_given/attest", Reply.Json(new { access_token = "T", token_type = "Bearer", expires_in = 900 }));
        using var lumo = _server.NewClient();
        var before = Environment.GetEnvironmentVariable("LUMOAUTH_AGENT_ID");
        try
        {
            Environment.SetEnvironmentVariable("LUMOAUTH_AGENT_ID", "agt_env");
            await lumo.Agents.AttestAsync(WorkloadAttestationRequest.ForConfiguredAgent("WORKLOAD.TOKEN"));
            Assert.Equal("/orgs/acme/api/v1/agents/agt_env/attest", _server.Last.Path);
            await lumo.Agents.AttestAsync(new WorkloadAttestationRequest("agt_given", "WORKLOAD.TOKEN"));
            Assert.Equal("/orgs/acme/api/v1/agents/agt_given/attest", _server.Last.Path);
            Environment.SetEnvironmentVariable("LUMOAUTH_AGENT_ID", null);
            var error = await Assert.ThrowsAsync<LumoAuthValidationException>(() => lumo.Agents.AttestAsync(WorkloadAttestationRequest.ForConfiguredAgent("WORKLOAD.TOKEN")));
            Assert.Contains("LUMOAUTH_AGENT_ID", error.Message);
        }
        finally
        {
            Environment.SetEnvironmentVariable("LUMOAUTH_AGENT_ID", before);
        }
    }

    [GeneratedRegex(@"(?<![A-Z0-9_])(AGENT_(CLIENT_ID|CLIENT_SECRET|PRIVATE_KEY|KEY_ID)|LUMO_(ORG_ID|CLIENT_ID|CLIENT_SECRET)|LUMOAUTH_SECRET_KEY|LUMOAUTH_AGENT_TOKEN)(?![A-Z0-9_])")]
    private static partial Regex OldName();

    [Fact]
    public void TheSourceReadsTheEnvironmentInOnePlaceAndShowsOnlyStandardNames()
    {
        var root = ContractFiles.RepoRoot();
        var sources = Directory.EnumerateFiles(Path.Combine(root, "src"), "*.cs", SearchOption.AllDirectories)
            .Where(f => !f.Contains(Path.DirectorySeparatorChar + "bin" + Path.DirectorySeparatorChar, StringComparison.Ordinal)
                        && !f.Contains(Path.DirectorySeparatorChar + "obj" + Path.DirectorySeparatorChar, StringComparison.Ordinal))
            .ToList();
        Assert.NotEmpty(sources);
        // The two files that read the environment: the helper, and the ASP.NET Core reader that goes through it.
        var readers = new[] { "LumoAuthEnvironment.cs", "LumoAuthFlatConfiguration.cs" };
        foreach (var file in sources)
        {
            var code = string.Join('\n', File.ReadLines(file).Where(line => !line.TrimStart().StartsWith("///", StringComparison.Ordinal)));
            if (!readers.Contains(Path.GetFileName(file)))
            {
                Assert.False(code.Contains("GetEnvironmentVariable(", StringComparison.Ordinal), file + " reads the environment without LumoAuthEnvironment");
            }
            if (Path.GetFileName(file) != "LumoAuthEnvironment.cs")
            {
                Assert.False(OldName().IsMatch(File.ReadAllText(file)), file + " names an environment value of an earlier release: " + OldName().Match(File.ReadAllText(file)).Value);
            }
        }
        foreach (var readme in new[] { "README.md", Path.Combine("src", "LumoAuth", "README.md"), Path.Combine("src", "LumoAuth.AspNetCore", "README.md") })
        {
            var text = File.ReadAllText(Path.Combine(root, readme));
            Assert.False(OldName().IsMatch(text), readme + " names an environment value of an earlier release: " + OldName().Match(text).Value);
        }
    }
}

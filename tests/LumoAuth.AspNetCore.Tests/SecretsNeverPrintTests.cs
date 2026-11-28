using System.Reflection;
using System.Runtime.CompilerServices;
using System.Text.RegularExpressions;
using LumoAuth.Models;
using LumoAuth.Web;
using Xunit;

namespace LumoAuth.AspNetCore.Tests;

/// <summary>
/// A record prints every member in its generated <c>ToString()</c>, so a log line or an exception message that
/// carries a request, a token answer or a key pair would carry its secrets. Every type of the SDK and of the ASP.NET
/// Core package that holds a secret prints each one as present or absent, as the Java SDK does. The test finds the
/// types by their members, so a new type with a secret member fails it until its <c>ToString()</c> hides the value.
/// </summary>
public class SecretsNeverPrintTests
{
    /// <summary>Every secret value of this test starts with this marker.</summary>
    private const string S = "SECRET-";

    /// <summary>Members that hold a credential: tokens, secrets, passwords, assertions, private keys, PKCE verifiers, codes, Authorization values.</summary>
    private static readonly Regex SecretName = new(
        "(secret|password|assertion|privatekey|verifier|apikey)|^code$|^authorization$|^token$|token$",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    /// <summary>Members whose name looks like a credential but that hold none.</summary>
    private static readonly HashSet<string> NotSecret = new(StringComparer.OrdinalIgnoreCase)
    {
        "TokenType", "TokenTypeHint", "IssuedTokenType", "SubjectTokenType", "ActorTokenType", "TokenUrl",
        "AgentTokenEndpoint", "ResourceTokenEndpoint",
    };

    private static readonly Assembly[] Assemblies = { typeof(LumoAuthClient).Assembly, typeof(LumoAuthDefaults).Assembly };

    private static string MemberName(FieldInfo field)
    {
        var name = field.Name;
        if (name.StartsWith('<'))
        {
            name = name[1..name.IndexOf('>', StringComparison.Ordinal)];
        }
        return name.TrimStart('_');
    }

    private static bool IsSecret(string memberName) => !NotSecret.Contains(memberName) && SecretName.IsMatch(memberName);

    private static bool IsHeaderMap(FieldInfo field)
        => MemberName(field).EndsWith("Headers", StringComparison.OrdinalIgnoreCase)
           && field.FieldType.IsAssignableFrom(typeof(Dictionary<string, string>));

    private static IEnumerable<FieldInfo> InstanceFields(Type type)
    {
        for (var t = type; t is not null && t != typeof(object) && t.Assembly != typeof(object).Assembly; t = t.BaseType)
        {
            foreach (var field in t.GetFields(BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.DeclaredOnly))
            {
                yield return field;
            }
        }
    }

    /// <summary>The classes and records that hold a secret string or a header map.</summary>
    public static IEnumerable<object[]> SecretHoldingTypes()
        => Assemblies.SelectMany(a => a.GetTypes())
            .Where(t => t.IsClass && !t.IsAbstract && !t.IsGenericTypeDefinition && !typeof(Delegate).IsAssignableFrom(t)
                        && !typeof(Exception).IsAssignableFrom(t) && !t.Name.Contains('<', StringComparison.Ordinal))
            .Where(t => InstanceFields(t).Any(f => (f.FieldType == typeof(string) && IsSecret(MemberName(f))) || IsHeaderMap(f)))
            .OrderBy(t => t.FullName, StringComparer.Ordinal)
            .Select(t => new object[] { t.FullName! });

    [Theory]
    [MemberData(nameof(SecretHoldingTypes))]
    public void NoSecretMemberAppearsInToString(string typeName)
    {
        var type = Assemblies.Select(a => a.GetType(typeName)).First(t => t is not null)!;
        var value = RuntimeHelpers.GetUninitializedObject(type);
        var secrets = new List<string>();
        foreach (var field in InstanceFields(type))
        {
            var name = MemberName(field);
            if (field.FieldType == typeof(string))
            {
                var text = IsSecret(name) ? S + name : "plain-" + name;
                field.SetValue(value, text);
                if (IsSecret(name))
                {
                    secrets.Add(text);
                }
            }
            else if (IsHeaderMap(field))
            {
                field.SetValue(value, new Dictionary<string, string> { ["Authorization"] = "Bearer " + S + "header", ["X-API-Key"] = S + "key" });
            }
            else if (field.FieldType.IsAssignableFrom(typeof(string[])))
            {
                field.SetValue(value, Array.Empty<string>());
            }
        }
        var printed = value.ToString()!;
        Assert.DoesNotContain(S, printed);
        // A member that is not a secret stays readable.
        Assert.Contains(type.Name, printed);
        Assert.NotEmpty(secrets.Concat(InstanceFields(type).Where(IsHeaderMap).Select(f => f.Name)));
    }

    [Fact]
    public void TheListCoversTheKnownTypes()
    {
        var names = SecretHoldingTypes().Select(row => (string)row[0]).ToHashSet(StringComparer.Ordinal);
        foreach (var expected in new[]
        {
            typeof(CodeExchangeRequest), typeof(RefreshTokenRequest), typeof(RevokeRequest), typeof(TokenExchangeRequest),
            typeof(TokenResponse), typeof(McpToken), typeof(ApprovalResult), typeof(ClientAuthentication), typeof(ConsentApplication),
            typeof(LumoAuth.AAuth.AAuthTokenResponse), typeof(LumoAuth.AAuth.SignOptions), typeof(LumoAuth.AAuth.Keypair),
            typeof(Pkce.Pair), typeof(AuthorizationCodeFlow.PendingLogin), typeof(LumoAuth.Internal.HttpTransport.Config),
            typeof(LumoAuthClient.ApiClientConfig), typeof(LumoAuth.AspNetCore.Authorization.LumoAuthPrincipal), typeof(PoppyRequest),
            typeof(ClientRegistration), typeof(ConnectionToken), typeof(WorkloadAttestation), typeof(WorkloadAttestationRequest),
            typeof(BackchannelAuthenticationRequest), typeof(AuthorizationResponse),
        })
        {
            Assert.Contains(expected.FullName!, names);
        }
    }

    [Fact]
    public void CredentialsWhoseNamesTheSearchDoesNotCatchAreHiddenToo()
    {
        // A device code, an auth_req_id, a DPoP proof and a signing key: their names do not end in "token" or "secret".
        var device = new DeviceAuthorization { DeviceCode = S + "device", UserCode = "WDJB-MJHT", VerificationUri = "https://lumo/device" };
        Assert.DoesNotContain(S, device.ToString());
        Assert.Contains("WDJB-MJHT", device.ToString());
        Assert.DoesNotContain(S, new BackchannelAuthentication { AuthReqId = S + "req" }.ToString());
        Assert.DoesNotContain(S, new LumoAuth.Tokens.DpopRequest("POST", "https://api/x", S + "proof", "DPoP").ToString());
        Assert.DoesNotContain(S, new AuthorizationResponse(S + "code", S + "state", "https://iss", null, null, default).ToString());
        using var key = LumoAuth.Jose.JwtSigningKey.Generate("ES256", "k");
        var pem = key.ExportPrivateKeyPem();
        Assert.DoesNotContain("PRIVATE", key.ToString());
        using var dpop = new LumoAuth.Jose.DpopProofSigner(LumoAuth.Jose.JwtSigningKey.FromPem(pem));
        Assert.DoesNotContain("PRIVATE", dpop.ToString());
        Assert.DoesNotContain("PRIVATE", new LumoAuth.Jose.ClientAssertionSigner(LumoAuth.Jose.JwtSigningKey.FromPem(pem)).ToString());
    }

    [Fact]
    public void WhatIsNotASecretStaysReadable()
    {
        var tokens = new TokenResponse { AccessToken = S + "a", RefreshToken = S + "r", IdToken = "", TokenType = "Bearer", ExpiresIn = 3600, Scope = "openid" };
        Assert.Equal("TokenResponse { AccessToken = present, RefreshToken = present, IdToken = absent, TokenType = Bearer, ExpiresIn = 3600, Scope = openid, IssuedTokenType =  }", tokens.ToString());
        var login = new AuthorizationCodeFlow.PendingLogin(S + "state", S + "verifier", "https://app/cb", "/home", "https://lumo/authorize?state=" + S + "state&code_challenge=c");
        Assert.DoesNotContain(S, login.ToString());
        Assert.Contains("AuthorizationUrl = https://lumo/authorize", login.ToString());
        Assert.Contains("ReturnTo = /home", login.ToString());
        var request = new PoppyRequest("GET", "https://shop.example.com/orders", new[] { new KeyValuePair<string, string>("Poppy-Session", S + "session") });
        Assert.Equal("PoppyRequest { Method = GET, Url = https://shop.example.com/orders, Headers = [Poppy-Session] }", request.ToString());
    }
}

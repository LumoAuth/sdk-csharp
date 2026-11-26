using System.Net;
using LumoAuth.AAuth;
using LumoAuth.AspNetCore.Authentication;
using LumoAuth.Errors;
using LumoAuth.Tests.Support;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Xunit;
using static LumoAuth.Tests.Support.FakeServer;

namespace LumoAuth.AspNetCore.Tests;

/// <summary>
/// Custom domains in the ASP.NET Core integration: <c>LumoAuth:CustomDomain</c> moves every
/// address that the package builds (issuer, discovery document, API calls, health check) to the
/// organization's own domain, without <c>/orgs/{orgId}</c>.
/// </summary>
public class CustomDomainTests
{
    private const string Domain = "https://auth.acme.com";

    /// <summary>The configuration of an application on a custom domain: no base URL and no org ID.</summary>
    private static Dictionary<string, string?> OnDomain(Dictionary<string, string?>? extra = null)
    {
        var config = new Dictionary<string, string?>
        {
            ["LumoAuth:CustomDomain"] = "Auth.Acme.com",
            ["LumoAuth:BaseUrl"] = null,
            ["LumoAuth:OrgId"] = null,
        };
        foreach (var (key, value) in extra ?? new())
        {
            config[key] = value;
        }
        return config;
    }

    [Fact]
    public void ContractIssuerAndDiscoveryDocument()
    {
        if (ContractFiles.Dir() is null)
        {
            return; // sdk-contract is not checked out (set LUMO_SDK_CONTRACT); the inline cases below still run
        }
        var vector = ContractFiles.Load("vectors/custom-domain.json");
        var derived = vector.GetProperty("derived");
        var platform = new LumoAuthOptions
        {
            BaseUrl = vector.GetProperty("platform").GetProperty("base_url").GetString(),
            OrgId = vector.GetProperty("platform").GetProperty("org_id").GetString(),
        };
        var custom = new LumoAuthOptions { CustomDomain = vector.GetProperty("custom_domain").GetProperty("custom_domain").GetString() };
        // An org ID and a base URL next to the custom domain change nothing.
        var customWithAll = new LumoAuthOptions { CustomDomain = custom.CustomDomain, BaseUrl = platform.BaseUrl, OrgId = platform.OrgId };

        Assert.Equal(derived.GetProperty("issuer").GetProperty("platform").GetString(), LumoAuthOpenIdConnectExtensions.Issuer(platform));
        Assert.Equal(derived.GetProperty("openid_configuration").GetProperty("platform").GetString(), LumoAuthOpenIdConnectExtensions.MetadataAddress(platform));
        foreach (var options in new[] { custom, customWithAll })
        {
            Assert.Equal(derived.GetProperty("issuer").GetProperty("custom_domain").GetString(), LumoAuthOpenIdConnectExtensions.Issuer(options));
            Assert.Equal(derived.GetProperty("openid_configuration").GetProperty("custom_domain").GetString(), LumoAuthOpenIdConnectExtensions.MetadataAddress(options));
        }

        // The OpenID Connect handler accepts exactly the custom domain's issuer.
        var oidc = new OpenIdConnectOptions();
        LumoAuthOpenIdConnectExtensions.Configure(oidc, customWithAll, new LumoAuthLoginOptions { ClientId = "web-client" });
        Assert.Equal(derived.GetProperty("issuer").GetProperty("custom_domain").GetString(), oidc.Authority);
        Assert.Equal(derived.GetProperty("issuer").GetProperty("custom_domain").GetString(), oidc.TokenValidationParameters.ValidIssuer);
        Assert.Null(oidc.TokenValidationParameters.ValidIssuers);
        Assert.Equal(derived.GetProperty("openid_configuration").GetProperty("custom_domain").GetString(), oidc.MetadataAddress);

        foreach (var invalid in vector.GetProperty("custom_domain_values").GetProperty("invalid").EnumerateArray())
        {
            Assert.Throws<LumoAuthConfigException>(() => LumoAuthOpenIdConnectExtensions.Issuer(new LumoAuthOptions { CustomDomain = invalid.GetString(), OrgId = "acme-corp" }));
        }
    }

    [Fact]
    public void IssuerAndDiscoveryDocumentOnACustomDomain()
    {
        var options = new LumoAuthOptions { CustomDomain = "Auth.Acme.com", BaseUrl = "https://eu.app.lumoauth.dev", OrgId = "acme-corp" };
        Assert.Equal(Domain, LumoAuthOpenIdConnectExtensions.Issuer(options));
        Assert.Equal(Domain + "/api/v1/.well-known/openid-configuration", LumoAuthOpenIdConnectExtensions.MetadataAddress(options));
        // No org ID is needed there.
        Assert.Equal(Domain, LumoAuthOpenIdConnectExtensions.Issuer(new LumoAuthOptions { CustomDomain = "auth.acme.com" }));
        // Without a custom domain nothing changes.
        Assert.Equal("https://app.lumoauth.dev/orgs/acme-corp/api/v1/.well-known/openid-configuration", LumoAuthOpenIdConnectExtensions.MetadataAddress(new LumoAuthOptions { OrgId = "acme-corp" }));

        Environment.SetEnvironmentVariable("LUMOAUTH_CUSTOM_DOMAIN", "login.acme.com");
        try
        {
            Assert.Equal("https://login.acme.com", LumoAuthOpenIdConnectExtensions.Issuer(new LumoAuthOptions { BaseUrl = "https://eu.app.lumoauth.dev", OrgId = "acme-corp" }));
        }
        finally
        {
            Environment.SetEnvironmentVariable("LUMOAUTH_CUSTOM_DOMAIN", null);
        }
    }

    [Fact]
    public async Task BearerTokensChecksAndTheHealthCheckCallTheCustomDomain()
    {
        await using var app = new TestApp(OnDomain());
        app.Server.On("/api/v1/oauth/userinfo", request => request.Header("Authorization") == "Bearer user-token"
            ? Reply.Json(new { sub = "u1", email = "ada@acme.com", roles = new[] { "member" } })
            : Reply.Json(401, new { error = "invalid_token" }));
        app.Server.On("/api/v1/authz/check", Reply.Json(new { allowed = true }));
        app.Server.On("/api/v1/abac/check", Reply.Json(new { allowed = true }));
        app.Server.On("/api/v1/.well-known/openid-configuration", Reply.Json(new { issuer = Domain }));

        var lumo = app.App.Services.GetRequiredService<LumoAuthClient>();
        Assert.Equal(Domain, lumo.BaseUrl);
        Assert.Null(lumo.OrgId);

        using var me = await app.GetAsync("/me", "user-token");
        Assert.Equal(HttpStatusCode.OK, me.StatusCode);
        Assert.Equal(Domain + "/api/v1/oauth/userinfo", app.Server.Last.Url);

        using var edit = await app.GetAsync("/edit", "user-token");
        Assert.Equal(HttpStatusCode.OK, edit.StatusCode);
        Assert.Equal(Domain + "/api/v1/authz/check", app.Server.Last.Url);

        using var abac = await app.GetAsync("/abac/7", "user-token");
        Assert.Equal(HttpStatusCode.OK, abac.StatusCode);
        Assert.Equal(Domain + "/api/v1/abac/check", app.Server.Last.Url);

        using var health = await app.GetAsync("/health");
        Assert.Equal("Healthy", await health.Content.ReadAsStringAsync());
        Assert.Equal(Domain + "/api/v1/.well-known/openid-configuration", app.Server.Last.Url);

        Assert.All(app.Server.Requests, request => Assert.DoesNotContain("/orgs/", request.Path));
        Assert.All(app.Server.Requests, request => Assert.StartsWith(Domain + "/", request.Url));
    }

    [Fact]
    public async Task BrowsersAreSentToTheCustomDomainForSignIn()
    {
        var server = new FakeServer();
        await using var app = new TestApp(
            OnDomain(new() { ["LumoAuth:Login:ClientId"] = "web-client", ["LumoAuth:Login:ClientSecret"] = "web-secret" }),
            builder => builder.Services.AddLumoAuthWebAppAuthentication(builder.Configuration, oidc => oidc.BackchannelHttpHandler = server),
            bearer: false,
            server: server);
        // The discovery document of a custom domain names prefix-less endpoints on the domain.
        server.On("/api/v1/.well-known/openid-configuration", Reply.Json(new
        {
            issuer = Domain,
            authorization_endpoint = Domain + "/api/v1/oauth/authorize",
            token_endpoint = Domain + "/api/v1/oauth/token",
            userinfo_endpoint = Domain + "/api/v1/oauth/userinfo",
            jwks_uri = Domain + "/api/v1/.well-known/jwks.json",
            end_session_endpoint = Domain + "/api/v1/oauth/logout",
            response_types_supported = new[] { "code" },
            subject_types_supported = new[] { "public" },
            id_token_signing_alg_values_supported = new[] { "RS256" },
        }));
        server.On("/api/v1/.well-known/jwks.json", Reply.Json(new { keys = Array.Empty<object>() }));

        using var response = await app.GetAsync("/me");
        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        var location = response.Headers.Location!.ToString();
        Assert.StartsWith(Domain + "/api/v1/oauth/authorize?", location);
        Assert.Contains("client_id=web-client", location);
        Assert.Contains(server.Requests, r => r.Url == Domain + "/api/v1/.well-known/openid-configuration");
        Assert.DoesNotContain(server.Requests, r => r.Path.Contains("/orgs/", StringComparison.Ordinal));
    }

    [Fact]
    public void TheAgentAndAAuthClientsInheritTheCustomDomain()
    {
        var key = AAuthKeys.GenerateKeypair();
        var configuration = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["LumoAuth:CustomDomain"] = "auth.acme.com",
            ["LumoAuth:ApiKey"] = "k",
            ["LumoAuth:Agent:ClientId"] = "agent-client",
            ["LumoAuth:Agent:ClientSecret"] = "agent-secret",
            ["LumoAuth:AAuth:AgentIdentifier"] = "https://agent.example.com",
            ["LumoAuth:AAuth:PrivateKeyPem"] = key.PrivateKeyPem,
        }).Build();
        var services = new ServiceCollection();
        services.AddLumoAuth(configuration);
        using var provider = services.BuildServiceProvider();

        Assert.Equal(Domain, provider.GetRequiredService<LumoAuthClient>().CustomDomain);
        var agent = provider.GetRequiredService<LumoAgent>();
        Assert.Equal(Domain, agent.BaseUrl);
        Assert.Equal(Domain, agent.CustomDomain);
        Assert.Null(agent.OrgId);
        var aauth = provider.GetRequiredService<AAuthClient>();
        Assert.Equal(Domain, aauth.BaseUrl);
        // The AAuth issuer is not the bare domain: without LumoAuth:AAuth:Issuer it must be read from the domain.
        Assert.Throws<LumoAuthConfigException>(() => aauth.Issuer);

        // LumoAuth:AAuth:Issuer sets it without a request.
        var withIssuer = new ConfigurationBuilder().AddConfiguration(configuration).AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["LumoAuth:AAuth:Issuer"] = "https://app.lumoauth.dev/orgs/acme-corp/api/v1",
        }).Build();
        var configured = new ServiceCollection();
        configured.AddLumoAuth(withIssuer);
        using var configuredProvider = configured.BuildServiceProvider();
        Assert.Equal("https://app.lumoauth.dev/orgs/acme-corp/api/v1", configuredProvider.GetRequiredService<AAuthClient>().Issuer);
        Assert.Equal(Domain, configuredProvider.GetRequiredService<AAuthClient>().BaseUrl);
        Assert.Equal(Domain + "/api/v1/aauth/agent/auth?request_token=rt", aauth.ConsentUrl("rt"));
    }

    [Fact]
    public async Task AMalformedCustomDomainIsAConfigurationError()
    {
        await using var app = new TestApp(new() { ["LumoAuth:CustomDomain"] = "https://auth.acme.com/orgs/acme" });
        Assert.Throws<LumoAuthConfigException>(() => app.App.Services.GetRequiredService<LumoAuthClient>());
    }

    [Fact]
    public async Task PoppyVerificationCallsTheCustomDomain()
    {
        await using var app = new PoppyApp(config: new() { ["LumoAuth:CustomDomain"] = "auth.acme.com", ["LumoAuth:BaseUrl"] = null, ["LumoAuth:OrgId"] = null });
        app.Server.On("/api/v1/poppy/sessions/verify", Reply.Json(200, "{\"active\":false,\"error\":\"invalid_session\",\"response\":{\"status\":400,\"headers\":{\"Cache-Control\":\"no-store\"},\"body\":null}}"));
        using var response = await app.SendAsync(HttpMethod.Get, "/api/orders");
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(Domain + "/api/v1/poppy/sessions/verify", app.Server.Only.Url);
        // The URL of the personal agent's request is still the application's own public origin.
        Assert.Equal("https://shop.example.com/api/orders", app.Server.Only.Json().GetProperty("url").GetString());
    }
}

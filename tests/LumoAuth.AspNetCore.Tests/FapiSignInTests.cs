using System.Net;
using System.Text.Json;
using LumoAuth.AspNetCore.Authentication;
using LumoAuth.Jose;
using LumoAuth.Tests.Support;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.DependencyInjection;
using Xunit;
using static LumoAuth.Tests.Support.FakeServer;

namespace LumoAuth.AspNetCore.Tests;

/// <summary>
/// A FAPI 2 Message Signing sign-in through the ASP.NET Core integration, end to end in the test host: a pushed and
/// signed request object with <c>private_key_jwt</c> and DPoP, a signed response (JARM), the code exchange and UserInfo
/// with DPoP, a refresh that keeps the ID token, the session's calls, and the sign-out with <c>id_token_hint</c>.
/// </summary>
public sealed class FapiSignInTests : IAsyncDisposable
{
    private const string Api = "/orgs/acme/api/v1";
    private const string ClientId = "fapi-app";
    private readonly FakeServer _server = new();
    private readonly TestIssuer _issuer;
    private readonly JwtSigningKey _appKey = JwtSigningKey.Generate("ES256", "fapi-key");
    private readonly Dictionary<string, string> _cookies = new(StringComparer.Ordinal);
    private TestApp? _app;
    private Uri? _firstRedirect;

    public FapiSignInTests()
    {
        _issuer = new TestIssuer(_server);
    }

    public async ValueTask DisposeAsync()
    {
        if (_app is not null)
        {
            await _app.DisposeAsync();
        }
        _issuer.Dispose();
        _appKey.Dispose();
    }

    private TestApp App(Dictionary<string, string?>? login = null, Action<OpenIdConnectOptions>? oidc = null, Action<IServiceCollection>? services = null)
    {
        var config = new Dictionary<string, string?>
        {
            ["LumoAuth:Login:ClientId"] = ClientId,
            ["LumoAuth:Login:PrivateKey"] = _appKey.ExportPrivateKeyPem(),
            ["LumoAuth:Login:KeyId"] = "fapi-key",
            ["LumoAuth:Login:UsePushedAuthorization"] = "true",
            ["LumoAuth:Login:UseSignedRequestObject"] = "true",
            ["LumoAuth:Login:ResponseMode"] = "jwt",
            ["LumoAuth:Login:UseDpop"] = "true",
            ["LumoAuth:Login:Scopes:0"] = "openid",
            ["LumoAuth:Login:Scopes:1"] = "offline_access",
        };
        foreach (var (k, v) in login ?? new())
        {
            config[k] = v;
        }
        _app = new TestApp(config, builder =>
        {
            builder.Services.AddLumoAuthWebAppAuthentication(builder.Configuration, o =>
            {
                o.RequireHttpsMetadata = false;
                o.BackchannelHttpHandler = _server;
                o.Events.OnRemoteFailure = context =>
                {
                    context.Response.StatusCode = 401;
                    context.Response.Headers["X-Failure"] = context.Failure?.Message.Split('\n')[0];
                    context.HandleResponse();
                    return Task.CompletedTask;
                };
                oidc?.Invoke(o);
            });
            services?.Invoke(builder.Services);
            builder.Services.AddHttpClient("orders", c => c.BaseAddress = new Uri(Url)).ConfigurePrimaryHttpMessageHandler(() => _server).AddLumoAuthUserToken();
        }, bearer: false, server: _server, endpoints: app =>
        {
            app.MapGet("/session-token", async (LumoAuthSessionTokens tokens) => await tokens.GetAccessTokenAsync() ?? "none").RequireAuthorization();
            app.MapGet("/orders", async (IHttpClientFactory factory) => await factory.CreateClient("orders").GetStringAsync("/api/orders")).RequireAuthorization();
            app.MapPost("/logout", (HttpContext context) => context.SignOutAsync(new AuthenticationProperties { RedirectUri = "/" }));
            app.MapPost("/logout-cookie", (HttpContext context) => context.SignOutAsync(LumoAuthDefaults.CookieScheme));
            app.MapPost("/logout-both", async (HttpContext context) =>
            {
                await context.SignOutAsync(LumoAuthDefaults.CookieScheme);
                await context.SignOutAsync(LumoAuthDefaults.OpenIdConnectScheme, new AuthenticationProperties { RedirectUri = "/" });
            });
            app.MapGet("/other-sign-in", (HttpContext context) =>
            {
                var properties = new AuthenticationProperties();
                properties.Items[".AuthScheme"] = "Google";
                properties.StoreTokens(new[] { new AuthenticationToken { Name = "refresh_token", Value = "google-rt" } });
                return context.SignInAsync(LumoAuthDefaults.CookieScheme, new System.Security.Claims.ClaimsPrincipal(new System.Security.Claims.ClaimsIdentity(new[] { new System.Security.Claims.Claim("sub", "u1") }, "Google")), properties);
            });
        });
        // The organization's discovery document names every endpoint; ID tokens and JARM answers are signed with its key.
        _server.On(Api + "/.well-known/openid-configuration", Reply.Json(new
        {
            issuer = _issuer.Issuer,
            authorization_endpoint = Url + Api + "/oauth/authorize",
            token_endpoint = Url + Api + "/oauth/token",
            userinfo_endpoint = Url + Api + "/oauth/userinfo",
            jwks_uri = Url + Api + "/.well-known/jwks.json",
            end_session_endpoint = Url + Api + "/oauth/logout",
            pushed_authorization_request_endpoint = Url + Api + "/oauth/par",
            response_types_supported = new[] { "code" },
            subject_types_supported = new[] { "public" },
            id_token_signing_alg_values_supported = new[] { "RS256" },
        }));
        _server.On(Api + "/.well-known/jwks.json", _ => Reply.Json(new { keys = _issuer.Keys.Select(k => k.PublicJwk).ToArray() }));
        _server.On(Api + "/oauth/par", Reply.Json(201, new { request_uri = "urn:ietf:params:oauth:request_uri:fapi-1", expires_in = 60 }));
        _server.On(Api + "/oauth/userinfo", request => request.Header("Authorization")?.StartsWith("DPoP at-", StringComparison.Ordinal) == true
            ? Reply.Json(new { sub = "u1", email = "ada@acme.com" })
            : Reply.Json(401, new { error = "invalid_token" }));
        _server.On("/api/orders", request => Reply.Json(new { authorization = request.Header("Authorization"), dpop = request.Header("DPoP") is null ? "absent" : "present" }));
        return _app;
    }

    private async Task<HttpResponseMessage> Send(HttpMethod method, string path)
    {
        var request = new HttpRequestMessage(method, path);
        if (_cookies.Count > 0)
        {
            request.Headers.Add("Cookie", string.Join("; ", _cookies.Select(c => c.Key + "=" + c.Value)));
        }
        var response = await _app!.Client.SendAsync(request);
        foreach (var header in response.Headers.TryGetValues("Set-Cookie", out var values) ? values : Array.Empty<string>())
        {
            var pair = header.Split(';')[0];
            var eq = pair.IndexOf('=', StringComparison.Ordinal);
            var (name, value) = (pair[..eq], pair[(eq + 1)..]);
            if (value.Length == 0 || header.Contains("expires=Thu, 01 Jan 1970", StringComparison.OrdinalIgnoreCase))
            {
                _cookies.Remove(name);
            }
            else
            {
                _cookies[name] = value;
            }
        }
        return response;
    }

    private string IdToken(string nonce) => _issuer.Sign(new
    {
        iss = _issuer.Issuer, aud = ClientId, sub = "u1", nonce, iat = Jwt.Now(), exp = Jwt.Now() + 600, sid = "op-session-1",
    }, "JWT");

    private string Jarm(object claims) => _issuer.Sign(claims, "JWT");

    /// <summary>Signs in through the whole flow and returns the pushed request object's claims.</summary>
    private async Task<JsonElement> SignInAsync()
    {
        using var challenge = await Send(HttpMethod.Get, "/me");
        Assert.Equal(HttpStatusCode.Redirect, challenge.StatusCode);
        _firstRedirect = challenge.Headers.Location;
        var pushed = _server.Requests.Single(r => r.Path == Api + "/oauth/par").Form();
        var claims = Jwt.Claims(pushed["request"]);
        _server.Queue(Api + "/oauth/token",
            Reply.Json(new { access_token = "at-1", token_type = "DPoP", expires_in = 30, refresh_token = "rt-1", id_token = IdToken(claims.GetProperty("nonce").GetString()!) }),
            Reply.Json(new { access_token = "at-2", token_type = "DPoP", expires_in = 3600, refresh_token = "rt-2" }));
        var response = Jarm(new { code = "the-code", state = claims.GetProperty("state").GetString(), iss = _issuer.Issuer, aud = ClientId, exp = Jwt.Now() + 600 });
        using var callback = await Send(HttpMethod.Get, "/signin-lumoauth?response=" + response);
        Assert.True(callback.StatusCode == HttpStatusCode.Redirect, "callback: " + callback.StatusCode + " " + string.Join(",", callback.Headers.TryGetValues("X-Failure", out var f) ? f : Array.Empty<string>()));
        Assert.Equal("/me", callback.Headers.Location!.ToString());
        return claims;
    }

    [Fact]
    public async Task AFapi2MessageSigningSignInRunsEndToEnd()
    {
        App();
        var requestObject = await SignInAsync();

        // 1. The pushed request: a signed request object, a client assertion and a DPoP proof; no secret, no plain parameters.
        var par = _server.Requests.Single(r => r.Path == Api + "/oauth/par");
        var parForm = par.Form();
        Assert.Equal(new[] { "client_assertion", "client_assertion_type", "client_id", "request" }, parForm.Keys.OrderBy(k => k, StringComparer.Ordinal));
        Assert.True(Jws.Verify(Jws.Decode(parForm["request"]), _appKey.PublicJwk));
        Assert.Equal("oauth-authz-req+jwt", Jwt.Header(parForm["request"]).GetProperty("typ").GetString());
        Assert.Equal(ClientId, requestObject.GetProperty("iss").GetString());
        Assert.Equal(_issuer.Issuer, requestObject.GetProperty("aud").GetString());
        Assert.Equal("jwt", requestObject.GetProperty("response_mode").GetString());
        Assert.Equal("S256", requestObject.GetProperty("code_challenge_method").GetString());
        Assert.Equal("http://localhost/signin-lumoauth", requestObject.GetProperty("redirect_uri").GetString());
        Assert.Equal(32, requestObject.GetProperty("state").GetString()!.Length);
        Assert.True(Jws.Verify(Jws.Decode(parForm["client_assertion"]), _appKey.PublicJwk));
        Assert.Equal(_issuer.Issuer, Jwt.Claims(parForm["client_assertion"]).GetProperty("aud").GetString());
        var parProof = Jwt.Claims(par.Header("DPoP")!);
        Assert.Equal(Url + Api + "/oauth/par", parProof.GetProperty("htu").GetString());
        Assert.False(parProof.TryGetProperty("ath", out _));
        var key = Jwt.Header(par.Header("DPoP")!).GetProperty("jwk").GetProperty("x").GetString();
        Assert.Equal(new[] { "client_id", "request_uri" }, QueryHelpers.ParseQuery(_firstRedirect!.Query).Keys.OrderBy(k => k, StringComparer.Ordinal));

        // 2. The code exchange: the redirect URI of the pushed request, PKCE, a new assertion, a proof of the same key.
        var exchange = _server.Requests.First(r => r.Path == Api + "/oauth/token");
        var form = exchange.Form();
        Assert.Equal("authorization_code", form["grant_type"]);
        Assert.Equal("the-code", form["code"]);
        Assert.Equal("http://localhost/signin-lumoauth", form["redirect_uri"]);
        Assert.True(form.ContainsKey("code_verifier"));
        Assert.False(form.ContainsKey("client_secret"));
        Assert.NotEqual(Jwt.Claims(parForm["client_assertion"]).GetProperty("jti").GetString(), Jwt.Claims(form["client_assertion"]).GetProperty("jti").GetString());
        Assert.Equal(key, Jwt.Header(exchange.Header("DPoP")!).GetProperty("jwk").GetProperty("x").GetString());

        // 3. UserInfo with the DPoP scheme and a proof bound to the token.
        var userinfo = _server.Requests.Single(r => r.Path == Api + "/oauth/userinfo");
        Assert.Equal("DPoP at-1", userinfo.Header("Authorization"));
        Assert.Equal(DpopProofSigner.AccessTokenHash("at-1"), Jwt.Claims(userinfo.Header("DPoP")!).GetProperty("ath").GetString());

        // 4. The token expires within a minute: the session renews it, with an assertion and a proof.
        using (var token = await Send(HttpMethod.Get, "/session-token"))
        {
            Assert.Equal("at-2", await token.Content.ReadAsStringAsync());
        }
        var refresh = _server.Requests.Last(r => r.Path == Api + "/oauth/token");
        Assert.Equal("refresh_token", refresh.Form()["grant_type"]);
        Assert.Equal("rt-1", refresh.Form()["refresh_token"]);
        Assert.True(refresh.Form().ContainsKey("client_assertion"));
        Assert.NotNull(refresh.Header("DPoP"));

        // 5. The session's calls carry the renewed token with DPoP.
        using (var orders = await Send(HttpMethod.Get, "/orders"))
        {
            var body = JsonDocument.Parse(await orders.Content.ReadAsStringAsync()).RootElement;
            Assert.Equal("DPoP at-2", body.GetProperty("authorization").GetString());
            Assert.Equal("present", body.GetProperty("dpop").GetString());
        }
        var ordersProof = Jwt.Claims(_server.Requests.Last(r => r.Path == "/api/orders").Header("DPoP")!);
        Assert.Equal(DpopProofSigner.AccessTokenHash("at-2"), ordersProof.GetProperty("ath").GetString());
        Assert.Equal(Url + "/api/orders", ordersProof.GetProperty("htu").GetString());

        // 6. The refresh answer had no ID token: the session kept the first one, so the sign-out carries id_token_hint.
        using var logout = await Send(HttpMethod.Post, "/logout");
        Assert.Equal(HttpStatusCode.Redirect, logout.StatusCode);
        var endSession = QueryHelpers.ParseQuery(logout.Headers.Location!.Query);
        Assert.StartsWith(Url + Api + "/oauth/logout", logout.Headers.Location!.ToString());
        Assert.Equal("u1", Jwt.Claims(endSession["id_token_hint"].ToString()).GetProperty("sub").GetString());

        // 7. The sign-out revoked the renewed refresh token, once, with a client assertion and no secret.
        var revocation = Assert.Single(_server.Requests, r => r.Path == Api + "/oauth/revoke").Form();
        Assert.Equal("rt-2", revocation["token"]);
        Assert.Equal("refresh_token", revocation["token_type_hint"]);
        Assert.Equal(_issuer.Issuer, Jwt.Claims(revocation["client_assertion"]).GetProperty("aud").GetString());
        Assert.False(revocation.ContainsKey("client_secret"));
    }

    private IEnumerable<string> Revoked() => _server.Requests.Where(r => r.Path == Api + "/oauth/revoke").Select(r => r.Form()["token"]);

    [Theory]
    [InlineData("/logout-cookie")]
    [InlineData("/logout-both")]
    [InlineData("/signout-oidc?front-channel")]
    public async Task EveryWayOutOfTheSessionRevokesItsTokensOnce(string path)
    {
        App();
        _server.On(Api + "/oauth/revoke", Reply.Json(new { }));
        await SignInAsync();
        if (path.StartsWith("/signout-oidc", StringComparison.Ordinal))
        {
            path = "/signout-oidc?iss=" + Uri.EscapeDataString(_issuer.Issuer) + "&sid=op-session-1";
        }
        using (await Send(path.StartsWith("/signout-oidc", StringComparison.Ordinal) ? HttpMethod.Get : HttpMethod.Post, path))
        {
        }
        Assert.Equal(new[] { "rt-1" }, Revoked());
        Assert.DoesNotContain(_cookies.Keys, c => c.Contains("LumoAuthCookie", StringComparison.Ordinal));
    }

    [Fact]
    public async Task ASignOutCompletesWhenTheRevocationFails()
    {
        App();
        _server.On(Api + "/oauth/revoke", _ => throw new HttpRequestException("LumoAuth is down"));
        await SignInAsync();
        using var logout = await Send(HttpMethod.Post, "/logout");
        Assert.Equal(HttpStatusCode.Redirect, logout.StatusCode);
        Assert.StartsWith(Url + Api + "/oauth/logout", logout.Headers.Location!.ToString());
        Assert.DoesNotContain(_cookies.Keys, c => c.Contains("LumoAuthCookie", StringComparison.Ordinal));
        Assert.Equal(new[] { "rt-1" }, Revoked());
    }

    [Fact]
    public async Task TheTokenOfAnotherProviderIsNeverSentToLumoAuth()
    {
        App();
        _server.On(Api + "/oauth/revoke", Reply.Json(new { }));
        // The app signed the person in with something else, in the same cookie.
        using (await Send(HttpMethod.Get, "/other-sign-in"))
        {
        }
        Assert.NotEmpty(_cookies);
        using var logout = await Send(HttpMethod.Post, "/logout");
        Assert.Equal(HttpStatusCode.Redirect, logout.StatusCode);
        Assert.Empty(Revoked());
    }

    [Fact]
    public async Task AnAppWithItsOwnCookieEventsRevokesAtAFullSignOut()
    {
        App(services: services =>
        {
            services.AddScoped<OwnCookieEvents>();
            services.PostConfigure<CookieAuthenticationOptions>(LumoAuthDefaults.CookieScheme, o => o.EventsType = typeof(OwnCookieEvents));
        });
        _server.On(Api + "/oauth/revoke", Reply.Json(new { }));
        await SignInAsync();
        using (await Send(HttpMethod.Post, "/logout"))
        {
        }
        Assert.Equal(new[] { "rt-1" }, Revoked());
    }

    private sealed class OwnCookieEvents : CookieAuthenticationEvents
    {
    }

    [Fact]
    public async Task AnUnsignedOrForeignAnswerIsRefusedBeforeTheCodeIsUsed()
    {
        App();
        using var challenge = await Send(HttpMethod.Get, "/me");
        var claims = Jwt.Claims(_server.Requests.Single(r => r.Path == Api + "/oauth/par").Form()["request"]);
        var state = claims.GetProperty("state").GetString();

        // A plain code where a signed answer was asked for (a downgrade).
        using var plain = await Send(HttpMethod.Get, $"/signin-lumoauth?code=the-code&state={state}");
        Assert.Equal(HttpStatusCode.Unauthorized, plain.StatusCode);
        Assert.Contains("not signed", plain.Headers.GetValues("X-Failure").Single(), StringComparison.Ordinal);
        // A signed answer for another client, or signed by another key.
        using var other = await Send(HttpMethod.Get, "/signin-lumoauth?response=" + Jarm(new { code = "c", state, iss = _issuer.Issuer, aud = "another-app", exp = Jwt.Now() + 600 }));
        Assert.Equal(HttpStatusCode.Unauthorized, other.StatusCode);
        using var stranger = JwtSigningKey.Generate("RS256", "acme-rs256-1");
        using var forged = await Send(HttpMethod.Get, "/signin-lumoauth?response=" + _issuer.Sign(new { code = "c", state, iss = _issuer.Issuer, aud = ClientId, exp = Jwt.Now() + 600 }, "JWT", stranger));
        Assert.Equal(HttpStatusCode.Unauthorized, forged.StatusCode);
        Assert.DoesNotContain(_server.Requests, r => r.Path == Api + "/oauth/token");
    }

    [Fact]
    public async Task AnAnswerOfAnotherIssuerIsRefused()
    {
        // RFC 9207: a plain answer whose iss names another server is a mix-up.
        App(new() { ["LumoAuth:Login:UsePushedAuthorization"] = "false", ["LumoAuth:Login:UseSignedRequestObject"] = "false", ["LumoAuth:Login:ResponseMode"] = null, ["LumoAuth:Login:UseDpop"] = "false" });
        using var challenge = await Send(HttpMethod.Get, "/me");
        var state = QueryHelpers.ParseQuery(challenge.Headers.Location!.Query)["state"].ToString();
        using var mixUp = await Send(HttpMethod.Get, $"/signin-lumoauth?code=c&state={state}&iss=https%3A%2F%2Fevil.example");
        Assert.Equal(HttpStatusCode.Unauthorized, mixUp.StatusCode);
        Assert.Contains("another issuer", mixUp.Headers.GetValues("X-Failure").Single(), StringComparison.Ordinal);
        Assert.DoesNotContain(_server.Requests, r => r.Path == Api + "/oauth/token");
    }

    [Fact]
    public async Task AFormPostRedirectCarriesOnlyThePushedRequest()
    {
        // ASP.NET Core 8's form-post redirect (AuthenticationMethod FormPost) with PAR.
        App(oidc: o => o.AuthenticationMethod = OpenIdConnectRedirectBehavior.FormPost);
        using var response = await Send(HttpMethod.Get, "/me");
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var html = await response.Content.ReadAsStringAsync();
        Assert.Contains("request_uri", html, StringComparison.Ordinal);
        Assert.Contains("urn:ietf:params:oauth:request_uri:fapi-1", html, StringComparison.Ordinal);
        Assert.DoesNotContain("code_challenge", html, StringComparison.Ordinal);
        Assert.DoesNotContain("redirect_uri", html, StringComparison.Ordinal);
        Assert.DoesNotContain("name=\"state\"", html, StringComparison.Ordinal);
        Assert.Single(_server.Requests, r => r.Path == Api + "/oauth/par");
    }

    [Fact]
    public async Task FrontChannelLogoutEndsOnlyTheSessionThatLumoAuthNames()
    {
        // /signout-oidc is the handler's front-channel logout endpoint, a GET that any site can link to. It must not
        // sign the person out unless the request names their LumoAuth session (sid), which a stranger does not know.
        App();
        await SignInAsync();
        async Task<bool> SignedIn()
        {
            using var response = await Send(HttpMethod.Get, "/session-token");
            return response.StatusCode == HttpStatusCode.OK;
        }
        Assert.True(await SignedIn());
        foreach (var forged in new[] { "/signout-oidc", "/signout-oidc?iss=" + Uri.EscapeDataString(_issuer.Issuer), "/signout-oidc?iss=" + Uri.EscapeDataString(_issuer.Issuer) + "&sid=another-session" })
        {
            using (await Send(HttpMethod.Get, forged))
            {
            }
            Assert.True(await SignedIn(), forged);
        }
        using (await Send(HttpMethod.Get, "/signout-oidc?iss=" + Uri.EscapeDataString(_issuer.Issuer) + "&sid=op-session-1"))
        {
        }
        Assert.False(await SignedIn());
    }

    [Fact]
    public async Task AuthorizationDetailsGoIntoThePushedRequestObjectAsAnArray()
    {
        App(oidc: o =>
        {
            var next = o.Events.OnRedirectToIdentityProvider;
            o.Events.OnRedirectToIdentityProvider = async context =>
            {
                // One sign-in asks for a payment approval; the default is in the login options below.
                if (context.HttpContext.Request.Path == "/me")
                {
                    context.Properties.SetAuthorizationDetails(new object[] { new { type = "payment_initiation", actions = new[] { "initiate" } } });
                }
                await next(context);
            };
        });
        _app!.App.Services.GetRequiredService<Microsoft.Extensions.Options.IOptions<LumoAuthLoginOptions>>().Value.AuthorizationDetails.Add(new { type = "account_access" });
        JsonElement Pushed() => Jwt.Claims(_server.Requests.Last(r => r.Path == Api + "/oauth/par").Form()["request"]).GetProperty("authorization_details");
        using (await Send(HttpMethod.Get, "/me"))
        {
        }
        Assert.Equal(JsonValueKind.Array, Pushed().ValueKind);
        Assert.Equal("payment_initiation", Pushed()[0].GetProperty("type").GetString());
        using (await Send(HttpMethod.Get, "/principal"))
        {
        }
        Assert.Equal("account_access", Pushed()[0].GetProperty("type").GetString());
    }

    [Fact]
    public void ASignedRequestObjectNeedsAKeyAndPar()
    {
        var login = new LumoAuthLoginOptions { ClientId = ClientId, UseSignedRequestObject = true, UsePushedAuthorization = true };
        var lumo = Microsoft.Extensions.Options.Options.Create(new LumoAuthOptions { BaseUrl = Url, OrgId = "acme", CredentialOptional = true });
        var services = new ServiceCollection().BuildServiceProvider();
        Assert.Throws<Errors.LumoAuthConfigException>(() => new LumoAuthSignIn(lumo, Microsoft.Extensions.Options.Options.Create(login), services));
        login.PrivateKey = _appKey.ExportPrivateKeyPem();
        login.UsePushedAuthorization = false;
        Assert.Throws<Errors.LumoAuthConfigException>(() => new LumoAuthSignIn(lumo, Microsoft.Extensions.Options.Options.Create(login), services));
    }
}

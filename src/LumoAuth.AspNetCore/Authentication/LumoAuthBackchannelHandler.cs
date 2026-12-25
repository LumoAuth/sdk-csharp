using System.Net;
using System.Net.Http.Headers;
using System.Text.Json;
using LumoAuth.Jose;
using Microsoft.AspNetCore.WebUtilities;

namespace LumoAuth.AspNetCore.Authentication;

/// <summary>
/// The handler in the OpenID Connect handler's backchannel (<c>OpenIdConnectOptions.BackchannelHttpHandler</c>). On the
/// requests to LumoAuth's PAR, token and UserInfo endpoints it does what ASP.NET Core does not:
/// <list type="bullet">
/// <item><c>private_key_jwt</c>: the client secret is replaced by a new client assertion for every attempt;</item>
/// <item>a pushed request is sent as a signed request object (JAR) when the login options ask for it;</item>
/// <item>DPoP: a proof on PAR and the token endpoint, and on UserInfo the DPoP scheme with a proof that carries
/// <c>ath</c>; one more attempt after a <c>use_dpop_nonce</c> answer.</item>
/// </list>
/// Every other request (discovery, the key set) passes unchanged. It works the same whether the framework pushes the
/// request (ASP.NET Core 9 and newer) or the integration does (ASP.NET Core 8).
/// </summary>
internal sealed class LumoAuthBackchannelHandler : DelegatingHandler
{
    private static readonly HashSet<string> ClientAuthFields = new(StringComparer.Ordinal) { "client_secret", "client_assertion", "client_assertion_type" };

    private readonly LumoAuthSignIn _signIn;

    public LumoAuthBackchannelHandler(LumoAuthSignIn signIn, HttpMessageHandler inner) : base(inner)
    {
        _signIn = signIn;
    }

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        var url = request.RequestUri?.GetLeftPart(UriPartial.Path);
        var isToken = url == _signIn.TokenEndpoint;
        var isPar = url == _signIn.ParEndpoint;
        if ((isToken || isPar) && request.Method == HttpMethod.Post && request.Content is not null)
        {
            var original = QueryHelpers.ParseQuery("?" + await request.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false));
            return await SendWithRetryAsync(request, nonce => Rebuild(request, original, isPar, nonce), cancellationToken).ConfigureAwait(false);
        }
        if (url == _signIn.UserInfoEndpoint && _signIn.Dpop is { } dpop && request.Headers.Authorization is { Scheme: var scheme, Parameter: { Length: > 0 } token }
            && scheme.Equals("Bearer", StringComparison.OrdinalIgnoreCase))
        {
            // With UseDpop every token of the session is bound (the token request carried a proof): present it as DPoP.
            return await SendWithRetryAsync(request, nonce =>
            {
                var copy = Copy(request, request.Content);
                copy.Headers.Authorization = new AuthenticationHeaderValue(DpopProofSigner.Scheme, token);
                copy.Headers.TryAddWithoutValidation("DPoP", dpop.CreateProof(request.Method.Method, request.RequestUri!.ToString(), token, nonce));
                return copy;
            }, cancellationToken).ConfigureAwait(false);
        }
        return await base.SendAsync(request, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Sends a request built for each attempt; a second attempt only after a DPoP nonce answer.</summary>
    private async Task<HttpResponseMessage> SendWithRetryAsync(HttpRequestMessage original, Func<string?, HttpRequestMessage> build, CancellationToken cancellationToken)
    {
        string? nonce = null;
        for (var attempt = 0; ; attempt++)
        {
            using var message = build(nonce);
            var response = await base.SendAsync(message, cancellationToken).ConfigureAwait(false);
            var dpop = _signIn.Dpop;
            if (dpop is null)
            {
                return response;
            }
            var fresh = response.Headers.TryGetValues(DpopProofSigner.NonceHeader, out var values) ? values.FirstOrDefault() : null;
            if (!string.IsNullOrEmpty(fresh))
            {
                dpop.SetNonce(original.RequestUri!.ToString(), fresh);
            }
            if (attempt == 0 && !string.IsNullOrEmpty(fresh) && await WantsNonceAsync(response, cancellationToken).ConfigureAwait(false))
            {
                response.Dispose();
                nonce = fresh;
                continue;
            }
            return response;
        }
    }

    /// <summary>The PAR or token request of one attempt: client authentication, a request object, a DPoP proof.</summary>
    private HttpRequestMessage Rebuild(HttpRequestMessage request, Dictionary<string, Microsoft.Extensions.Primitives.StringValues> original, bool isPar, string? nonce)
    {
        var clientId = original.TryGetValue("client_id", out var id) && id.Count > 0 ? id.ToString() : _signIn.Login.ClientId!;
        var fields = new List<KeyValuePair<string, string>>();
        var signer = _signIn.Signer;
        if (isPar && _signIn.Login.UseSignedRequestObject && signer is not null)
        {
            // JAR: every parameter goes into the signed request object; the body keeps client_id and request.
            var claims = new Dictionary<string, object?>(StringComparer.Ordinal);
            foreach (var (name, values) in original)
            {
                if (!ClientAuthFields.Contains(name))
                {
                    claims[name] = values.ToString();
                }
            }
            // Inside a request object, authorization_details is a JSON array, not its text (RFC 9396 §3).
            if (claims.TryGetValue(Models.AuthorizationDetails.Parameter, out var details) && details is string text && text.Length > 0)
            {
                try
                {
                    using var parsed = JsonDocument.Parse(text);
                    claims[Models.AuthorizationDetails.Parameter] = parsed.RootElement.Clone();
                }
                catch (JsonException)
                {
                    // Not JSON: LumoAuth answers invalid_authorization_details for it.
                }
            }
            claims["client_id"] = clientId;
            var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            claims["iss"] = clientId;
            claims["aud"] = _signIn.Client.Issuer;
            claims["iat"] = now;
            claims["nbf"] = now;
            claims["exp"] = now + 300;
            claims["jti"] = Jws.NewJti();
            fields.Add(new("client_id", clientId));
            fields.Add(new("request", signer.Key.CreateJwt(new Dictionary<string, object?> { ["typ"] = Resources.AuthResource.RequestObjectTyp }, claims)));
        }
        else
        {
            foreach (var (name, values) in original)
            {
                if (signer is not null && ClientAuthFields.Contains(name))
                {
                    continue;
                }
                foreach (var value in values)
                {
                    fields.Add(new(name, value ?? ""));
                }
            }
        }
        var copy = Copy(request, null);
        if (signer is not null)
        {
            // private_key_jwt: a new assertion for every attempt, never a secret or HTTP Basic next to it.
            copy.Headers.Authorization = null;
            if (!fields.Any(f => f.Key == "client_id"))
            {
                fields.Add(new("client_id", clientId));
            }
            fields.Add(new("client_assertion_type", ClientAssertionSigner.AssertionType));
            fields.Add(new("client_assertion", signer.Create(clientId, _signIn.Client.Issuer)));
        }
        copy.Content = new FormUrlEncodedContent(fields);
        if (_signIn.Dpop is { } dpop)
        {
            copy.Headers.TryAddWithoutValidation("DPoP", dpop.CreateProof("POST", request.RequestUri!.ToString(), null, nonce));
        }
        return copy;
    }

    private static HttpRequestMessage Copy(HttpRequestMessage request, HttpContent? content)
    {
        var copy = new HttpRequestMessage(request.Method, request.RequestUri) { Version = request.Version, VersionPolicy = request.VersionPolicy, Content = content };
        foreach (var (name, values) in request.Headers)
        {
            if (!name.Equals("DPoP", StringComparison.OrdinalIgnoreCase))
            {
                copy.Headers.TryAddWithoutValidation(name, values);
            }
        }
        return copy;
    }

    private static async Task<bool> WantsNonceAsync(HttpResponseMessage response, CancellationToken cancellationToken)
    {
        if (response.StatusCode == HttpStatusCode.Unauthorized)
        {
            return response.Headers.WwwAuthenticate.Any(h => h.ToString().Contains(DpopProofSigner.UseDpopNonce, StringComparison.OrdinalIgnoreCase));
        }
        if (response.StatusCode != HttpStatusCode.BadRequest)
        {
            return false;
        }
        await response.Content.LoadIntoBufferAsync().ConfigureAwait(false);
        try
        {
            using var body = JsonDocument.Parse(await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false));
            return body.RootElement.ValueKind == JsonValueKind.Object && body.RootElement.TryGetProperty("error", out var error)
                   && error.ValueKind == JsonValueKind.String && error.GetString() == DpopProofSigner.UseDpopNonce;
        }
        catch (JsonException)
        {
            return false;
        }
    }
}

/// <summary>
/// Puts the W3C <c>traceparent</c> header on the requests that the OpenID Connect handler sends to LumoAuth (discovery,
/// keys, pushed request, token, UserInfo). The value continues <c>Activity.Current</c>, which is the request that the
/// application serves, and is a new trace when there is none. A valid header that a request already carries is kept.
/// </summary>
internal sealed class LumoAuthTraceHandler : DelegatingHandler
{
    public LumoAuthTraceHandler(HttpMessageHandler inner) : base(inner)
    {
    }

    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        TraceContext.Apply(request);
        return base.SendAsync(request, cancellationToken);
    }
}

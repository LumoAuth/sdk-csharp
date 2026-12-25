using System.Text.Json;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;

namespace LumoAuth.AspNetCore.Authentication;

/// <summary>
/// Pushed authorization requests (RFC 9126) for ASP.NET Core sign-in: <see cref="LumoAuthLoginOptions.UsePushedAuthorization"/>.
/// <para>A handler with its own switch (<c>OpenIdConnectOptions.PushedAuthorizationBehavior</c>, ASP.NET Core 9 and newer)
/// gets it set to <c>Require</c> and pushes by itself. With the ASP.NET Core 8 handler the integration pushes in
/// <c>OnRedirectToIdentityProvider</c>. That handler writes the <c>state</c> only after the event, so the integration
/// chooses the state key first (<see cref="ServerSideStateDataFormat.ReserveForPushedRequest"/>) and pushes it with the
/// other parameters; the redirect, or the form post, then carries only <c>client_id</c> and <c>request_uri</c>, as LumoAuth
/// requires of a FAPI client. Either way the push goes through the handler's backchannel, where <see cref="LumoAuthBackchannelHandler"/> adds
/// the client assertion, the signed request object and the DPoP proof.</para>
/// </summary>
internal static class PushedAuthorization
{
    private const string NativeSwitch = "PushedAuthorizationBehavior";

    /// <summary>The item of the sign-in data that keeps the redirect URI of a pushed request, for the code exchange.</summary>
    internal const string RedirectUriItem = ".lumoauth.redirect_uri";

    /// <summary>Whether the loaded OpenID Connect handler can push by itself (ASP.NET Core 9 and newer).</summary>
    internal static bool HandlerHasNativeSupport => typeof(OpenIdConnectOptions).GetProperty(NativeSwitch) is not null;

    /// <summary>Turns PAR on for the handler: the framework's own switch when it has one, otherwise the integration's push.</summary>
    internal static void Apply(OpenIdConnectOptions options, LumoAuthSignIn signIn)
    {
        // The handler adds x-client-SKU and x-client-ver to the authorization URL; LumoAuth refuses any parameter
        // besides client_id and request_uri there for a client whose parameters are pushed (FAPI).
        options.DisableTelemetry = true;
        var property = typeof(OpenIdConnectOptions).GetProperty(NativeSwitch);
        if (property is not null && property.PropertyType.IsEnum)
        {
            property.SetValue(options, Enum.Parse(property.PropertyType, "Require"));
            return;
        }
        var events = options.Events ??= new OpenIdConnectEvents();
        var next = events.OnRedirectToIdentityProvider;
        events.OnRedirectToIdentityProvider = async context =>
        {
            await next(context).ConfigureAwait(false);
            if (context.Handled || context.ProtocolMessage.RequestType != OpenIdConnectRequestType.Authentication)
            {
                return;
            }
            await PushAsync(context, signIn).ConfigureAwait(false);
        };
        var nextCode = events.OnAuthorizationCodeReceived;
        events.OnAuthorizationCodeReceived = async context =>
        {
            // The pushed request kept the redirect URI out of the front channel; the code exchange needs it.
            if (context.TokenEndpointRequest is { } tokenRequest && string.IsNullOrEmpty(tokenRequest.RedirectUri)
                && context.Properties?.Items.TryGetValue(RedirectUriItem, out var redirectUri) == true)
            {
                tokenRequest.RedirectUri = redirectUri;
            }
            await nextCode(context).ConfigureAwait(false);
        };
    }

    private static async Task PushAsync(RedirectContext context, LumoAuthSignIn signIn)
    {
        var options = context.Options;
        var message = context.ProtocolMessage;
        var logger = context.HttpContext.RequestServices.GetService<ILoggerFactory>()?.CreateLogger(typeof(PushedAuthorization).FullName!);
        if (options.StateDataFormat is not ServerSideStateDataFormat format)
        {
            throw new InvalidOperationException(
                "LumoAuth:Login:UsePushedAuthorization on ASP.NET Core 8 needs the integration's StateDataFormat (ServerSideStateDataFormat): "
                + "the pushed request must carry the state. Remove the StateDataFormat that the app sets.");
        }
        var properties = context.Properties;
        if (!string.IsNullOrEmpty(message.State))
        {
            properties.Items[OpenIdConnectDefaults.UserstatePropertiesKey] = message.State;
        }
        var form = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var (name, value) in message.Parameters)
        {
            if (!string.IsNullOrEmpty(value))
            {
                form[name] = value;
            }
        }
        form["state"] = format.ReserveForPushedRequest(properties);
        if (!string.IsNullOrEmpty(options.ClientSecret))
        {
            form["client_secret"] = options.ClientSecret;
        }
        try
        {
            var configuration = options.ConfigurationManager is null
                ? options.Configuration
                : await options.ConfigurationManager.GetConfigurationAsync(context.HttpContext.RequestAborted).ConfigureAwait(false);
            using var request = new HttpRequestMessage(HttpMethod.Post, Endpoint(configuration, signIn)) { Content = new FormUrlEncodedContent(form) };
            request.Headers.Accept.ParseAdd("application/json");
            using var answer = await options.Backchannel.SendAsync(request, context.HttpContext.RequestAborted).ConfigureAwait(false);
            var body = await answer.Content.ReadAsStringAsync(context.HttpContext.RequestAborted).ConfigureAwait(false);
            string? requestUri = null;
            if (answer.IsSuccessStatusCode)
            {
                using var document = JsonDocument.Parse(body);
                requestUri = document.RootElement.TryGetProperty("request_uri", out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;
            }
            if (string.IsNullOrEmpty(requestUri))
            {
                logger?.LogError("LumoAuth refused the pushed authorization request ({Status} {Error}); the sign-in was not started", (int)answer.StatusCode, OAuthError(body));
                var outage = (int)answer.StatusCode is 429 or >= 500;
                await FailAsync(context, outage, outage ? answer.Headers.RetryAfter?.Delta : null).ConfigureAwait(false);
                return;
            }
            properties.Items[RedirectUriItem] = message.RedirectUri;
            var clientId = message.ClientId;
            message.Parameters.Clear();
            message.ClientId = clientId;
            message.RequestUri = requestUri;
        }
        catch (Exception e) when (e is HttpRequestException or JsonException or TaskCanceledException or UriFormatException or Errors.LumoAuthException)
        {
            logger?.LogError(e, "The pushed authorization request could not be sent; the sign-in was not started");
            await FailAsync(context, outage: e is HttpRequestException or TaskCanceledException or Errors.LumoAuthNetworkException, null).ConfigureAwait(false);
        }
    }

    /// <summary>Answers 503 when LumoAuth could not answer, and 502 when it refused the application's request.</summary>
    private static async Task FailAsync(RedirectContext context, bool outage, TimeSpan? retryAfter)
    {
        context.HandleResponse();
        if (context.HttpContext.RequestAborted.IsCancellationRequested)
        {
            return;
        }
        var failure = outage
            ? new Authorization.LumoAuthCheckFailure(StatusCodes.Status503ServiceUnavailable, retryAfter is { } wait ? (int)Math.Min(wait.TotalSeconds, int.MaxValue) : null)
            : new Authorization.LumoAuthCheckFailure(StatusCodes.Status502BadGateway);
        await failure.WriteAsync(context.HttpContext).ConfigureAwait(false);
    }

    /// <summary>The PAR endpoint of the discovery document, else LumoAuth's own address.</summary>
    private static string Endpoint(OpenIdConnectConfiguration? configuration, LumoAuthSignIn signIn)
    {
        if (configuration is not null)
        {
            if (typeof(OpenIdConnectConfiguration).GetProperty("PushedAuthorizationRequestEndpoint")?.GetValue(configuration) is string { Length: > 0 } named)
            {
                return named;
            }
            if (configuration.AdditionalData.TryGetValue("pushed_authorization_request_endpoint", out var value) && value is string { Length: > 0 } extra)
            {
                return extra;
            }
        }
        return signIn.ParEndpoint;
    }

    /// <summary>The OAuth <c>error</c> code of a refusal (not its description, which may echo request values), for the log.</summary>
    private static string OAuthError(string body)
    {
        try
        {
            using var document = JsonDocument.Parse(body);
            return document.RootElement.ValueKind == JsonValueKind.Object && document.RootElement.TryGetProperty("error", out var error) && error.ValueKind == JsonValueKind.String
                && error.GetString() is { Length: > 0 and <= 64 } code && code.All(c => char.IsAsciiLetterOrDigit(c) || c == '_')
                ? code
                : "no error code";
        }
        catch (JsonException)
        {
            return "no error code";
        }
    }
}

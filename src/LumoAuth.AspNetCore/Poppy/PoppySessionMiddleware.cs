using LumoAuth.Errors;
using LumoAuth.Models;
using LumoAuth.Resources;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace LumoAuth.AspNetCore.Poppy;

/// <summary>
/// Verifies the requests that personal agents send to endpoints marked with
/// <see cref="RequirePoppySessionAttribute"/>. Add it with <c>app.UsePoppySessions()</c>.
/// <list type="bullet">
///   <item>A verified request continues, and the handler reads the result with
///     <see cref="PoppyHttpExtensions.GetPoppyVerification"/>.</item>
///   <item>A refused request gets the status, the headers and the body that LumoAuth returned,
///     unchanged. The handler does not run.</item>
///   <item>A request that cannot be verified (LumoAuth unreachable, an answer of an unexpected shape, or a
///     401, 403, 404 or 429 about this application's own call, for example while the protocol is switched
///     off for the organization) gets <c>503</c> with the fixed body of
///     <see cref="PoppyHttpExtensions.WritePoppyUnavailableAsync"/>, and the reason is logged as an error.
///     Nothing of LumoAuth's answer is relayed, and the handler does not run. A configuration error
///     (<see cref="LumoAuthConfigException"/>) is thrown.</item>
/// </list>
/// The middleware does not read the request body, and it never reads the <c>Host</c> or
/// <c>X-Forwarded-*</c> headers.
/// </summary>
public sealed class PoppySessionMiddleware
{
    private static readonly object VerificationKey = new();

    private readonly RequestDelegate _next;
    private readonly LumoAuthClient _lumo;
    private readonly string _publicOrigin;
    private readonly ILogger _logger;

    /// <exception cref="LumoAuthConfigException">the public origin is missing or malformed, or the client has no client ID and secret</exception>
    public PoppySessionMiddleware(RequestDelegate next, LumoAuthClient lumo, LumoAuthPoppyOptions options)
        : this(next, lumo, options, null)
    {
    }

    /// <param name="logger">gets the reason when a request cannot be verified</param>
    /// <exception cref="LumoAuthConfigException">the public origin is missing or malformed, or the client has no client ID and secret</exception>
    public PoppySessionMiddleware(RequestDelegate next, LumoAuthClient lumo, LumoAuthPoppyOptions options, ILogger<PoppySessionMiddleware>? logger)
    {
        ArgumentNullException.ThrowIfNull(next);
        ArgumentNullException.ThrowIfNull(lumo);
        ArgumentNullException.ThrowIfNull(options);
        _next = next;
        _lumo = lumo;
        _publicOrigin = options.RequirePublicOrigin();
        lumo.Poppy.RequireCredentials();
        _logger = logger ?? (ILogger)NullLogger.Instance;
    }

    public async Task InvokeAsync(HttpContext context)
    {
        var requirement = context.GetEndpoint()?.Metadata.GetMetadata<RequirePoppySessionAttribute>();
        if (requirement is null)
        {
            await _next(context).ConfigureAwait(false);
            return;
        }
        PoppyVerification verification;
        try
        {
            verification = await _lumo.Poppy.VerifyRequestAsync(
                _publicOrigin,
                context.Request.Method,
                RawTarget(context),
                ProtocolHeaders(context.Request),
                requirement.ToOptions(),
                context.RequestAborted).ConfigureAwait(false);
        }
        catch (LumoAuthException e) when (e is not LumoAuthConfigException)
        {
            // The error is about this application's own call to LumoAuth (or LumoAuth is unreachable): the
            // personal agent learns only that the request cannot be verified now.
            _logger.LogError(e, "A request from a personal agent could not be verified ({Status} {Code}); it was answered with 503",
                (e as LumoAuthApiException)?.StatusCode ?? 0, e.Code);
            await context.Response.WritePoppyUnavailableAsync(context.RequestAborted).ConfigureAwait(false);
            return;
        }
        if (!verification.Active)
        {
            await context.Response.WritePoppyRefusalAsync(verification, context.RequestAborted).ConfigureAwait(false);
            return;
        }
        context.Items[VerificationKey] = verification;
        await _next(context).ConfigureAwait(false);
    }

    internal static PoppyVerification? VerificationOf(HttpContext context)
        => context.Items.TryGetValue(VerificationKey, out var value) ? value as PoppyVerification : null;

    /// <summary>Fails a request to a marked endpoint that the middleware did not verify.</summary>
    internal static void EnsureVerified(HttpContext context)
    {
        if (VerificationOf(context) is not { Active: true })
        {
            throw new InvalidOperationException(
                "This endpoint requires a verified request from a personal agent, but the request was not verified. "
                + "Call app.UsePoppySessions() after routing (UseRouting) and before the endpoints.");
        }
    }

    /// <summary>
    /// The request target as the client sent it. <see cref="IHttpRequestFeature.RawTarget"/> holds
    /// it on Kestrel, HTTP.sys and IIS, and it is not changed by <c>UsePathBase</c>, by a branch of the
    /// pipeline or by URL rewriting. A server that leaves it empty gets <c>PathBase</c> +
    /// <c>Path</c> in their escaped form, which is the decoded path encoded again.
    /// </summary>
    internal static string RawTarget(HttpContext context)
    {
        var raw = context.Features.Get<IHttpRequestFeature>()?.RawTarget;
        return string.IsNullOrEmpty(raw)
            ? context.Request.PathBase.ToUriComponent() + context.Request.Path.ToUriComponent()
            : raw;
    }

    /// <summary>The protocol's headers of a request, one pair per value. No other header is read.</summary>
    private static List<KeyValuePair<string, string>> ProtocolHeaders(HttpRequest request)
    {
        var headers = new List<KeyValuePair<string, string>>();
        foreach (var name in PoppyResource.ForwardedHeaders)
        {
            foreach (var value in request.Headers[name])
            {
                if (value is not null)
                {
                    headers.Add(new KeyValuePair<string, string>(name, value));
                }
            }
        }
        return headers;
    }
}

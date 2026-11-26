using LumoAuth.Errors;
using LumoAuth.Models;
using LumoAuth.Resources;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;

namespace LumoAuth.AspNetCore.Poppy;

/// <summary>
/// Verifies the requests that personal agents send to endpoints marked with
/// <see cref="RequirePoppySessionAttribute"/>. Add it with <c>app.UsePoppySessions()</c>.
/// <list type="bullet">
///   <item>A verified request continues, and the handler reads the result with
///     <see cref="PoppyHttpExtensions.GetPoppyVerification"/>.</item>
///   <item>A refused request gets the status, the headers and the body that LumoAuth returned,
///     unchanged. The handler does not run.</item>
///   <item>An SDK error (LumoAuth unreachable, or a 401, 403, 404 or 429 about this application's
///     own call) is not caught, so that ASP.NET Core answers 500. Nothing of it is relayed.</item>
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

    /// <exception cref="LumoAuthConfigException">the public origin is missing or malformed, or the client has no client ID and secret</exception>
    public PoppySessionMiddleware(RequestDelegate next, LumoAuthClient lumo, LumoAuthPoppyOptions options)
    {
        ArgumentNullException.ThrowIfNull(next);
        ArgumentNullException.ThrowIfNull(lumo);
        ArgumentNullException.ThrowIfNull(options);
        _next = next;
        _lumo = lumo;
        _publicOrigin = options.RequirePublicOrigin();
        lumo.Poppy.RequireCredentials();
    }

    public async Task InvokeAsync(HttpContext context)
    {
        var requirement = context.GetEndpoint()?.Metadata.GetMetadata<RequirePoppySessionAttribute>();
        if (requirement is null)
        {
            await _next(context).ConfigureAwait(false);
            return;
        }
        var verification = await _lumo.Poppy.VerifyRequestAsync(
            _publicOrigin,
            context.Request.Method,
            RawTarget(context),
            ProtocolHeaders(context.Request),
            requirement.ToOptions(),
            context.RequestAborted).ConfigureAwait(false);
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

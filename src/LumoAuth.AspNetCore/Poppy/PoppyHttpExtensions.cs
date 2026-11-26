using System.Text;
using LumoAuth.Errors;
using LumoAuth.Models;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

namespace LumoAuth.AspNetCore.Poppy;

/// <summary>The Personal Agent Protocol helpers for the request pipeline, the handler and the response.</summary>
public static class PoppyHttpExtensions
{
    /// <summary>
    /// Verifies the requests to endpoints marked with <see cref="RequirePoppySessionAttribute"/> or
    /// <c>.RequirePoppySession()</c>. Call it after routing and before the endpoints; it does not
    /// touch other endpoints.
    /// <code>
    /// builder.Services.AddLumoAuth(builder.Configuration);   // LumoAuth:ClientId, LumoAuth:ClientSecret, LumoAuth:Poppy:PublicOrigin
    /// var app = builder.Build();
    /// app.UsePoppySessions();
    /// app.MapGet("/api/orders", (HttpContext http) => LoadOrders(http.GetPoppyVerification()!.Account!.Sub)).RequirePoppySession("orders:read");
    /// </code>
    /// </summary>
    /// <exception cref="LumoAuthConfigException">the public origin is missing or malformed, or the client has no client ID and secret</exception>
    public static IApplicationBuilder UsePoppySessions(this IApplicationBuilder app)
    {
        ArgumentNullException.ThrowIfNull(app);
        var lumo = app.ApplicationServices.GetRequiredService<LumoAuthClient>();
        var options = app.ApplicationServices.GetRequiredService<IOptions<LumoAuthPoppyOptions>>().Value;
        // Checked here, not at the first request, so that a configuration mistake stops the start.
        options.RequirePublicOrigin();
        lumo.Poppy.RequireCredentials();
        return app.Use(next => new PoppySessionMiddleware(next, lumo, options).InvokeAsync);
    }

    /// <summary>
    /// The verification result of the current request: which personal agent, user and Session it is
    /// from, and whose account its access token is for. Null when the endpoint does not require a
    /// Poppy Session.
    /// </summary>
    public static PoppyVerification? GetPoppyVerification(this HttpContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        return PoppySessionMiddleware.VerificationOf(context);
    }

    /// <summary>
    /// Answers the personal agent with the response of a refusal, unchanged: the status, every
    /// header and, when the refusal has a body, the body as JSON with
    /// <c>Content-Type: application/json</c>. Without a body the response gets none, and no
    /// <c>Content-Type</c>. The middleware uses it; call it yourself when you call
    /// <c>lumo.Poppy.VerifyRequestAsync</c> in your own code:
    /// <code>
    /// var who = await lumo.Poppy.VerifyRequestAsync(origin, Request.Method, target, headers);
    /// if (!who.Active) { await Response.WritePoppyRefusalAsync(who); return; }
    /// </code>
    /// </summary>
    /// <exception cref="ArgumentException">the result is not a refusal</exception>
    public static async Task WritePoppyRefusalAsync(this HttpResponse response, PoppyVerification refusal, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(response);
        ArgumentNullException.ThrowIfNull(refusal);
        if (refusal.Active || refusal.Response is not { } relay)
        {
            throw new ArgumentException("only a refusal has a response to relay", nameof(refusal));
        }
        response.StatusCode = relay.Status;
        foreach (var (name, value) in relay.Headers)
        {
            response.Headers[name] = value;
        }
        if (relay.Body is { } body)
        {
            var bytes = Encoding.UTF8.GetBytes(body.GetRawText());
            response.ContentType = "application/json";
            response.ContentLength = bytes.Length;
            await response.Body.WriteAsync(bytes, cancellationToken).ConfigureAwait(false);
        }
    }
}

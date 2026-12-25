using LumoAuth.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Authorization.Policy;
using Microsoft.AspNetCore.Http;

namespace LumoAuth.AspNetCore.Authorization;

/// <summary>
/// Writes the answer of a request whose policy was not met because a LumoAuth check gave no decision (see
/// <see cref="LumoAuthCheckFailure"/>): 503 when LumoAuth could not answer, 502 when LumoAuth refused the
/// application's own credential, and the challenge of the scheme when LumoAuth no longer accepts the caller's token.
/// Every other result goes to the handler that it wraps: the one that the application registered before
/// <c>AddLumoAuth</c>, or ASP.NET Core's own. The request never passes, with every authentication scheme.
/// <para><c>AddLumoAuth</c> registers this handler. An application that registers a result handler of its own
/// afterwards replaces it, and should read <see cref="LumoAuthCheckFailure.Get"/> there. Without that, the caller gets
/// the 403 of a denial for an outage.</para>
/// </summary>
public sealed class LumoAuthAuthorizationResultHandler : IAuthorizationMiddlewareResultHandler
{
    private readonly IAuthorizationMiddlewareResultHandler _inner;

    /// <param name="inner">The handler for every other result. Default: ASP.NET Core's own.</param>
    public LumoAuthAuthorizationResultHandler(IAuthorizationMiddlewareResultHandler? inner = null)
    {
        _inner = inner ?? new AuthorizationMiddlewareResultHandler();
    }

    public async Task HandleAsync(RequestDelegate next, HttpContext context, AuthorizationPolicy policy, PolicyAuthorizationResult authorizeResult)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(authorizeResult);
        if (!authorizeResult.Forbidden || LumoAuthCheckFailure.Get(context) is not { } failure)
        {
            await _inner.HandleAsync(next, context, policy, authorizeResult).ConfigureAwait(false);
            return;
        }
        if (failure.StatusCode != StatusCodes.Status401Unauthorized)
        {
            await failure.WriteAsync(context).ConfigureAwait(false);
            return;
        }
        if (failure.EndsSession && context.RequestServices.GetService(typeof(LumoAuthSessionTokens)) is LumoAuthSessionTokens session)
        {
            await session.EndAsync(context).ConfigureAwait(false);
        }
        // The usual challenge of the scheme: 401 with WWW-Authenticate for a bearer token, the way to the sign-in for a session.
        await _inner.HandleAsync(next, context, policy, PolicyAuthorizationResult.Challenge()).ConfigureAwait(false);
    }
}

/// <summary>The result handler that <see cref="LumoAuthAuthorizationResultHandler"/> wraps, with the lifetime of its own registration.</summary>
internal sealed class WrappedAuthorizationResultHandler
{
    public WrappedAuthorizationResultHandler(IAuthorizationMiddlewareResultHandler handler)
    {
        Handler = handler;
    }

    public IAuthorizationMiddlewareResultHandler Handler { get; }
}

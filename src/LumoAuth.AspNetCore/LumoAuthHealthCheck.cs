using LumoAuth.Errors;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Diagnostics.HealthChecks;

namespace LumoAuth.AspNetCore;

/// <summary>
/// Reports whether the configured LumoAuth instance answers: it fetches the organization's OpenID
/// discovery document (or the instance-root AAuth issuer document when no org is configured) and
/// reports Healthy with the issuer on 200.
/// </summary>
public sealed class LumoAuthHealthCheck : IHealthCheck
{
    private readonly LumoAuthClient _lumo;

    public LumoAuthHealthCheck(LumoAuthClient lumo)
    {
        _lumo = lumo;
    }

    public async Task<HealthCheckResult> CheckHealthAsync(HealthCheckContext context, CancellationToken cancellationToken = default)
    {
        // A custom domain serves the organization's document without an org ID in the path.
        var path = _lumo.OrgId is null && _lumo.CustomDomain is null ? "/.well-known/aauth-issuer" : _lumo.OrgPath("/.well-known/openid-configuration");
        var data = new Dictionary<string, object> { ["url"] = _lumo.BaseUrl };
        if (_lumo.OrgId is not null)
        {
            data["orgId"] = _lumo.OrgId;
        }
        try
        {
            var document = await _lumo.RequestJsonAsync("GET", path, null, cancellationToken).ConfigureAwait(false);
            data["issuer"] = Internal.Json.GetString(document, "issuer") ?? _lumo.BaseUrl;
            return HealthCheckResult.Healthy("LumoAuth is reachable", data);
        }
        catch (LumoAuthException e)
        {
            data["code"] = e.Code;
            return new HealthCheckResult(context.Registration.FailureStatus, "LumoAuth health check failed: " + e.Message, e, data);
        }
    }
}

/// <summary>Registers the LumoAuth health check.</summary>
public static class LumoAuthHealthChecksBuilderExtensions
{
    /// <summary><c>services.AddHealthChecks().AddLumoAuth()</c>: reports under the name <c>lumoauth</c> whether the configured instance answers.</summary>
    public static IHealthChecksBuilder AddLumoAuth(this IHealthChecksBuilder builder, string name = "lumoauth", HealthStatus? failureStatus = null, IEnumerable<string>? tags = null, TimeSpan? timeout = null)
    {
        ArgumentNullException.ThrowIfNull(builder);
        return builder.Add(new HealthCheckRegistration(name, sp => new LumoAuthHealthCheck(sp.GetRequiredService<LumoAuthClient>()), failureStatus, tags, timeout));
    }
}

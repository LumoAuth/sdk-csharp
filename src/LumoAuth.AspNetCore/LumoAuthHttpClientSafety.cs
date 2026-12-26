using System.Collections.Concurrent;
using LumoAuth.Errors;
using LumoAuth.Internal;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Http;
using Microsoft.Extensions.Http.Logging;
using Microsoft.Extensions.Logging;

namespace LumoAuth.AspNetCore;

/// <summary>
/// The settings that a named client of <see cref="IHttpClientFactory"/> gets when it carries a LumoAuth credential.
/// They are post-configured, so they hold whatever the application configures for the client, before or after.
/// </summary>
internal static class LumoAuthHttpClientSafety
{
    /// <summary>The headers whose value is a credential, a proof or a signature.</summary>
    private static readonly HashSet<string> SecretHeaders = new(StringComparer.OrdinalIgnoreCase)
    {
        "Authorization", "Proxy-Authorization", "X-API-Key", "Cookie", "Set-Cookie", "DPoP", "DPoP-Nonce", "Agent-Auth",
        "Signature", "Signature-Input", "Signature-Key", "OAuth-Client-Attestation", "OAuth-Client-Attestation-PoP",
    };

    /// <summary>No redirect is followed: a credential or a request body never goes on to another address.</summary>
    public static void RefuseRedirects(IHttpClientBuilder builder)
        => builder.Services.PostConfigure<HttpClientFactoryOptions>(builder.Name,
            o => o.HttpMessageHandlerBuilderActions.Add(b => SafeValues.RefuseRedirects(b.PrimaryHandler)));

    /// <summary>The factory's loggers write the headers at trace level. The secret ones show as <c>*</c>.</summary>
    public static void RedactHeaders(IHttpClientBuilder builder)
        => builder.Services.PostConfigure<HttpClientFactoryOptions>(builder.Name, o =>
        {
            var before = o.ShouldRedactHeaderValue;
            o.ShouldRedactHeaderValue = name => SecretHeaders.Contains(name) || before(name);
        });

    /// <summary>
    /// Replaces the factory's own log lines, which hold the full address. An address of LumoAuth can hold a token: the
    /// status of an approval is read with the approval token in the path.
    /// </summary>
    public static void LogWithoutAddresses(IHttpClientBuilder builder)
        => builder.RemoveAllLoggers().AddLogger(
            sp => new OriginOnlyLogger(sp.GetRequiredService<ILoggerFactory>().CreateLogger($"System.Net.Http.HttpClient.{builder.Name}")));

    private sealed class OriginOnlyLogger : IHttpClientLogger
    {
        private readonly ILogger _logger;

        public OriginOnlyLogger(ILogger logger)
        {
            _logger = logger;
        }

        private static string Origin(HttpRequestMessage request) => request.RequestUri is { IsAbsoluteUri: true } uri ? SafeValues.Origin(uri) : "(no address)";

        public object? LogRequestStart(HttpRequestMessage request) => null;

        public void LogRequestStop(object? context, HttpRequestMessage request, HttpResponseMessage response, TimeSpan elapsed)
            => _logger.LogInformation("{Method} request to {Origin} answered {StatusCode} after {ElapsedMilliseconds}ms",
                request.Method, Origin(request), (int)response.StatusCode, elapsed.TotalMilliseconds);

        public void LogRequestFailed(object? context, HttpRequestMessage request, HttpResponseMessage? response, Exception exception, TimeSpan elapsed)
            => _logger.LogInformation("{Method} request to {Origin} failed after {ElapsedMilliseconds}ms: {Error}",
                request.Method, Origin(request), elapsed.TotalMilliseconds, exception.GetType().Name);
    }
}

/// <summary>The servers that get the signed-in user's token from one named client.</summary>
internal sealed class LumoAuthUserTokenOrigins
{
    private readonly Uri[] _named;
    private readonly ConcurrentDictionary<string, Uri> _baseAddresses = new(StringComparer.OrdinalIgnoreCase);

    /// <exception cref="LumoAuthConfigException">an entry is not an http(s) origin</exception>
    public LumoAuthUserTokenOrigins(IEnumerable<string> origins)
    {
        _named = origins.Select(origin =>
            Uri.TryCreate(origin, UriKind.Absolute, out var uri) && uri.Scheme is "http" or "https" && uri.Host.Length > 0 && uri.UserInfo.Length == 0
                ? uri
                : throw new LumoAuthConfigException("an origin for the user's token must be an http(s) address such as https://orders.example.com")).ToArray();
    }

    /// <summary>The application's own <see cref="HttpClient.BaseAddress"/> names a server too.</summary>
    public void Add(Uri? baseAddress)
    {
        if (baseAddress is { IsAbsoluteUri: true })
        {
            _baseAddresses.TryAdd(SafeValues.Origin(baseAddress), baseAddress);
        }
    }

    public bool Allows(Uri target)
        => _named.Any(o => SafeValues.SameOrigin(o, target)) || _baseAddresses.Values.Any(o => SafeValues.SameOrigin(o, target));
}

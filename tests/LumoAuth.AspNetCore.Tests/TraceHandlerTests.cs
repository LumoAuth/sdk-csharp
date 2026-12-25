using System.Diagnostics;
using LumoAuth.AspNetCore.Authentication;
using LumoAuth.Tests.Support;
using Xunit;

namespace LumoAuth.AspNetCore.Tests;

/// <summary>The OpenID Connect backchannel sends a <c>traceparent</c> header with every request to LumoAuth.</summary>
public class TraceHandlerTests
{
    [Fact]
    public async Task TheBackchannelContinuesTheCurrentSpanOrStartsATrace()
    {
        var server = new FakeServer();
        using var backchannel = new HttpClient(new LumoAuthTraceHandler(server));

        using (await backchannel.GetAsync(FakeServer.Url + "/orgs/acme/api/v1/.well-known/openid-configuration")) { }
        Assert.Matches("^00-[0-9a-f]{32}-[0-9a-f]{16}-00$", server.Last.Header("traceparent"));

        var activity = new Activity("request");
        activity.SetIdFormat(ActivityIdFormat.W3C);
        activity.SetParentId(ActivityTraceId.CreateFromString("4bf92f3577b34da6a3ce929d0e0e4736"), ActivitySpanId.CreateFromString("00f067aa0ba902b7"), ActivityTraceFlags.Recorded);
        using (activity.Start())
        {
            using (await backchannel.GetAsync(FakeServer.Url + "/orgs/acme/api/v1/oauth/userinfo")) { }
        }
        Assert.Equal($"00-4bf92f3577b34da6a3ce929d0e0e4736-{activity.SpanId.ToHexString()}-01", server.Last.Header("traceparent"));

        // A valid header that the request already carries is kept, and a value that is not valid is replaced.
        using var kept = new HttpRequestMessage(HttpMethod.Get, FakeServer.Url + "/x");
        kept.Headers.TryAddWithoutValidation("traceparent", "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01");
        using (await backchannel.SendAsync(kept)) { }
        Assert.Equal("00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01", server.Last.Header("traceparent"));
        using var replaced = new HttpRequestMessage(HttpMethod.Get, FakeServer.Url + "/x");
        replaced.Headers.TryAddWithoutValidation("traceparent", "not-a-traceparent");
        using (await backchannel.SendAsync(replaced)) { }
        Assert.Matches("^00-[0-9a-f]{32}-[0-9a-f]{16}-00$", server.Last.Header("traceparent"));
    }
}

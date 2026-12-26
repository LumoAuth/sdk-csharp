using LumoAuth.Errors;
using Xunit;

namespace LumoAuth.Tests;

public class RoutesTests
{
    [Fact]
    public void BuildsPathsAndEncodesValues()
    {
        Assert.Equal("/orgs/acme-corp/api/v1/abac/check", Routes.BuildPath("/orgs/{orgId}/api/v1/abac/check", new Dictionary<string, string> { ["orgId"] = "acme-corp" }));
        Assert.Equal("/orgs/a%20b/api/v1/abac/users/u%2F1/attributes/dept",
            Routes.Path(Routes.AbacSetUserAttribute, new Dictionary<string, string> { ["orgId"] = "a b", ["userId"] = "u/1", ["attributeSlug"] = "dept" }));
    }

    [Theory]
    [InlineData(".")]
    [InlineData("..")]
    public void DotSegmentsAreRefused(string value)
    {
        Assert.Equal("/orgs/a..b", Routes.BuildPath("/orgs/{orgId}", new Dictionary<string, string> { ["orgId"] = "a..b" }));
        var e = Assert.Throws<LumoAuthValidationException>(() => Routes.BuildPath("/orgs/{orgId}/x", new Dictionary<string, string> { ["orgId"] = value }));
        Assert.Contains("orgId", e.Message);
    }

    [Fact]
    public void MissingParameterIsAConfigError()
    {
        var e = Assert.Throws<LumoAuthConfigException>(() => Routes.Path(Routes.JitCompleteTask, new Dictionary<string, string> { ["orgId"] = "acme" }));
        Assert.Contains("taskId", e.Message);
        Assert.Throws<LumoAuthConfigException>(() => Routes.Get("nope.route"));
    }

    [Fact]
    public void RegistryIsSortedAndComplete()
    {
        Assert.Equal(61, Routes.Names.Count);
        Assert.Equal(new Routes.Route("POST", "/orgs/{orgId}/api/v1/jit/redeem"), Routes.Get(Routes.JitRedeem));
        Assert.Equal(Routes.Names.OrderBy(n => n, StringComparer.Ordinal), Routes.Names);
        Assert.Equal(new Routes.Route("POST", "/api/v1/authz/check"), Routes.Get(Routes.PermissionsCheck));
        Assert.Equal(new Routes.Route("POST", "/orgs/{orgId}/api/v1/poppy/sessions/verify"), Routes.Get(Routes.PoppyVerifyRequest));
        Assert.Equal(new Routes.Route("POST", "/orgs/{orgId}/api/v1/poppy/sessions/status"), Routes.Get(Routes.PoppyGetSessionStatus));
        Assert.Equal(new Routes.Route("POST", "/orgs/{orgId}/api/v1/poppy/sessions/end"), Routes.Get(Routes.PoppyEndSession));
    }
}

# LumoAuth

The official [LumoAuth](https://lumoauth.dev) SDK for .NET 8+: RBAC, Zanzibar and ABAC authorization checks, OAuth 2.1 / OIDC sign-in, AI-agent identity (approvals, Just-in-Time permissions, delegation) and AAuth RFC 9421 request signing. Async throughout, `System.Text.Json`, records, one exception hierarchy.

```csharp
var lumo = new LumoAuthClient(new LumoAuthOptions { OrgId = "acme-corp", ApiKey = apiKey });

if (await lumo.Permissions.CheckAsync("document.edit", CheckOptions.ForUser(userId))) { ... }
bool canView = await lumo.Zanzibar.IsViewerAsync("document:readme", "user:bob");
AbacDecision decision = await lumo.Abac.CheckAsync(new AbacCheck("document", "read", "doc-123"));

var agent = LumoAgent.FromEnvironment();                    // AGENT_CLIENT_ID / AGENT_CLIENT_SECRET
ApprovalResult ok = await agent.Approvals.RequireAsync(new ApprovalRequest
{
    TaskId = "wire-001", Reason = "Wire $4,500 to INV-7741", OnBehalfOf = "ada@acme.com", Impact = ApprovalImpact.High,
});
```

Entry points: `LumoAuthClient`, `LumoAgent`, `JitContext`, `DelegationChain`, `LumoAuth.AAuth.AAuthClient`, `LumoAuth.AAuth.AAuthVerifier`, `LumoAuth.Web.AuthorizationCodeFlow`.

Building an ASP.NET Core app? Add **LumoAuth.AspNetCore** for configuration binding, authentication schemes, `[RequirePermission]` and a health check.

Full guide: [github.com/lumoauth/sdk-csharp](https://github.com/lumoauth/sdk-csharp). Docs: [docs.lumoauth.dev](https://docs.lumoauth.dev/developer/sdks).

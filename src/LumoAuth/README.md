# LumoAuth

The official [LumoAuth](https://lumoauth.dev) SDK for .NET 8 and newer. It lets .NET code ask whether a user or an AI agent may do something, and act on the answer:

- **Authorization checks:** role-based (RBAC), relationship-based (Zanzibar) and attribute-based (ABAC).
- **Sign-in:** OAuth 2.1 and OpenID Connect, including an authorization-code flow with PKCE, pushed and signed requests (PAR, JAR, JARM), FAPI 2 with DPoP-bound tokens, `authorization_details` (RFC 9396), the device grant, CIBA, introspection, client registration, and client authentication with a key (`private_key_jwt`) or an attestation.
- **AI agents:** enrollment by code with no secret in a configuration file, capabilities, budgets, human approvals, agent CIBA, Just-in-Time (JIT) permissions, delegation, the token vault, workload attestation, Workload Authorization Grants, MCP tokens (with a handler for the official MCP SDK), MCP tool checks, receipts for tool calls, usage tracking as an opt-in, DPoP-bound tokens and AAuth request signing.
- **Call chains:** transaction tokens, and identity assertions for Cross App Access (ID-JAG).
- **Resource servers:** local verification of access tokens (`at+jwt`, with DPoP), of JIT tokens and of transaction tokens.
- **Tracing:** every request carries a W3C `traceparent` header.

Every call is `async` and accepts a `CancellationToken`. Every failure is an exception that you can catch by type.

## Install

```bash
dotnet add package LumoAuth
```

The package targets .NET 8. Its only dependency is `BouncyCastle.Cryptography`, which is used for Ed25519 keys. RSA and EC keys use the base class library.

## Quick start

```csharp
using LumoAuth;
using LumoAuth.Models;

// Reads LUMOAUTH_URL, LUMOAUTH_ORG_ID and LUMOAUTH_API_KEY
using var lumo = LumoAuthClient.FromEnvironment();

bool canEdit = await lumo.Permissions.CheckAsync("document.edit");
bool canView = await lumo.Zanzibar.IsViewerAsync("document:readme", "user:bob");
```

An AI agent uses `LumoAgent`, which fetches and refreshes its own token:

```csharp
// Loads the stored enrollment, or reads LUMOAUTH_AGENT_CLIENT_ID and LUMOAUTH_AGENT_CLIENT_SECRET
using var agent = LumoAgent.FromEnvironment();

ApprovalResult ok = await agent.Approvals.RequireAsync(new ApprovalRequest
{
    TaskId = "wire-001",
    Reason = "Wire $4,500 to INV-7741",
    OnBehalfOf = "ada@acme.com",
    Impact = ApprovalImpact.High,
});
```

## Configuration

| Environment variable | Option | Meaning | Default |
|---|---|---|---|
| `LUMOAUTH_URL` | `BaseUrl` | LumoAuth region URL. The EU region is `https://eu.app.lumoauth.dev`. | `https://app.lumoauth.dev` |
| `LUMOAUTH_ORG_ID` | `OrgId` | Your organization's slug. Not needed with a custom domain. | none |
| `LUMOAUTH_CUSTOM_DOMAIN` | `CustomDomain` | Your organization's own domain, such as `auth.acme.com`. Requests then go to that domain without `/orgs/...` in the path, the OAuth and OpenID Connect issuer is the bare domain, and `BaseUrl` is not used. | none |
| `LUMOAUTH_API_KEY` | `ApiKey` | Organization API key, sent as `X-API-Key` | none |
| `LUMOAUTH_CLIENT_ID`, `LUMOAUTH_CLIENT_SECRET` | `ClientId`, `ClientSecret` | A confidential application, for `lumo.Poppy`, transaction tokens and identity assertions | none |
| `LUMOAUTH_AGENT_CLIENT_ID` | `LumoAgentOptions.ClientId` | The agent's client ID | from the stored enrollment |
| `LUMOAUTH_AGENT_CLIENT_SECRET` | `LumoAgentOptions.ClientSecret` | The agent's client secret. An enrolled agent has none. | none |
| `LUMOAUTH_AGENT_PRIVATE_KEY`, `LUMOAUTH_AGENT_KEY_ID` | `LumoAgentOptions.PrivateKey`, `KeyId` | The PEM private key and key ID of a private key JWT agent, instead of a secret | none |
| `LUMOAUTH_AGENT_API_KEY` | `LumoAgentOptions.ApiKey` | The key (`agk_…`) of an agent with the API key identity type | none |
| `LUMOAUTH_AGENT_PROFILE`, `LUMOAUTH_HOME` | `LumoAgentOptions.Profile`, `Home` | Which stored enrollment the agent loads, and the directory of the files | `default`, `~/.lumoauth` |
| `LUMOAUTH_REPORT_USAGE` | `LumoAgentOptions.ReportUsage` | `1` or `true` switches usage tracking on | off |

A user access token goes in `AccessToken` or `TokenProvider`, or you can call `lumo.WithAccessToken(token)`. Organization API keys work only on the admin API, client registration and the permission and Zanzibar checks. The ABAC routes need a user access token. Some calls also need an OAuth scope on that token, for example `authz:read` to list permissions or `abac:read` for ABAC.

`lumo.Poppy` verifies the requests that personal agents send to your own API (Personal Agent Protocol). Its calls authenticate with `ClientId` and `ClientSecret`, the credentials of a confidential application whose allowed scopes include `poppy:verify`. They send neither the API key nor a bearer token.

## Main types

| Type | Namespace | What it does |
|---|---|---|
| `LumoAuthClient` | `LumoAuth` | The client. Its namespaces are `Permissions`, `Zanzibar`, `Abac`, `Auth`, `Agents`, `Approvals`, `Jit`, `Delegation`, `Mcp` and `Poppy`. |
| `LumoAgent` | `LumoAuth` | An agent client that manages its own token. |
| `JitContext` | `LumoAuth` | Runs one JIT task and revokes its tokens when disposed. |
| `DelegationChain` | `LumoAuth` | Lets an agent act on behalf of a user. |
| `AuthorizationCodeFlow` | `LumoAuth.Web` | Signs users in with the authorization-code flow and PKCE. |
| `AAuthClient`, `AAuthVerifier`, `JwksCache` | `LumoAuth.AAuth` | Agent request signing and token verification. |
| `JwtSigningKey`, `ClientAssertionSigner`, `DpopProofSigner` | `LumoAuth.Jose` | Signing keys, `private_key_jwt` assertions and DPoP proofs. |
| `AccessTokenVerifier`, `JitTokenVerifier` | `LumoAuth.Tokens` | Local verification of access tokens and JIT tokens. |
| `McpAuthHandler` | `LumoAuth.Mcp` | A `DelegatingHandler` that puts the agent's MCP token (and DPoP proofs) on the requests of the official MCP SDK. |
| `LumoAuthException` and subclasses | `LumoAuth.Errors` | The error types. A 403 caused by a missing scope lists the scopes in `RequiredScopes`. |

Building an ASP.NET Core app? Add the **LumoAuth.AspNetCore** package for configuration binding, authentication schemes, `[RequirePermission]` and a health check.

## More information

- Full guide, scopes table, API reference and troubleshooting: [github.com/lumoauth/sdk-csharp](https://github.com/lumoauth/sdk-csharp)
- Documentation: [docs.lumoauth.dev](https://docs.lumoauth.dev/developer/sdks)

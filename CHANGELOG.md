# Changelog

## 1.0.0 — 2026-10-08

First release of the hand-written .NET SDK and the ASP.NET Core integration.

- `LumoAuth`: `LumoAuthClient` with the `Auth`, `Permissions`, `Zanzibar`,
  `Abac`, `Agents`, `Approvals`, `Jit`, `Delegation` and `Mcp` namespaces;
  `LumoAgent`, `JitContext`, `DelegationChain`; AAuth RFC 9421 signing, token
  flows and resource-side verification (`AAuthClient`, `AAuthVerifier`,
  `JwksCache`); framework-neutral authorization-code + PKCE sign-in
  (`AuthorizationCodeFlow`); the twelve-class error taxonomy.
- `LumoAuth.AspNetCore`: `AddLumoAuth(configuration)` with `LumoAuth:*`
  binding, `LumoAuthClient` / `LumoAgent` / `AAuthClient` singletons, the
  `LumoAuthBearer` authentication scheme, `AddLumoAuthWebAppAuthentication`
  (cookie + OpenID Connect), `[RequirePermission]` / `[RequireRelation]` /
  `[RequireAbac]` with a policy provider, `ILumoAuthorization`, a health check
  and `HttpRequest.ToIncomingRequestAsync()` for proof-of-possession checks.

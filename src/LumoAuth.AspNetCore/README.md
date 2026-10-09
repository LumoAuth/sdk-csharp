# LumoAuth.AspNetCore

[LumoAuth](https://lumoauth.dev) for ASP.NET Core 8+: dependency injection from `appsettings.json`, a bearer-token authentication scheme, OpenID Connect sign-in, `[RequirePermission]` / `[RequireRelation]` / `[RequireAbac]` authorization, `ILumoAuthorization` for checks inside handlers, and a health check. Brings the `LumoAuth` SDK with it.

```csharp
builder.Services.AddLumoAuth(builder.Configuration);                                   // "LumoAuth" section + LUMOAUTH_* variables
builder.Services.AddAuthentication(LumoAuthDefaults.BearerScheme).AddLumoAuthBearer();  // API: LumoAuth bearer tokens -> ClaimsPrincipal
// builder.Services.AddLumoAuthWebAppAuthentication(builder.Configuration);            // web app: cookie + OpenID Connect sign-in
builder.Services.AddAuthorization();
builder.Services.AddHealthChecks().AddLumoAuth();

var app = builder.Build();
app.UseAuthentication();
app.UseAuthorization();

app.MapPost("/invoices/{id}/approve", Approve).RequirePermission("invoice.approve");
app.MapGet("/documents/{id}", GetDocument).RequireRelation("viewer", "document:{id}");
app.MapHealthChecks("/health");
```

```json
{ "LumoAuth": { "OrgId": "acme-corp", "ApiKey": "lmk_...", "Login": { "ClientId": "lumo_abc", "ClientSecret": "..." } } }
```

Full guide: [github.com/lumoauth/sdk-csharp](https://github.com/lumoauth/sdk-csharp). Quickstart: [docs.lumoauth.dev/quickstarts/aspnetcore](https://docs.lumoauth.dev/quickstarts/aspnetcore).

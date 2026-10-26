using LumoAuth.Errors;
using LumoAuth.Internal;
using LumoAuth.Models;

namespace LumoAuth.Resources;

/// <summary>
/// Agent identity: the Ask API for preflight authorization, self-inspection, and registration.
/// <code>
/// AgentAskResult decision = await lumo.Agents.AskAsync("document.read", new { id = "doc_99" });
/// if (!decision.Allowed) throw new InvalidOperationException(decision.Reason);
/// </code>
/// </summary>
public sealed class AgentsResource
{
    private readonly HttpTransport _http;
    private readonly AuthResource _auth;

    public AgentsResource(HttpTransport http, AuthResource auth)
    {
        _http = http;
        _auth = auth;
    }

    /// <summary>
    /// Asks whether the agent may perform an action. Writes an audit record either way.
    /// <c>ip</c>, <c>userAgent</c>, <c>requestMethod</c> and <c>requestPath</c> in the context always
    /// describe the request LumoAuth received; values you pass under those names are kept under
    /// <c>pep</c>, the same rule as ABAC.
    /// </summary>
    public async Task<AgentAskResult> AskAsync(string action, object? context = null, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(action))
        {
            throw new LumoAuthValidationException("an action is required");
        }
        var body = new Dictionary<string, object?>(StringComparer.Ordinal) { ["action"] = action };
        if (context is not null)
        {
            body["context"] = context;
        }
        return await _http.CallAsync<AgentAskResult>(Routes.AgentsAsk, null, ApiRequest.Json(body), cancellationToken).ConfigureAwait(false)
               ?? throw new LumoAuthValidationException("the ask endpoint returned no body");
    }

    /// <summary><see cref="AskAsync"/> reduced to a boolean.</summary>
    public async Task<bool> IsAllowedAsync(string action, object? context = null, CancellationToken cancellationToken = default)
    {
        return (await AskAsync(action, context, cancellationToken).ConfigureAwait(false)).Allowed;
    }

    /// <summary>
    /// The calling agent's own identity, capabilities, and workspace. For an agent credential the
    /// capabilities are the agent's capability roles. A user access token without the
    /// <c>authz:read</c> scope gets an empty list.
    /// </summary>
    public async Task<AgentIdentity> MeAsync(CancellationToken cancellationToken = default)
    {
        return await _http.CallAsync<AgentIdentity>(Routes.AgentsMe, null, null, cancellationToken).ConfigureAwait(false)
               ?? throw new LumoAuthValidationException("the agents/me endpoint returned no body");
    }

    /// <summary>Creates or updates the agent's record in the organization directory.</summary>
    public async Task<AgentRegistration> RegisterAsync(RegisterAgentRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        return await _http.CallAsync<AgentRegistration>(Routes.AgentsRegister, null, ApiRequest.Json(request.ToBody()), cancellationToken).ConfigureAwait(false)
               ?? throw new LumoAuthValidationException("the register endpoint returned no body");
    }

    /// <summary>The agent's claims from the UserInfo endpoint: capabilities and the budget policy.</summary>
    public Task<UserInfo> InfoAsync(CancellationToken cancellationToken = default) => _auth.UserInfoAsync(null, cancellationToken);

    /// <summary>The capability slugs granted to the agent.</summary>
    public async Task<IReadOnlyList<string>> CapabilitiesAsync(CancellationToken cancellationToken = default)
    {
        return (await InfoAsync(cancellationToken).ConfigureAwait(false)).Capabilities;
    }

    /// <summary>The agent's budget policy; <see cref="AgentBudget.None"/> when there is none.</summary>
    public async Task<AgentBudget> BudgetAsync(CancellationToken cancellationToken = default)
    {
        return (await InfoAsync(cancellationToken).ConfigureAwait(false)).BudgetPolicy ?? AgentBudget.None;
    }
}

using System.Globalization;
using System.Text.Json;
using LumoAuth.Errors;
using LumoAuth.Internal;
using LumoAuth.Models;
using LumoAuth.Resources;

namespace LumoAuth;

public sealed partial class LumoAgent
{
    /// <summary>
    /// Asks a named user to authorize one action while the user is somewhere else (agent-initiated CIBA), and returns
    /// the ID to poll with. The agent authenticates with its own credential. Follow it with
    /// <see cref="PollUserAuthorizationAsync"/>, or call <see cref="RequireUserAuthorizationAsync"/> for both steps.
    /// </summary>
    /// <exception cref="LumoAuthValidationException">The request breaks a rule (before any request), or the answer has no <c>auth_req_id</c>.</exception>
    public async Task<UserAuthorizationStart> StartUserAuthorizationAsync(UserAuthorizationRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        var form = UserAuthorizationForm(request);
        // The agent is the initiator: its token (or its API key) is the only credential, and the form names no client.
        var answer = await Client.Transport.CallElementAsync(Routes.OAuthBackchannelAuthorize, null, ApiRequest.Empty().WithForm(form), cancellationToken).ConfigureAwait(false);
        if (answer is not { ValueKind: JsonValueKind.Object } read
            || !read.TryGetProperty("auth_req_id", out var id) || id.ValueKind != JsonValueKind.String || string.IsNullOrWhiteSpace(id.GetString()))
        {
            throw UnreadableAnswer.Error("the backchannel authentication endpoint returned no auth_req_id");
        }
        return new UserAuthorizationStart
        {
            AuthReqId = id.GetString()!,
            ExpiresIn = PositiveOr(read, "expires_in", 300),
            Interval = PositiveOr(read, "interval", 5),
            Raw = read.Clone(),
        };
    }

    /// <summary>
    /// Asks LumoAuth once whether the user answered. Returns the token, or the pending state as a value. The agent
    /// authenticates as it does for its own tokens. An <c>auth_req_id</c> works for one token: do not poll again after
    /// a token answer.
    /// </summary>
    /// <exception cref="LumoAuthApprovalDeniedException">The user or a reviewer refused.</exception>
    /// <exception cref="LumoAuthApprovalTimeoutException">The request expired.</exception>
    /// <exception cref="LumoAuthValidationException">A 200 answer has no access token.</exception>
    public async Task<UserAuthorizationPoll> PollUserAuthorizationAsync(string authReqId, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(authReqId))
        {
            throw new LumoAuthValidationException("an auth_req_id is required");
        }
        var form = new Dictionary<string, string?>(StringComparer.Ordinal)
        {
            ["grant_type"] = AuthResource.GrantTypeCiba,
            ["auth_req_id"] = authReqId,
        };
        var request = ApiRequest.Empty().WithClientAuthentication(Authentication(), () => _assertionAudience ?? Client.Issuer).WithForm(form).NoAuth().WithDpopProof();
        JsonElement? answer;
        try
        {
            answer = await Client.Transport.CallElementAsync(Routes.OAuthToken, null, request, cancellationToken).ConfigureAwait(false);
        }
        catch (LumoAuthApiException e) when (e.StatusCode == 400 && e.Code is "authorization_pending" or "slow_down")
        {
            return new UserAuthorizationPoll
            {
                Status = e.Code == "slow_down" ? UserAuthorizationPoll.StatusSlowDown : UserAuthorizationPoll.StatusPending,
                Description = e.BodyField("error_description"),
            };
        }
        catch (LumoAuthApiException e) when (e.StatusCode == 400 && e.Code == "access_denied")
        {
            throw new LumoAuthApprovalDeniedException(e.Message, e.Code!, e);
        }
        catch (LumoAuthApiException e) when (e.StatusCode == 400 && e.Code == "expired_token")
        {
            throw new LumoAuthApprovalTimeoutException(e.Message, e.Code!, e);
        }
        if (answer is not { ValueKind: JsonValueKind.Object } read
            || !read.TryGetProperty("access_token", out var token) || token.ValueKind != JsonValueKind.String || string.IsNullOrWhiteSpace(token.GetString()))
        {
            throw UnreadableAnswer.Error("the token endpoint returned no access_token");
        }
        string? Text(string name) => read.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;
        return new UserAuthorizationPoll
        {
            Status = UserAuthorizationPoll.StatusComplete,
            Token = new UserAuthorizationToken
            {
                AccessToken = token.GetString()!,
                TokenType = Text("token_type") is { Length: > 0 } type ? type : "Bearer",
                ExpiresIn = PositiveOr(read, "expires_in", 0),
                AuthorizationDetails = read.TryGetProperty("authorization_details", out var details) && details.ValueKind == JsonValueKind.Array
                    ? details.EnumerateArray().Select(d => d.Clone()).ToList()
                    : [],
                JitRequestId = Text("jit_request_id"),
                TaskId = Text("task_id"),
                Raw = read.Clone(),
            },
        };
    }

    /// <summary>
    /// Asks a named user to authorize one action and waits for the answer. It returns only when the request was
    /// approved and LumoAuth issued a token. The token is short-lived and is for this one request: the SDK does not
    /// keep it.
    /// <code>
    /// UserAuthorizationToken token = await agent.RequireUserAuthorizationAsync(new UserAuthorizationRequest
    /// {
    ///     LoginHint = "ada@acme.com",
    ///     AuthorizationDetails = new { type = "email_access", actions = new[] { "send" }, identifier = "board@acme.com" },
    ///     BindingMessage = "Send Q3 report to board list",
    /// });
    /// </code>
    /// </summary>
    /// <exception cref="LumoAuthApprovalDeniedException">The user or a reviewer refused.</exception>
    /// <exception cref="LumoAuthApprovalTimeoutException">Nobody answered before the request expired.</exception>
    public async Task<UserAuthorizationToken> RequireUserAuthorizationAsync(UserAuthorizationRequest request, UserAuthorizationWaitOptions? options = null, CancellationToken cancellationToken = default)
    {
        TraceContext.BeginCall(); // the start and every poll carry one trace ID
        var time = options?.TimeProvider ?? TimeProvider.System;
        var started = await StartUserAuthorizationAsync(request, cancellationToken).ConfigureAwait(false);
        options?.OnStarted?.Invoke(started);
        var deadline = time.GetUtcNow() + TimeSpan.FromSeconds(started.ExpiresIn);
        var interval = TimeSpan.FromSeconds(started.Interval);
        while (true)
        {
            if (time.GetUtcNow() + interval > deadline)
            {
                throw new LumoAuthApprovalTimeoutException("nobody answered the authorization request before it expired", "deadline");
            }
            await Task.Delay(interval, time, cancellationToken).ConfigureAwait(false);
            var poll = await PollUserAuthorizationAsync(started.AuthReqId, cancellationToken).ConfigureAwait(false);
            if (poll.Token is { } token)
            {
                return token;
            }
            if (poll.Status == UserAuthorizationPoll.StatusSlowDown)
            {
                interval += TimeSpan.FromSeconds(5);
            }
            options?.OnPending?.Invoke(poll.Description);
        }
    }

    private static int PositiveOr(JsonElement answer, string name, int fallback)
        => answer.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.Number && value.TryGetInt32(out var number) && number > 0 ? number : fallback;

    /// <summary>The form of a start request. Every rule is checked here, before any request.</summary>
    private static Dictionary<string, string?> UserAuthorizationForm(UserAuthorizationRequest request)
    {
        var hasLogin = !string.IsNullOrWhiteSpace(request.LoginHint);
        var hasIdToken = !string.IsNullOrWhiteSpace(request.IdTokenHint);
        if (hasLogin == hasIdToken)
        {
            throw new LumoAuthValidationException(hasLogin
                ? "give LoginHint or IdTokenHint, not both: the request names one user"
                : "the request needs the user: set LoginHint (an email address or a user name) or IdTokenHint");
        }
        if (request.BindingMessage is { Length: > 255 })
        {
            throw new LumoAuthValidationException("BindingMessage has at most 255 characters");
        }
        if (request.RequestedExpiry is <= 0 || request.RequestedTtl is <= 0)
        {
            throw new LumoAuthValidationException("RequestedExpiry and RequestedTtl are whole numbers of seconds above 0");
        }
        var form = new Dictionary<string, string?>(StringComparer.Ordinal);
        if (hasLogin)
        {
            form["login_hint"] = request.LoginHint;
        }
        else
        {
            form["id_token_hint"] = request.IdTokenHint;
        }
        form[AuthorizationDetails.Parameter] = OneAuthorizationDetail(request.AuthorizationDetails).GetRawText();
        if (!string.IsNullOrEmpty(request.BindingMessage))
        {
            form["binding_message"] = request.BindingMessage;
        }
        if (request.RequestedExpiry is { } expiry)
        {
            form["requested_expiry"] = expiry.ToString(CultureInfo.InvariantCulture);
        }
        if (request.RequestedTtl is { } ttl)
        {
            form["requested_ttl"] = ttl.ToString(CultureInfo.InvariantCulture);
        }
        return form;
    }

    /// <summary>The one authorization-details object of a request.</summary>
    private static JsonElement OneAuthorizationDetail(object? details)
    {
        const string rule = "AuthorizationDetails is one object with a \"type\", for example new { type = \"email_access\", actions = new[] { \"send\" } }";
        if (details is null)
        {
            throw new LumoAuthValidationException("the request needs AuthorizationDetails: " + rule);
        }
        JsonElement element;
        try
        {
            element = details is JsonElement given ? given : JsonSerializer.SerializeToElement(details, details.GetType());
        }
        catch (Exception e) when (e is JsonException or NotSupportedException or InvalidOperationException)
        {
            throw new LumoAuthValidationException("AuthorizationDetails cannot be written as JSON: " + rule);
        }
        if (element.ValueKind == JsonValueKind.Array)
        {
            if (element.GetArrayLength() != 1)
            {
                throw new LumoAuthValidationException($"an agent asks for one thing in one request, and AuthorizationDetails has {element.GetArrayLength()} entries: " + rule);
            }
            element = element[0];
        }
        if (element.ValueKind != JsonValueKind.Object
            || !element.TryGetProperty("type", out var type) || type.ValueKind != JsonValueKind.String || string.IsNullOrWhiteSpace(type.GetString()))
        {
            throw new LumoAuthValidationException(rule);
        }
        return element;
    }
}

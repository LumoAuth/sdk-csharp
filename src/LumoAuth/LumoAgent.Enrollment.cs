using System.Globalization;
using LumoAuth.Errors;
using LumoAuth.Jose;
using LumoAuth.Models;

namespace LumoAuth;

public sealed partial class LumoAgent
{
    /// <summary>
    /// Gives the agent its identity with no secret in a configuration file, and returns the ready agent client.
    /// <para>The first call on a machine creates a key pair, sends the public key to LumoAuth, and shows a link, a code
    /// and the key's fingerprint. A signed-in person opens the link, compares the fingerprint and approves. The call
    /// then stores the identity in <c>~/.lumoauth</c> and returns. The private key never leaves the machine. Every later
    /// call loads the stored identity and makes no request, and so does <c>new LumoAgent(options)</c>.</para>
    /// <code>
    /// using var agent = await LumoAgent.EnrollAsync(new EnrollOptions { OrgId = "acme", Capabilities = ["invoices:read"] });
    /// bool allowed = await agent.IsAllowedAsync("invoices:read");
    /// </code>
    /// </summary>
    /// <exception cref="LumoAuthValidationException">The capability list is not valid (before any request), LumoAuth registered another key, or the answer is not an identity.</exception>
    /// <exception cref="LumoAuthApprovalDeniedException">The person denied the enrollment.</exception>
    /// <exception cref="LumoAuthApprovalTimeoutException">Nobody approved before the code expired.</exception>
    /// <exception cref="LumoAuthConfigException">No organization is configured, or the profile name is not valid.</exception>
    public static async Task<LumoAgent> EnrollAsync(EnrollOptions options, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(options);
        // The start request and every poll carry one trace ID.
        TraceContext.BeginCall();
        var customDomain = Internal.CustomDomain.Normalize(LumoAuthOptions.FirstNonBlank(options.CustomDomain, LumoAuthOptions.Env(LumoAuthOptions.EnvCustomDomain)));
        var baseUrl = LumoAuthOptions.FirstNonBlank(options.BaseUrl, LumoAuthOptions.Env(LumoAuthOptions.EnvBaseUrl), LumoAuthOptions.DefaultBaseUrl)!.Trim().TrimEnd('/');
        var orgId = LumoAuthOptions.FirstNonBlank(options.OrgId, LumoAuthOptions.Env(LumoAuthOptions.EnvOrgId));
        if (customDomain is null && orgId is null)
        {
            throw new LumoAuthConfigException("an enrollment needs the organization: set LUMOAUTH_ORG_ID or pass OrgId. For an organization with its own domain, set LUMOAUTH_CUSTOM_DOMAIN or pass CustomDomain");
        }
        var profile = AgentEnrollmentStore.ProfileName(options.Profile);
        var paths = AgentEnrollmentStore.PathsFor(baseUrl, orgId, customDomain, profile, options.Home);
        LumoAgentOptions AgentOptions() => new()
        {
            BaseUrl = baseUrl,
            OrgId = orgId,
            CustomDomain = customDomain,
            Profile = profile,
            Home = options.Home,
            Scopes = options.Scopes,
            HttpClient = options.HttpClient,
            Timeout = options.Timeout,
            TraceparentProvider = options.TraceparentProvider,
            ReportUsage = options.ReportUsage,
        };

        // An enrollment is stored when both files exist. A JSON file without its key file is replaced.
        var replace = options.Replace;
        if (!replace && AgentEnrollmentStore.Load(baseUrl, orgId, customDomain, profile, options.Home) is { } existing)
        {
            if (File.Exists(existing.KeyPath))
            {
                return new LumoAgent(AgentOptions(), existing);
            }
            replace = true;
        }

        StartEnrollmentRequest.ValidateCapabilities(options.Capabilities);
        var machine = MachineName();
        using var key = JwtSigningKey.Generate("ES256");
        using var client = new LumoAuthClient(new LumoAuthOptions
        {
            BaseUrl = baseUrl,
            OrgId = orgId,
            CustomDomain = customDomain,
            HttpClient = options.HttpClient,
            Timeout = options.Timeout,
            TraceparentProvider = options.TraceparentProvider,
            CredentialOptional = true,
        });
        var start = await client.Agents.StartEnrollmentAsync(new StartEnrollmentRequest
        {
            Name = LumoAuthOptions.FirstNonBlank(options.Name) ?? $"{ProgramName()} on {machine}",
            Host = options.Host,
            HostLabel = LumoAuthOptions.FirstNonBlank(options.HostLabel) ?? machine,
            PublicJwk = key.PublicJwk,
            Capabilities = options.Capabilities,
            Delegation = options.Delegation,
        }, cancellationToken).ConfigureAwait(false);

        var prompt = start.Prompt;
        if (options.OnCode is { } onCode)
        {
            onCode(prompt);
        }
        else
        {
            var output = options.Output ?? Console.Error;
            output.WriteLine($"Open this link to approve the agent: {prompt.VerificationUriComplete}");
            output.WriteLine($"Code: {prompt.UserCode}");
            output.WriteLine($"Key fingerprint: {prompt.KeyFingerprint}. Approve only when the page shows the same fingerprint.");
            output.Flush();
        }

        var result = await WaitForEnrollmentAsync(client, start, options.TimeProvider ?? TimeProvider.System, cancellationToken).ConfigureAwait(false);
        // LumoAuth delivers the result once, so it is stored before anything else happens.
        var stored = AgentEnrollmentStore.Save(paths, new StoredEnrollment
        {
            Version = 1,
            BaseUrl = baseUrl,
            OrgId = customDomain is null ? orgId : null,
            CustomDomain = customDomain,
            Profile = profile,
            AgentId = result.AgentId,
            ClientId = string.IsNullOrWhiteSpace(result.ClientId) ? result.AgentId : result.ClientId,
            Issuer = result.Issuer,
            TokenEndpoint = result.TokenEndpoint,
            KeyId = key.Thumbprint,
            KeyAlg = "ES256",
            Capabilities = result.Capabilities,
            CanActOnBehalfOfUsers = result.CanActOnBehalfOfUsers,
            OwnerUserId = result.OwnerUserId,
            AgentUrl = result.AgentUrl,
            EnrolledAt = (options.TimeProvider ?? TimeProvider.System).GetUtcNow().UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture),
        }, key, replace);
        return new LumoAgent(AgentOptions(), stored);
    }

    private static async Task<EnrollmentResult> WaitForEnrollmentAsync(LumoAuthClient client, EnrollmentStart start, TimeProvider time, CancellationToken cancellationToken)
    {
        var interval = TimeSpan.FromSeconds(start.Interval > 0 ? start.Interval : 5);
        var deadline = time.GetUtcNow() + TimeSpan.FromSeconds(start.ExpiresIn > 0 ? start.ExpiresIn : 900);
        while (true)
        {
            if (time.GetUtcNow() + interval > deadline)
            {
                throw new LumoAuthApprovalTimeoutException("nobody approved the enrollment before its code expired. Start the enrollment again", "expired_token");
            }
            await Task.Delay(interval, time, cancellationToken).ConfigureAwait(false);
            EnrollmentPoll poll;
            try
            {
                poll = await client.Agents.PollEnrollmentAsync(start.EnrollmentCode, cancellationToken).ConfigureAwait(false);
            }
            catch (LumoAuthNetworkException)
            {
                // A request that did not arrive changed nothing at LumoAuth: poll again at the next interval.
                continue;
            }
            if (poll.Result is { } result)
            {
                return result;
            }
            if (poll.Status == EnrollmentPoll.StatusSlowDown)
            {
                interval += TimeSpan.FromSeconds(5);
            }
        }
    }

    private static string MachineName()
    {
        try
        {
            return LumoAuthOptions.FirstNonBlank(Environment.MachineName) ?? "this machine";
        }
        catch (InvalidOperationException)
        {
            return "this machine";
        }
    }

    private static string ProgramName()
        => LumoAuthOptions.FirstNonBlank(System.Reflection.Assembly.GetEntryAssembly()?.GetName().Name, AppDomain.CurrentDomain.FriendlyName) ?? "agent";
}

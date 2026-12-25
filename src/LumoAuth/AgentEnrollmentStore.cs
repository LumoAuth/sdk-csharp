using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using LumoAuth.Errors;
using LumoAuth.Jose;
using LumoAuth.Models;

namespace LumoAuth;

/// <summary>The directory and the two files of one stored enrollment.</summary>
/// <param name="Directory">The directory <c>&lt;home&gt;/agents/&lt;deployment&gt;/&lt;organization&gt;</c>.</param>
/// <param name="Json">The file <c>&lt;profile&gt;.json</c>. It holds no secret.</param>
/// <param name="Key">The file <c>&lt;profile&gt;.key.pem</c>: the private key of the agent.</param>
public sealed record EnrollmentPaths(string Directory, string Json, string Key);

/// <summary>
/// Where an enrolled agent keeps its identity on this machine. An enrollment is two files in
/// <c>&lt;home&gt;/agents/&lt;deployment&gt;/&lt;organization&gt;/</c>: <c>&lt;profile&gt;.json</c> with public values, and
/// <c>&lt;profile&gt;.key.pem</c> with the private key. Every LumoAuth SDK and the CLI use the same files.
/// <para>On a POSIX system the directories have the mode 0700 and the files the mode 0600 from the moment they
/// exist. On Windows the files are in the user's profile directory, and the key file is restricted to the current
/// user.</para>
/// </summary>
public static partial class AgentEnrollmentStore
{
    /// <summary>The profile that is used when none is named.</summary>
    public const string DefaultProfile = "default";

    private const UnixFileMode PrivateFile = UnixFileMode.UserRead | UnixFileMode.UserWrite;
    private const UnixFileMode PrivateDirectory = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute;
    private const UnixFileMode GroupAndOthers = UnixFileMode.GroupRead | UnixFileMode.GroupWrite | UnixFileMode.GroupExecute
                                                | UnixFileMode.OtherRead | UnixFileMode.OtherWrite | UnixFileMode.OtherExecute;

    [GeneratedRegex(@"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}\z")]
    private static partial Regex ProfilePattern();

    /// <summary>The directory of LumoAuth's files: the argument, else <c>LUMOAUTH_HOME</c>, else <c>.lumoauth</c> in the user's home directory.</summary>
    public static string HomeDirectory(string? home = null)
        => LumoAuthOptions.FirstNonBlank(home, LumoAuthOptions.Env(LumoAuthEnvironment.Home))
           ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".lumoauth");

    /// <summary>The profile name: the argument, else <c>LUMOAUTH_AGENT_PROFILE</c>, else <c>default</c>.</summary>
    /// <exception cref="LumoAuthConfigException">The name is not 1 to 64 letters, digits, dots, underscores or hyphens, or it starts with another character.</exception>
    public static string ProfileName(string? profile = null)
    {
        var name = profile ?? LumoAuthOptions.Env(LumoAuthEnvironment.AgentProfile) ?? DefaultProfile;
        if (!ProfilePattern().IsMatch(name) || name.Contains('\n', StringComparison.Ordinal))
        {
            throw new LumoAuthConfigException(
                "the agent profile name is not valid: use 1 to 64 letters, digits, dots, underscores or hyphens, and start with a letter or a digit");
        }
        return name;
    }

    /// <summary>
    /// The paths of a stored enrollment. The deployment is the host of the base URL in lower case, with a named
    /// port written as <c>_&lt;port&gt;</c>. With a custom domain the deployment is its host and the organization is <c>_</c>.
    /// </summary>
    /// <exception cref="LumoAuthConfigException">No organization and no custom domain is given, or the profile name is not valid.</exception>
    public static EnrollmentPaths PathsFor(string? baseUrl, string? orgId, string? customDomain = null, string? profile = null, string? home = null)
    {
        var name = ProfileName(profile);
        string deployment;
        string organization;
        if (Internal.CustomDomain.Normalize(customDomain) is { } domain)
        {
            deployment = Deployment(domain);
            organization = "_";
        }
        else
        {
            if (string.IsNullOrWhiteSpace(orgId))
            {
                throw new LumoAuthConfigException("an organization is required to find a stored enrollment: set LUMOAUTH_ORG_ID or pass OrgId");
            }
            if (orgId.IndexOfAny(new[] { '/', '\\' }) >= 0 || orgId is "." or "..")
            {
                throw new LumoAuthConfigException("the organization ID must not contain a path separator");
            }
            deployment = Deployment(LumoAuthOptions.FirstNonBlank(baseUrl, LumoAuthOptions.DefaultBaseUrl)!);
            organization = orgId;
        }
        var directory = Path.Combine(HomeDirectory(home), "agents", deployment, organization);
        return new EnrollmentPaths(directory, Path.Combine(directory, name + ".json"), Path.Combine(directory, name + ".key.pem"));
    }

    private static string Deployment(string url)
    {
        var text = url.Trim();
        var start = text.IndexOf("://", StringComparison.Ordinal);
        var authority = start < 0 ? text : text[(start + 3)..];
        var end = authority.IndexOfAny(new[] { '/', '?', '#' });
        if (end >= 0)
        {
            authority = authority[..end];
        }
        var at = authority.LastIndexOf('@');
        if (at >= 0)
        {
            authority = authority[(at + 1)..];
        }
        authority = authority.ToLowerInvariant();
        // A port that the URL names becomes "_<port>". The colons of an IPv6 address are inside brackets and stay.
        var colon = authority.LastIndexOf(':');
        if (colon > authority.LastIndexOf(']'))
        {
            authority = authority[..colon] + "_" + authority[(colon + 1)..];
        }
        if (authority.Length == 0 || authority.IndexOfAny(new[] { '/', '\\' }) >= 0 || authority is "." or "..")
        {
            throw new LumoAuthConfigException($"the base URL \"{url}\" has no host");
        }
        return authority;
    }

    /// <summary>
    /// Reads the stored enrollment of one deployment, organization and profile. Null when none is stored. An
    /// enrollment is stored when both files exist.
    /// </summary>
    /// <exception cref="LumoAuthConfigException">The JSON file cannot be read, has another version, or names a key file with a path.</exception>
    public static StoredEnrollment? Load(string? baseUrl, string? orgId, string? customDomain = null, string? profile = null, string? home = null)
    {
        var paths = PathsFor(baseUrl, orgId, customDomain, profile, home);
        return File.Exists(paths.Json) ? Read(paths.Json) : null;
    }

    /// <summary>
    /// Looks for the profile in every deployment and organization of the home directory. One match is returned.
    /// Null when there is none.
    /// </summary>
    /// <exception cref="LumoAuthConfigException">More than one stored enrollment has this profile name.</exception>
    public static StoredEnrollment? FindOnly(string? profile = null, string? home = null)
    {
        var name = ProfileName(profile);
        var agents = Path.Combine(HomeDirectory(home), "agents");
        if (!Directory.Exists(agents))
        {
            return null;
        }
        var matches = new List<string>();
        foreach (var deployment in Directory.GetDirectories(agents))
        {
            foreach (var organization in Directory.GetDirectories(deployment))
            {
                var json = Path.Combine(organization, name + ".json");
                if (File.Exists(json))
                {
                    matches.Add(json);
                }
            }
        }
        matches.Sort(StringComparer.Ordinal);
        return matches.Count switch
        {
            0 => null,
            1 => Read(matches[0]),
            _ => throw new LumoAuthConfigException(
                $"more than one stored enrollment has the profile \"{name}\": {string.Join(", ", matches)}. Set LUMOAUTH_ORG_ID (and LUMOAUTH_URL for another region) to name the one to use"),
        };
    }

    private static StoredEnrollment Read(string jsonPath)
    {
        StoredEnrollment? stored;
        try
        {
            stored = JsonSerializer.Deserialize<StoredEnrollment>(File.ReadAllBytes(jsonPath));
        }
        catch (Exception e) when (e is JsonException or IOException or UnauthorizedAccessException)
        {
            throw new LumoAuthConfigException($"the stored enrollment {jsonPath} cannot be read. Delete it and its key file, then enroll the agent again with LumoAgent.EnrollAsync", e);
        }
        if (stored is null || stored.Version != 1)
        {
            throw new LumoAuthConfigException($"the stored enrollment {jsonPath} has a version that this SDK does not read (it reads version 1). Update the SDK, or enroll the agent again");
        }
        if (string.IsNullOrWhiteSpace(stored.AgentId) || string.IsNullOrWhiteSpace(stored.Issuer) || string.IsNullOrWhiteSpace(stored.KeyId))
        {
            throw new LumoAuthConfigException($"the stored enrollment {jsonPath} has no agent_id, no issuer or no key_id. Delete it and its key file, then enroll the agent again");
        }
        var directory = Path.GetDirectoryName(jsonPath)!;
        var keyFile = string.IsNullOrWhiteSpace(stored.KeyFile) ? Path.GetFileNameWithoutExtension(jsonPath) + ".key.pem" : stored.KeyFile;
        if (keyFile.IndexOfAny(new[] { '/', '\\' }) >= 0 || keyFile is "." or "..")
        {
            throw new LumoAuthConfigException($"the stored enrollment {jsonPath} names a key file with a path. key_file must be a file name in the same directory");
        }
        return stored with { Path = jsonPath, KeyPath = System.IO.Path.Combine(directory, keyFile) };
    }

    /// <summary>
    /// Loads the private key of a stored enrollment. On a POSIX system the key file must belong to the current user
    /// and must give the group and others no access.
    /// </summary>
    /// <exception cref="LumoAuthConfigException">The key file is missing, open to others, owned by another user, unreadable, or not the key that the enrollment names. The message names the file and never the key.</exception>
    public static JwtSigningKey LoadKey(StoredEnrollment stored)
    {
        ArgumentNullException.ThrowIfNull(stored);
        var path = stored.KeyPath ?? throw new LumoAuthConfigException("the stored enrollment has no key file path: read it with AgentEnrollmentStore.Load");
        if (!File.Exists(path))
        {
            throw new LumoAuthConfigException($"the key file {path} of the stored enrollment is missing. Enroll the agent again with LumoAgent.EnrollAsync and Replace = true");
        }
        CheckKeyFile(path);
        JwtSigningKey key;
        try
        {
            var algorithm = string.IsNullOrWhiteSpace(stored.KeyAlg) ? "ES256" : stored.KeyAlg;
            key = JwtSigningKey.FromPem(File.ReadAllText(path), stored.KeyId, algorithm);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or LumoAuthException)
        {
            // The cause is not attached: a parser's message could quote a part of the file.
            throw new LumoAuthConfigException($"the key file {path} cannot be read as a private key ({e.GetType().Name}). Enroll the agent again with LumoAgent.EnrollAsync and Replace = true");
        }
        if (!string.Equals(key.Thumbprint, stored.KeyId, StringComparison.Ordinal))
        {
            key.Dispose();
            throw new LumoAuthConfigException($"the key file {path} does not hold the key that the stored enrollment names (key_id). Enroll the agent again with LumoAgent.EnrollAsync and Replace = true");
        }
        return key;
    }

    private static void CheckKeyFile(string path)
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }
        UnixFileMode mode;
        try
        {
            mode = File.GetUnixFileMode(path);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            throw new LumoAuthConfigException($"the key file {path} cannot be checked ({e.GetType().Name})");
        }
        if ((mode & GroupAndOthers) != 0)
        {
            throw new LumoAuthConfigException($"the key file {path} can be used by other users of this machine. Run: chmod 600 {path}");
        }
        var owner = FileOwner.Of(path);
        var self = FileOwner.Current();
        if (owner is { } uid && self is { } me)
        {
            if (uid != me)
            {
                throw new LumoAuthConfigException($"the key file {path} belongs to another user. Make the user that runs the agent its owner, then run: chmod 600 {path}");
            }
        }
        else if (Environment.IsPrivilegedProcess)
        {
            // An ordinary user can read a file without group and other access only as its owner. A privileged process
            // reads every file, so it needs the owner, and here the owner is not known.
            throw new LumoAuthConfigException($"the owner of the key file {path} cannot be read, and this process runs with administrator rights. Run the agent as an ordinary user");
        }
    }

    /// <summary>
    /// Writes an enrollment: the key file first, then the JSON file. Each file is created with its final mode under
    /// a temporary name in the same directory and then renamed.
    /// </summary>
    /// <exception cref="LumoAuthConfigException">An enrollment is already stored and <paramref name="replace"/> is false.</exception>
    internal static StoredEnrollment Save(EnrollmentPaths paths, StoredEnrollment enrollment, JwtSigningKey key, bool replace)
    {
        if (!replace && File.Exists(paths.Json))
        {
            throw new LumoAuthConfigException($"an enrollment is already stored at {paths.Json}. Pass Replace = true to replace it");
        }
        CreateDirectory(paths.Directory);
        var stored = enrollment with { KeyFile = System.IO.Path.GetFileName(paths.Key), Path = null, KeyPath = null };
        // A key file without its JSON file is not an enrollment, so it may be replaced.
        WriteAtomically(paths.Key, Encoding.ASCII.GetBytes(key.ExportPrivateKeyPem()), overwrite: true, restrictOnWindows: true);
        WriteAtomically(paths.Json, JsonSerializer.SerializeToUtf8Bytes(stored, WriteOptions), overwrite: replace, restrictOnWindows: false);
        return stored with { Path = paths.Json, KeyPath = paths.Key };
    }

    private static readonly JsonSerializerOptions WriteOptions = new() { WriteIndented = true };

    private static void CreateDirectory(string directory)
    {
        if (OperatingSystem.IsWindows())
        {
            Directory.CreateDirectory(directory);
            return;
        }
        // Every level that does not exist yet is created with the mode 0700. The runtime gives the mode to the last
        // level alone, so each level is created by its own call, from the top down.
        var missing = new Stack<string>();
        for (var level = System.IO.Path.GetFullPath(directory); !string.IsNullOrEmpty(level) && !Directory.Exists(level); level = System.IO.Path.GetDirectoryName(level))
        {
            missing.Push(level);
        }
        while (missing.Count > 0)
        {
            Directory.CreateDirectory(missing.Pop(), PrivateDirectory);
        }
    }

    private static void WriteAtomically(string path, byte[] content, bool overwrite, bool restrictOnWindows)
    {
        var temporary = path + "." + Convert.ToHexString(System.Security.Cryptography.RandomNumberGenerator.GetBytes(8)).ToLowerInvariant() + ".tmp";
        var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write, Share = FileShare.None };
        if (!OperatingSystem.IsWindows())
        {
            options.UnixCreateMode = PrivateFile;
        }
        try
        {
            using (var stream = new FileStream(temporary, options))
            {
                if (restrictOnWindows && OperatingSystem.IsWindows())
                {
                    WindowsAccess.RestrictToCurrentUser(temporary);
                }
                stream.Write(content);
                stream.Flush(flushToDisk: true);
            }
            File.Move(temporary, path, overwrite);
        }
        catch (IOException e) when (!overwrite && File.Exists(path))
        {
            throw new LumoAuthConfigException($"an enrollment is already stored at {path}. Pass Replace = true to replace it", e);
        }
        finally
        {
            if (File.Exists(temporary))
            {
                File.Delete(temporary);
            }
        }
    }

    /// <summary>The owner of a file and the user of this process, on a POSIX system.</summary>
    internal static class FileOwner
    {
        // The runtime's own native library. Its file status starts with four 32-bit members: flags, mode, user, group.
        [DllImport("libSystem.Native", EntryPoint = "SystemNative_Stat", SetLastError = true)]
        private static extern int Stat([MarshalAs(UnmanagedType.LPUTF8Str)] string path, IntPtr output);

        [DllImport("libSystem.Native", EntryPoint = "SystemNative_GetEUid")]
        private static extern uint GetEUid();

        public static uint? Of(string path)
        {
            var buffer = Marshal.AllocHGlobal(512);
            try
            {
                return Stat(path, buffer) == 0 ? unchecked((uint)Marshal.ReadInt32(buffer, 8)) : null;
            }
            catch (Exception e) when (e is DllNotFoundException or EntryPointNotFoundException)
            {
                return null;
            }
            finally
            {
                Marshal.FreeHGlobal(buffer);
            }
        }

        public static uint? Current()
        {
            try
            {
                return GetEUid();
            }
            catch (Exception e) when (e is DllNotFoundException or EntryPointNotFoundException)
            {
                return null;
            }
        }
    }

    /// <summary>The access rules of a file on Windows.</summary>
    private static class WindowsAccess
    {
        [System.Runtime.Versioning.SupportedOSPlatform("windows")]
        public static void RestrictToCurrentUser(string path)
        {
            using var identity = System.Security.Principal.WindowsIdentity.GetCurrent();
            if (identity.User is not { } user)
            {
                return;
            }
            var security = new System.Security.AccessControl.FileSecurity();
            // No inherited rule stays: the current user is the only one with access.
            security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            security.SetOwner(user);
            security.AddAccessRule(new System.Security.AccessControl.FileSystemAccessRule(
                user, System.Security.AccessControl.FileSystemRights.FullControl, System.Security.AccessControl.AccessControlType.Allow));
            new FileInfo(path).SetAccessControl(security);
        }
    }
}

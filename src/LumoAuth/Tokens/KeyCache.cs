using System.Runtime.ExceptionServices;
using LumoAuth.AAuth;

namespace LumoAuth.Tokens;

/// <summary>
/// The one cache rule for signing keys, shared by <see cref="IssuerKeySet"/> and <see cref="JwksCache"/>. Keys are
/// fetched again after at most ten minutes. When that fails, the old keys stay in use until one hour after the last
/// fetch that succeeded, and then the cache gives none. A failed fetch is remembered for 30 seconds, callers that come
/// at the same time share one fetch, and an unknown <c>kid</c> causes a fetch at most every 30 seconds.
/// </summary>
internal sealed class KeyCache
{
    /// <summary>The longest time that keys are used without a new fetch.</summary>
    public static readonly TimeSpan MaxAge = TimeSpan.FromMinutes(10);

    /// <summary>The longest time that keys are used while every fetch fails.</summary>
    public static readonly TimeSpan MaxStale = TimeSpan.FromHours(1);

    /// <summary>The time after a fetch in which no other fetch starts for an unknown <c>kid</c> or after a failure.</summary>
    public static readonly TimeSpan Pause = TimeSpan.FromSeconds(30);

    private readonly Func<Task<Jwks>> _fetch;
    private readonly TimeSpan _ttl;
    private readonly TimeProvider _time;
    private readonly object _gate = new();
    private Jwks? _keys;
    private DateTimeOffset _succeededAt;
    private DateTimeOffset? _lastFetchAt;
    private Exception? _failure;
    private Task<Jwks>? _running;

    public KeyCache(Func<Task<Jwks>> fetch, TimeSpan? ttl, TimeProvider? time)
    {
        _fetch = fetch;
        _ttl = ttl is { } t && t > TimeSpan.Zero && t < MaxAge ? t : MaxAge;
        _time = time ?? TimeProvider.System;
    }

    /// <summary>The keys. Throws the exception of the last fetch when there are none that may still be used.</summary>
    public async Task<Jwks> GetAsync(CancellationToken cancellationToken)
    {
        Task<Jwks> fetch;
        lock (_gate)
        {
            var now = _time.GetUtcNow();
            if (_keys is { } fresh && now - _succeededAt < _ttl)
            {
                return fresh;
            }
            if (_running is null && _failure is { } failure && now - _lastFetchAt < Pause)
            {
                return Usable(now) ?? throw Again(failure);
            }
            fetch = Start(now);
        }
        try
        {
            return await fetch.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (Exception) when (!cancellationToken.IsCancellationRequested && StillUsable() is not null)
        {
            return StillUsable()!;
        }
    }

    /// <summary>
    /// The key with this <c>kid</c>, after a new fetch when the cached keys do not have it. Null when no key fits.
    /// Throws when the fetch failed, because the key can then be one that the cache has not seen.
    /// </summary>
    public async Task<Jwk?> FindAsync(string? kid, CancellationToken cancellationToken)
    {
        var key = Lookup(await GetAsync(cancellationToken).ConfigureAwait(false), kid);
        if (key is not null)
        {
            return key;
        }
        Task<Jwks> fetch;
        lock (_gate)
        {
            var now = _time.GetUtcNow();
            if (_running is null && now - _lastFetchAt < Pause)
            {
                return _failure is { } failure ? throw Again(failure) : _keys is { } keys ? Lookup(keys, kid) : null;
            }
            fetch = Start(now);
        }
        return Lookup(await fetch.WaitAsync(cancellationToken).ConfigureAwait(false), kid);
    }

    /// <summary>Forgets the keys and the last failure, so the next call fetches.</summary>
    public void Invalidate()
    {
        lock (_gate)
        {
            _keys = null;
            _failure = null;
            _lastFetchAt = null;
            _running = null;
        }
    }

    /// <summary>The key with <paramref name="kid"/>; without one, the only key of the set.</summary>
    public static Jwk? Lookup(Jwks keys, string? kid)
        => kid is not null ? keys.Find(kid) : keys.Keys.Count == 1 ? keys.Keys[0] : null;

    private Jwks? Usable(DateTimeOffset now) => _keys is { } keys && now - _succeededAt < MaxStale ? keys : null;

    private Jwks? StillUsable()
    {
        lock (_gate)
        {
            return Usable(_time.GetUtcNow());
        }
    }

    /// <summary>Starts a fetch, or gives the one that runs. The caller holds the lock.</summary>
    private Task<Jwks> Start(DateTimeOffset now)
    {
        if (_running is { } running)
        {
            return running;
        }
        _lastFetchAt = now;
        var outcome = new TaskCompletionSource<Jwks>(TaskCreationOptions.RunContinuationsAsynchronously);
        _running = outcome.Task;
        // The fetch belongs to every caller that waits, so the cancellation of one of them does not stop it.
        _ = Task.Run(() => RunAsync(outcome));
        return outcome.Task;
    }

    private async Task RunAsync(TaskCompletionSource<Jwks> outcome)
    {
        Jwks? keys = null;
        Exception? failure = null;
        try
        {
            keys = await _fetch().ConfigureAwait(false);
        }
        catch (Exception e)
        {
            failure = e;
        }
        lock (_gate)
        {
            // Invalidate has dropped this fetch: its answer can be older than the reason for the call.
            if (ReferenceEquals(_running, outcome.Task))
            {
                _running = null;
                _failure = failure;
                if (keys is not null)
                {
                    _keys = keys;
                    _succeededAt = _time.GetUtcNow();
                }
                else
                {
                    // The pause starts when the failure is known, so a server that answers slowly is not asked without a break.
                    _lastFetchAt = _time.GetUtcNow();
                }
            }
        }
        if (failure is null)
        {
            outcome.SetResult(keys!);
            return;
        }
        outcome.SetException(failure);
        // Read here, so that it counts as observed when every caller has stopped waiting.
        _ = outcome.Task.Exception;
    }

    private static Exception Again(Exception failure)
    {
        ExceptionDispatchInfo.Throw(failure);
        return failure;
    }
}

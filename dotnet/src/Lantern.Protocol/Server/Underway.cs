// SPDX-License-Identifier: MIT

namespace Lantern.Server;

/// <summary>
/// What is being done with what the accounts have, so that what a deleted account leaves is erased after it.
/// </summary>
/// <remarks>
/// A request reads its token, then writes. An account deleted in between would leave what the request writes to whoever
/// is given its name next (L-5.7-7). So the account goes first, which no request that starts later passes; then
/// <see cref="SettleAsync"/> waits for those that had started, and only then is what is kept of it erased.
/// </remarks>
internal sealed class Underway
{
    private readonly Lock _lock = new();
    private readonly HashSet<Work> _open = [];

    /// <summary>Begins something that reads whether an account is there, then writes for it, until it is disposed of. Nothing holds it back.</summary>
    public IDisposable Begin()
    {
        var work = new Work(this);
        lock (_lock)
        {
            _open.Add(work);
        }

        return work;
    }

    /// <summary>Ends once all the work open now has ended; what starts meanwhile is let be.</summary>
    public Task SettleAsync()
    {
        lock (_lock)
        {
            return Task.WhenAll(_open.Select(w => w.Over));
        }
    }

    private sealed class Work(Underway of) : IDisposable
    {
        private readonly TaskCompletionSource _over = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public Task Over => _over.Task;

        public void Dispose()
        {
            lock (of._lock)
            {
                of._open.Remove(this);
            }

            _over.TrySetResult();
        }
    }
}

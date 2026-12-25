// SPDX-License-Identifier: MIT

namespace Lantern;

/// <summary>What was worked out for the last keys asked for, <paramref name="limit"/> at most. It is safe for concurrent use.</summary>
internal sealed class Recent<TKey, TValue>(int limit)
    where TKey : notnull
{
    private readonly Lock _gate = new();
    private readonly Dictionary<TKey, TValue> _known = [];

    internal bool TryGet(TKey key, [System.Diagnostics.CodeAnalysis.MaybeNullWhen(false)] out TValue value)
    {
        lock (_gate)
        {
            return _known.TryGetValue(key, out value);
        }
    }

    internal void Keep(TKey key, TValue value)
    {
        lock (_gate)
        {
            if (_known.Count >= limit)
            {
                _known.Clear();
            }

            _known[key] = value;
        }
    }
}

namespace OpenPixel.Services;

internal static class MemoryTrimmer
{
    private static long _lastTrimMs;
    private static long _nextIdleCheck;

    [System.Runtime.InteropServices.DllImport("psapi.dll")]
    private static extern bool EmptyWorkingSet(IntPtr process);

    // Called only after the island has released its transient graphics buffers.
    // Let an already small working set stay warm. Never touch another process.
    public static void ReleaseIdlePages()
    {
        long now = Environment.TickCount64;
        if (now < _nextIdleCheck || Environment.WorkingSet < 24L * 1024 * 1024) return;
        _nextIdleCheck = now + 8000;
        EmptyWorkingSet(new IntPtr(-1)); // current process pseudo-handle
    }

    // Only consider a collection after a large view closes under real memory pressure.
    public static void RequestTrim()
    {
        var memory = GC.GetGCMemoryInfo();
        if (memory.HighMemoryLoadThresholdBytes == 0 ||
            memory.MemoryLoadBytes < memory.HighMemoryLoadThresholdBytes) return;
        long now = Environment.TickCount64;
        long last = Interlocked.Read(ref _lastTrimMs);
        if (now - last >= 90_000 && Interlocked.CompareExchange(ref _lastTrimMs, now, last) == last)
            GC.Collect(2, GCCollectionMode.Optimized, blocking: false);
    }
}

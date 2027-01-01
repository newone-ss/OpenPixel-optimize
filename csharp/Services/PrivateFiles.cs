using System.Security.Cryptography;
using System.Text;

namespace OpenPixel.Services;

internal static class PrivateFiles
{
    private static ReadOnlySpan<byte> Prefix => "OpenPixel-DPAPI-v1:"u8;

    internal static byte[] Protect(byte[] data, string purpose) =>
        [.. Prefix, .. ProtectedData.Protect(data, Encoding.UTF8.GetBytes(purpose), DataProtectionScope.CurrentUser)];

    internal static byte[] Unprotect(byte[] data, string purpose)
    {
        if (!data.AsSpan().StartsWith(Prefix)) throw new CryptographicException("Unprotected OpenPixel data");
        return ProtectedData.Unprotect(data.AsSpan(Prefix.Length).ToArray(), Encoding.UTF8.GetBytes(purpose), DataProtectionScope.CurrentUser);
    }

    internal static byte[] ReadImage(string path)
    {
        byte[] bytes = File.ReadAllBytes(path);
        return bytes.AsSpan().StartsWith(Prefix) ? Unprotect(bytes, "image") : bytes;
    }

    private static bool IsClipboardImage(string path)
    {
        string stem = Path.GetFileNameWithoutExtension(path);
        return !string.IsNullOrEmpty(stem) && stem.StartsWith("clip_", StringComparison.Ordinal) &&
            long.TryParse(stem.AsSpan(5), out _) && Path.GetExtension(path) == ".png" &&
            Path.GetDirectoryName(path) == Core.ConfigManager.GetClipboardImagesDirectory();
    }

    internal static void RemoveUnusedImage(Core.GlobalAppState state, Core.ClipboardEntry entry)
    {
        if (entry.Category != Core.ClipboardCategory.Images || !IsClipboardImage(entry.ImagePath) ||
            state.ClipboardHistory.Exists(other => other.ImagePath == entry.ImagePath)) return;
        try { File.Delete(entry.ImagePath); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
    }

    // Preserve the original PNG bytes and the file name. Replace only after encryption succeeds.
    internal static void ProtectLegacyImages()
    {
        try
        {
            var dir = new DirectoryInfo(Core.ConfigManager.GetClipboardImagesDirectory());
            if (dir.Attributes.HasFlag(FileAttributes.ReparsePoint)) return;
            foreach (var image in dir.EnumerateFiles("clip_*.png"))
            {
                if (!IsClipboardImage(image.FullName) || image.Attributes.HasFlag(FileAttributes.ReparsePoint)) continue;
                string temp = image.FullName + "." + Guid.NewGuid().ToString("N");
                try
                {
                    using var file = image.Open(FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete);
                    Span<byte> header = new byte[8];
                    if (file.Read(header) != 8 || !header.SequenceEqual(new byte[] { 137, 80, 78, 71, 13, 10, 26, 10 })) continue;
                    if (file.Length > 32 * 1024 * 1024) continue;
                    file.Position = 0;
                    byte[] bytes = new byte[file.Length];
                    file.ReadExactly(bytes);
                    File.WriteAllBytes(temp, Protect(bytes, "image"));
                    File.Replace(temp, image.FullName, null);
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or CryptographicException)
                {
                    try { File.Delete(temp); } catch { }
                }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
    }

    internal static string ReadPins(string path, out bool legacy)
    {
        byte[] bytes = File.ReadAllBytes(path);
        legacy = !bytes.AsSpan().StartsWith(Prefix);
        return legacy ? File.ReadAllText(path) : Encoding.UTF8.GetString(Unprotect(bytes, "pins"));
    }

    internal static string LoopbackToken()
    {
        string path = Path.Combine(Core.ConfigManager.GetAppDataDirectory(), "scripting.key");
        if (!File.Exists(path))
        {
            string temp = path + "." + Guid.NewGuid().ToString("N");
            try
            {
                File.WriteAllBytes(temp, Protect(RandomNumberGenerator.GetBytes(32), "scripting"));
                File.Move(temp, path);
            }
            catch (IOException) when (File.Exists(path)) { File.Delete(temp); }
        }
        return Convert.ToHexString(Unprotect(File.ReadAllBytes(path), "scripting"));
    }
}

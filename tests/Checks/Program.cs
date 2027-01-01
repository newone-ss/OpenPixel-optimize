using OpenPixel.Core;
using OpenPixel.Services;
using System.Text;
using System.Text.Json;

int failures = 0;
void Check(bool ok, string test)
{
    Console.WriteLine($"{(ok ? "PASS" : "FAIL")} {test}");
    if (!ok) failures++;
}

var counters = new GlobalAppState { ActivePanel = PanelId.Music, ShownPanel = PanelId.Widgets };
Check(counters.VisibleCounters() == (false, false), "closed widgets use background counter cadence");
counters.IslandOpen = true;
Check(counters.VisibleCounters() == (true, true), "visible outgoing stats stay live during a transition");
counters.IslandOpen = false;
counters.Settings.PinnedWidgets.Add(new WidgetPinRecord { Type = (int)WidgetType.NetSpeed });
Check(counters.VisibleCounters() == (false, true), "desktop speed widget keeps network counters live");
counters.Settings.PinnedWidgets.Add(new WidgetPinRecord { Type = (int)WidgetType.PcStats });
Check(counters.VisibleCounters() == (true, true), "desktop stats keep both counters live");
counters.Settings.PinnedWidgets.Clear();
counters.IsFullscreenGameActive = true;
Check(counters.VisibleCounters().Gpu, "game strip keeps GPU readings live");

var weather = new GlobalAppState { ShownPanel = PanelId.Widgets };
weather.Settings.RestingMode = default;
Check(!weather.IslandWeatherVisible(), "hidden widgets skip automatic weather");
weather.IslandOpen = true;
Check(weather.IslandWeatherVisible(), "weather visible in open widget grid");
weather.Settings.WidgetsTabbedMode = true;
weather.Settings.ActiveWidgetTabIndex = 1;
Check(!weather.IslandWeatherVisible(), "inactive weather tab stays idle");
weather.Settings.ActiveWidgetTabIndex = 2;
Check(weather.IslandWeatherVisible(), "selected weather tab can refresh");
weather.ActivePinnedWidgetId = "focus";
Check(!weather.IslandWeatherVisible(), "pinned focus widget stays local");
weather.ActivePinnedWidgetId = "weather";
Check(weather.IslandWeatherVisible(), "pinned weather can refresh");

var state = new GlobalAppState();
LocalNetworkServers.SkipInteractiveAllowPromptForTest = true;
const string peer = "192.168.1.3";
string Status(string path) => LocalNetworkServers.ProcessDeckOrShelfRequest(state, $"GET {path} HTTP/1.1\r\n\r\n", peer).Status;
state.IsNetworkPrivate = true;
Check(!state.Settings.LaunchAtStartup && !state.Settings.AutoUpdateEnabled, "startup and installation opt-in");
Check(!state.SendToPhoneIncludeClipboard, "clipboard export requires opt-in");
Check(Status("/shelf").StartsWith("403"), "closed shelf");
Check(Status("/download/0").StartsWith("403"), "download without a share");
Check(Status("/ios/api/state").StartsWith("403"), "disabled iOS");
state.Settings.PcDeckEnabled = true;
state.IsNetworkPrivate = false;
Check(Status("/ios/api/state").StartsWith("403"), "public iOS");
Check(Status("/deck/state").StartsWith("403"), "public Android");
state.IsNetworkPrivate = true;
Check(Status("/deck/state").StartsWith("401"), "Android requires authentication");
Check(Status("/deck/pair").StartsWith("405"), "POST-only Android pairing");
foreach (string page in new[] { "/ios", "/ios/monitor" })
{
    string html = Encoding.UTF8.GetString(LocalNetworkServers.ProcessDeckOrShelfRequest(state,
        $"GET {page} HTTP/1.1\r\n\r\n", peer).Body);
    Check(html.Contains("Authorization: 'Bearer '") && !html.Contains("?tok=") && !html.Contains("&tok="), "web credentials in headers " + page);
    if (Environment.GetEnvironmentVariable("OPENPIXEL_JS_CHECK") is string directory)
        File.WriteAllText(Path.Combine(directory, page == "/ios" ? "ios.js" : "monitor.js"),
            html.Split("<script>")[1].Split("</script>")[0]);
}
Check(Status("/ios/api/state").StartsWith("401"), "iOS requires authentication");
Check(Status("/shelf").StartsWith("403"), "Deck cannot open shelf");
string Pair(string code) => LocalNetworkServers.ProcessDeckOrShelfRequest(state,
    $"POST /ios/api/pair HTTP/1.1\r\n\r\npin={code}", peer).Status;
string pin = LocalNetworkServers.GenerateTwoMinutePairingCode(state);
state.PairingCodeExpireMs = -1;
Check(Pair(pin).StartsWith("401"), "expired iOS code");
pin = LocalNetworkServers.GenerateTwoMinutePairingCode(state);
for (int k = 0; k < 5; k++) Pair("000000");
Check(Pair(pin).StartsWith("401"), "iOS pairing lockout");
pin = LocalNetworkServers.GenerateTwoMinutePairingCode(state);
Check(Pair(pin).StartsWith("200") && Pair(pin).StartsWith("401"), "one-time iOS pairing");
string token = state.PairedDeckDevices.Single().AuthToken;
string Ping() => LocalNetworkServers.ProcessDeckOrShelfRequest(state,
    $"POST /ios/api/action HTTP/1.1\r\nAuthorization: Bearer {token}\r\n\r\ncmd=ping", peer).Status;
Check(Ping().StartsWith("200"), "paired iOS");
string shortcut = state.PairedDeckDevices.Single().OtpShortcutKey;
Check(shortcut.Length == 48 && shortcut != token, "independent shortcut credential");
Check(Status("/ios/api/state?shortcut=" + shortcut).StartsWith("401"), "OTP cannot read state");
Check(Status("/ios/api/otp?tok=" + token).StartsWith("401") &&
      Status("/deck/state?token=" + token).StartsWith("401"), "reject URL bearer credentials");
Check(Status("/ios/api/pair?pin=000000").StartsWith("405"), "POST-only iOS pairing");
var device = state.PairedDeckDevices.Single();
var access = state.Settings.DeckDevices[device.DeviceId] = new DeckPermissions { Input = false, Power = false, Apps = false };
string WithToken(string path) => LocalNetworkServers.ProcessDeckOrShelfRequest(state,
    $"GET {path} HTTP/1.1\r\nAuthorization: Bearer {token}\r\n\r\n", peer).Status;
Check(WithToken("/deck/pad").StartsWith("403") && WithToken("/deck/power").StartsWith("403") &&
    WithToken("/ios/api/action?cmd=add_app").StartsWith("403") && Ping().StartsWith("200"), "restricted phone controls");
Check(!LocalNetworkServers.IsRemoteAppTarget(@"\\server\share\target.exe") &&
    !LocalNetworkServers.IsRemoteAppTarget("file:///test.cmd") && !LocalNetworkServers.IsRemoteAppTarget("script.cmd") &&
    LocalNetworkServers.IsRemoteAppTarget("notepad.exe") && LocalNetworkServers.IsRemoteAppTarget("https://example.com/"), "remote launch targets");
state.ClipboardHistory.Add(new ClipboardEntry { Text = "private-fixture" });
var ios = LocalNetworkServers.ProcessDeckOrShelfRequest(state,
    $"GET /ios/api/state HTTP/1.1\r\nAuthorization: Bearer {token}\r\n\r\n", peer);
Check(ios.Status.StartsWith("200") && !Encoding.UTF8.GetString(ios.Body).Contains("private-fixture") &&
    ios.ExtraHeaders.Contains("__Host-deckfile=") && ios.ExtraHeaders.Contains("HttpOnly"), "private iOS state and scoped file cookie");
string cookie = device.DownloadKey;
string ViaCookie(string path) => LocalNetworkServers.ProcessDeckOrShelfRequest(state,
    $"GET {path} HTTP/1.1\r\nCookie: __Host-deckfile={cookie}\r\n\r\n", peer).Status;
Check(cookie.Length == 48 && ViaCookie("/deck/shelf/file?idx=0").StartsWith("404") &&
    ViaCookie("/deck/state").StartsWith("401"), "download cookie scoped to shelf files");
access.Shelf = false;
Check(ViaCookie("/deck/shelf/file?idx=0").StartsWith("403"), "shelf scope enforced");
access.Shelf = true;
device.DownloadUntil = 0;
Check(ViaCookie("/deck/shelf/file?idx=0").StartsWith("401"), "download cookie expiry");
device.DownloadUntil = Environment.TickCount64 + 60000;
state.PairedDeckDevices.Clear();
Check(ViaCookie("/deck/shelf/file?idx=0").StartsWith("401"), "download cookie revoked with pairing");
Check(Status("/ios/api/otp?shortcut=" + shortcut).StartsWith("401"), "revocation includes shortcuts");
Check(Ping().StartsWith("401") && state.PairedDeckDevices.Count == 0, "revocation clears access");
LocalNetworkServers.SetShelfSharing(state, true);
var share = new Uri(LocalNetworkServers.BuildShelfShareUrl(state));
Check(share.Scheme == "https" && Status(share.PathAndQuery).StartsWith("303"), "temporary HTTPS shelf");
Check(Status("/shelf").StartsWith("401"), "share grant required");
string fixture = Path.GetTempFileName();
try
{
    File.WriteAllText(fixture, "sample contents");
    state.ShelfFiles.Add(new ShelfFileItem { FullPath = fixture, DisplayName = "file.txt" });
    using var response = new MemoryStream();
    string request = $"GET /download/0 HTTP/1.1\r\nCookie: __Host-shelf={share.Query.Split('=')[1]}\r\n\r\n";
    var streamed = LocalNetworkServers.ProcessDeckOrShelfRequest(state, request, peer, response);
    string data = Encoding.UTF8.GetString(response.ToArray());
    Check(streamed.Status == "" && data.Contains("Content-Length: 15\r\n") && data.EndsWith("sample contents"), "streamed file contents");
    using (var fs = File.Create(fixture)) fs.SetLength(16 * 1024 * 1024);
    long before = GC.GetAllocatedBytesForCurrentThread();
    streamed = LocalNetworkServers.ProcessDeckOrShelfRequest(state, request, peer, Stream.Null);
    Check(streamed.Status == "" && GC.GetAllocatedBytesForCurrentThread() - before < 512 * 1024, "16 MiB transfer allocates below 512 KiB");
}
finally { File.Delete(fixture); }
LocalNetworkServers.SetShelfSharing(state, false);
Check(Status(share.PathAndQuery).StartsWith("403"), "closed share token invalidated");
byte[] secret = "sensitive clipboard fixture"u8.ToArray();
byte[] encrypted = PrivateFiles.Protect(secret, "pins");
Check(encrypted.AsSpan().IndexOf(secret) < 0 && PrivateFiles.Unprotect(encrypted, "pins").SequenceEqual(secret), "DPAPI round trip");
try { PrivateFiles.Unprotect(encrypted, "devices"); Check(false, "DPAPI purpose isolation"); }
catch (System.Security.Cryptography.CryptographicException) { Check(true, "DPAPI purpose isolation"); }
Check(!state.Settings.MonitorCodingSessions && !state.Settings.ShowPromptPreviews &&
      !state.Settings.AllowUsageBalanceQueries, "private AI defaults");
using (var key = System.Security.Cryptography.RSA.Create(2048))
{
    var signature = key.SignData("v1.0.0\nbundle.zip\nABC"u8.ToArray(), System.Security.Cryptography.HashAlgorithmName.SHA256,
        System.Security.Cryptography.RSASignaturePadding.Pkcs1);
    Check(AutoUpdater.VerifyRelease(key, "v1.0.0", "bundle.zip", "ABC", signature), "publisher signature");
    Check(!AutoUpdater.VerifyRelease(key, "v1.0.1", "bundle.zip", "ABC", signature) &&
          !AutoUpdater.VerifyRelease(key, "v1.0.0", "bundle.zip", "DEF", signature), "reject changed tags and payloads");
}
Check(!WindowsSystemHooks.TranscriptDue, "dormant transcript monitoring");
using (var face = OpenPixel.Rendering.UiFonts.Get(10, false, mono: true))
    Check(face.Name == "Geist Mono", "embedded monospaced labels resolve to Geist Mono");

// Compare both passes to a direct reference, including replicated border pixels.
foreach (int radius in new[] { 1, 3, 9 })
{
    const int width = 7, height = 4;
    using var bitmap = new SkiaSharp.SKBitmap(width, height, SkiaSharp.SKColorType.Bgra8888, SkiaSharp.SKAlphaType.Premul);
    var expected = new byte[width * height * 4];
    new Random(123).NextBytes(expected);
    expected.CopyTo(bitmap.GetPixelSpan());
    foreach (bool horizontal in new[] { true, false })
    {
        var source = (byte[])expected.Clone();
        for (int i = 0; i < source.Length; ++i)
        {
            int sum = 0;
            for (int j = -radius; j <= radius; ++j)
            {
                int x = Math.Clamp(i / 4 % width + (horizontal ? j : 0), 0, width - 1);
                int y = Math.Clamp(i / 4 / width + (horizontal ? 0 : j), 0, height - 1);
                sum += source[4 * (y * width + x) + i % 4];
            }
            expected[i] = (byte)(sum / (2 * radius + 1));
        }
    }
    OpenPixel.Rendering.SkiaLiquidGlass.BoxBlur(bitmap, radius);
    Check(bitmap.GetPixelSpan().SequenceEqual(expected), $"glass pixels match reference at radius {radius}");
}
var crop = OpenPixel.Rendering.SkiaLiquidGlass.CaptureArea(
    new Rectangle(-1920, -30, 1920, 1080), new Rectangle(-420, 0, 600, 400));
Check(crop == new Rectangle(-452, -30, 452, 462), "glass capture on a negative-coordinate monitor");
Check(OpenPixel.Rendering.SkiaLiquidGlass.CaptureArea(new Rectangle(0,0,3840,2160),
    new Rectangle(1500,0,600,400)) == new Rectangle(1468,0,664,432), "bounded 4K glass crop");
string folder = Directory.CreateTempSubdirectory("usage-test").FullName;
string log = Path.Combine(folder, "test.jsonl");
try
{
    string row = "{\"type\":\"assistant\",\"message\":{\"model\":\"test\",\"usage\":{\"input_tokens\":12,\"output_tokens\":9}}}\n";
    File.WriteAllText(log, row);
    foreach (int count in new[] { 1, 1, 2 })
    {
        if (count == 2) File.AppendAllText(log, row);
        var snapshot = new AiUsageSnapshot();
        await AiUsageService.ScanFolderAsync(folder, DateTimeOffset.MinValue, DateTimeOffset.Now, false, snapshot, new());
        Check(snapshot.AllTimeInput == count * 12 && snapshot.AllTimeOutput == count * 9, $"usage total across {count} rows");
    }
}
finally { File.Delete(log); Directory.Delete(folder); }
foreach (string header in new[] { "Transfer-Encoding: chunked", "Content-Length: 9999999", "Content-Length: 0\r\nContent-Length: 0", "Content-Length: 10" })
{
    using var stream = new MemoryStream(Encoding.ASCII.GetBytes($"POST / HTTP/1.1\r\n{header}\r\n\r\n"));
    Check(LocalNetworkServers.ReadHttpRequestFromStream(stream) == "", "reject invalid request framing");
}
return failures + DeckProtocol.Run();

using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Threading;
using OpenPixel.Core;
using OpenPixel.Rendering;
using OpenPixel.Services;

internal static class DeckProtocol
{
    private static int _passed;
    private static int _failed;

    private static void Check(string name, bool cond)
    {
        if (cond) { Console.WriteLine($"[PASS] {name}"); _passed++; }
        else      { Console.WriteLine($"[FAIL] {name}"); _failed++; }
    }

    internal static int Run()
    {
        string sandbox = Directory.CreateTempSubdirectory("deck-protocol-").FullName;
        ConfigManager.TestDataDirectory = sandbox;
        string pairedPath = Path.Combine(sandbox, "paired_deck_devices.json");
        try
        {
            var state = new GlobalAppState();
            ConfigManager.InitializeDefaults(state);
            state.Settings.PcDeckTlsPort = 47895;
            state.Settings.PcDeckPort = 47894;
            state.Settings.LoopbackApiEnabled = false;
            LocalNetworkServers.SkipInteractiveAllowPromptForTest = false;

            string path = Path.Combine(ConfigManager.GetClipboardImagesDirectory(), "clip_1234.png");
            using (var bitmap = new Bitmap(1024, 512)) bitmap.Save(path, System.Drawing.Imaging.ImageFormat.Png);
            byte[] original = File.ReadAllBytes(path);
            PrivateFiles.ProtectLegacyImages();
            Check("Legacy image migration preserves original PNG",
                !File.ReadAllBytes(path).SequenceEqual(original) && original.SequenceEqual(PrivateFiles.ReadImage(path)));
            var entry = new ClipboardEntry { Category = ClipboardCategory.Images, ImagePath = path };
            var preview = OpenPixel.UI.IslandTabsRenderer.ClipboardPreview(0, entry);
            Check("Redraw reuses bounded clipboard preview", preview.Image.Width == 640 &&
                ReferenceEquals(preview.Image, OpenPixel.UI.IslandTabsRenderer.ClipboardPreview(0, entry).Image));
            OpenPixel.UI.IslandTabsRenderer.ClipboardPreview(0, null);
            PrivateFiles.RemoveUnusedImage(state, entry);
            Check("Discarded image removed", !File.Exists(path));
            File.WriteAllText(ConfigManager.GetClipboardPinsPath(), "[{\"Text\":\"private pin\",\"IsPinned\":true}]");
            Check("Legacy clipboard pins protected on load", ConfigManager.LoadClipboardPins(state) &&
                  !File.ReadAllText(ConfigManager.GetClipboardPinsPath()).Contains("private pin"));
            state.ClipboardHistory.Clear();
            Check("Protected clipboard pins reload", ConfigManager.LoadClipboardPins(state) &&
                  state.ClipboardHistory.Single().Text == "private pin");

            // 1. Live Windows NetworkListManager profile check
            bool nlmExpectedPrivate = false;
            try
            {
                Type nlmType = Type.GetTypeFromCLSID(new Guid("DCB00C01-570F-4A9B-8D69-199FDBA5723B"));
                dynamic nlm = Activator.CreateInstance(nlmType);
                bool hasPriv = false, hasPub = false;
                foreach (dynamic net in nlm.GetNetworks(1))
                {
                    int cat = Convert.ToInt32(net.GetCategory());
                    if (cat == 0) hasPub = true;
                    else if (cat == 1 || cat == 2) hasPriv = true;
                }
                nlmExpectedPrivate = hasPriv && !hasPub;
            }
            catch { nlmExpectedPrivate = false; }

            bool detected = LocalNetworkServers.DetectPrivateNetworkAndLocalIp(state);
            Check($"DetectPrivateNetworkAndLocalIp matches live Windows NLM profile ({nlmExpectedPrivate})", detected == (nlmExpectedPrivate && state.LocalPrivateIp != "127.0.0.1"));

            // Force Private for local protocol/socket tests
            state.IsNetworkPrivate = false;
            state.Settings.PcDeckEnabled = true;
            var (pubSt, _, _, _) = LocalNetworkServers.ProcessDeckOrShelfRequest(state, "GET /deck/state HTTP/1.1\r\n\r\n", "127.0.0.1");
            Check("Public network blocks /deck/state with 403 Forbidden", pubSt.StartsWith("403"));

            state.IsNetworkPrivate = true;
            state.Settings.PcDeckEnabled = true;

            // 2. Pairing QR URI & length check
            var cert = LocalNetworkServers.EnsurePcTlsCertificate(state);
            string code = LocalNetworkServers.GenerateTwoMinutePairingCode(state);
            string qrUri = LocalNetworkServers.BuildDeckPairingQrPayload(state);
            var qrMat = QrCodeEncoder.Encode(qrUri);
            Check("BuildDeckPairingQrPayload uses openpixel-deck:// and encodes <= Version 10",
                qrUri.StartsWith("openpixel-deck://pair?") && Encoding.UTF8.GetByteCount(qrUri) <= 213 && qrMat.Version <= 10);

            // 3. UDP Discovery JSON contract
            bool udpBuilt = LocalNetworkServers.TryBuildUdpDiscoveryReply(state, "OPENPIXEL_DECK_DISCOVER", out string udpJson);
            using var udpDoc = JsonDocument.Parse(udpJson);
            var root = udpDoc.RootElement;
            Check("TryBuildUdpDiscoveryReply uses exact keys certFingerprint & pcName (not cert/pc)",
                udpBuilt
                && root.TryGetProperty("ip", out _)
                && root.TryGetProperty("tlsPort", out _)
                && root.TryGetProperty("certFingerprint", out _)
                && root.TryGetProperty("mac", out _)
                && root.TryGetProperty("pcName", out _)
                && !root.TryGetProperty("cert", out _)
                && !root.TryGetProperty("pc", out _));

            // 4. Auth bypass removal & empty token rejection
            var (uiSt, _, _, _) = LocalNetworkServers.ProcessDeckOrShelfRequest(state, "GET /deck/ui HTTP/1.1\r\n\r\n", "127.0.0.1");
            var (emptyTokSt, _, _, _) = LocalNetworkServers.ProcessDeckOrShelfRequest(state, "GET /deck/state?token= HTTP/1.1\r\n\r\n", "127.0.0.1");
            Check("/deck/ui auth bypass removed & empty token rejected with 401", uiSt.StartsWith("401") && emptyTokSt.StartsWith("401"));

            // 5. ApprovalHandlerForTest Deny vs Allow & 5-attempt lockout
            LocalNetworkServers.ApprovalHandlerForTest = (_, _, _, _) => false;
            var (denySt, _, _, _) = LocalNetworkServers.ProcessDeckOrShelfRequest(
                state, $"POST /deck/pair?code={code}&device=Pixel9&model=Pixel+9&os=Android+15 HTTP/1.1\r\n\r\n", "127.0.0.1");
            Check("ApprovalHandlerForTest Deny returns 403 and adds 0 paired devices",
                denySt.StartsWith("403") && state.PairedDeckDevices.Count == 0);

            code = LocalNetworkServers.GenerateTwoMinutePairingCode(state);
            // 5 bad codes invalidate ActivePairingCode
            for (int i = 0; i < 5; i++)
            {
                LocalNetworkServers.ProcessDeckOrShelfRequest(state, "POST /deck/pair?code=000000 HTTP/1.1\r\n\r\n", "127.0.0.1");
            }
            var (afterLockSt, _, _, _) = LocalNetworkServers.ProcessDeckOrShelfRequest(
                state, $"POST /deck/pair?code={code} HTTP/1.1\r\n\r\n", "127.0.0.1");
            Check("5 consecutive bad pairing codes invalidate ActivePairingCode",
                afterLockSt.StartsWith("401") && string.IsNullOrEmpty(state.ActivePairingCode));

            // Allow flow
            code = LocalNetworkServers.GenerateTwoMinutePairingCode(state);
            LocalNetworkServers.ApprovalHandlerForTest = (dev, mod, os, ip) => dev == "Pixel9";
            var (allowSt, _, allowBody, _) = LocalNetworkServers.ProcessDeckOrShelfRequest(
                state, $"POST /deck/pair?code={code}&device=Pixel9&model=Pixel+9&os=Android+15 HTTP/1.1\r\n\r\n", "127.0.0.1");
            using var pairDoc = JsonDocument.Parse(allowBody);
            string token = pairDoc.RootElement.GetProperty("token").GetString();
            Check("ApprovalHandlerForTest Allow returns 200 with token & persists paired_deck_devices.json",
                allowSt.StartsWith("200") && !string.IsNullOrEmpty(token) && File.Exists(pairedPath) &&
                !File.ReadAllText(pairedPath).Contains(token));

            // Persistence reload test
            state.PairedDeckDevices.Clear();
            LocalNetworkServers.LoadPairedDevices(state);
            Check("LoadPairedDevices restores paired device across restart",
                state.PairedDeckDevices.Count == 1 && state.PairedDeckDevices[0].AuthToken == token);

            // Bearer header auth + /deck/devices
            var (devSt, _, devBody, _) = LocalNetworkServers.ProcessDeckOrShelfRequest(
                state, $"GET /deck/devices HTTP/1.1\r\nAuthorization: Bearer {token}\r\n\r\n", "127.0.0.1");
            string devStr = Encoding.UTF8.GetString(devBody);
            Check("/deck/devices returns metadata without AuthToken using Bearer auth",
                devSt.StartsWith("200") && devStr.Contains("Pixel9") && !devStr.Contains(token));

            // Commands: Pad, Media, Apps, Mode, Power
            var (padSt, _, _, _) = LocalNetworkServers.ProcessDeckOrShelfRequest(
                state, $"POST /deck/pad?a=noop HTTP/1.1\r\nAuthorization: Bearer {token}\r\n\r\n", "127.0.0.1");
            state.Media.DurationSec = 100.0;
            var (seekSt, _, _, _) = LocalNetworkServers.ProcessDeckOrShelfRequest(
                state, $"POST /deck/media?a=seek&v=42 HTTP/1.1\r\nAuthorization: Bearer {token}\r\n\r\n", "127.0.0.1");
            var (appBadSt, _, _, _) = LocalNetworkServers.ProcessDeckOrShelfRequest(
                state, $"POST /deck/app?a=add&path= HTTP/1.1\r\nAuthorization: Bearer {token}\r\n\r\n", "127.0.0.1");
            for (int i = 0; i < 6; i++)
            {
                state.LauncherSlots[i].TargetPath = $"app{i}.exe";
                state.LauncherSlots[i].Label = $"App {i}";
            }
            var (appFullSt, _, _, _) = LocalNetworkServers.ProcessDeckOrShelfRequest(
                state, $"POST /deck/app?a=add&path=extra.exe HTTP/1.1\r\nAuthorization: Bearer {token}\r\n\r\n", "127.0.0.1");

            string capturedPower = "";
            LocalNetworkServers.PowerActionHandlerForTest = act => { capturedPower = act; return true; };
            var (pwrSt, _, _, _) = LocalNetworkServers.ProcessDeckOrShelfRequest(
                state, $"POST /deck/power?a=abort HTTP/1.1\r\nAuthorization: Bearer {token}\r\n\r\n", "127.0.0.1");
            Check("Pad/Media/Apps(400+409)/Power(abort) endpoints behave cleanly",
                padSt.StartsWith("200")
                && seekSt.StartsWith("200") && Math.Abs(state.Media.PositionSec - 42.0) < 0.1
                && appBadSt.StartsWith("400") && appFullSt.StartsWith("409")
                && pwrSt.StartsWith("200") && capturedPower == "abort");

            // Unpair + immediate 401
            var (unpairSt, _, _, _) = LocalNetworkServers.ProcessDeckOrShelfRequest(
                state, $"POST /deck/unpair HTTP/1.1\r\nAuthorization: Bearer {token}\r\n\r\n", "127.0.0.1");
            var (afterRevokeSt, _, _, _) = LocalNetworkServers.ProcessDeckOrShelfRequest(
                state, $"GET /deck/state HTTP/1.1\r\nAuthorization: Bearer {token}\r\n\r\n", "127.0.0.1");
            Check("/deck/unpair revokes token and immediately returns 401 on subsequent call",
                unpairSt.StartsWith("200") && afterRevokeSt.StartsWith("401"));

            // Exercise the production request reader and dispatcher over TLS on loopback only.
            using var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            var server = Task.Run(() =>
            {
                using var peer = listener.AcceptTcpClient();
                peer.ReceiveTimeout = peer.SendTimeout = 5000;
                using var channel = new SslStream(peer.GetStream());
                try { channel.AuthenticateAsServer(cert); }
                catch (Exception ex) { Console.Error.WriteLine(ex); throw; }
                string raw = LocalNetworkServers.ReadHttpRequestFromStream(channel);
                var reply = LocalNetworkServers.ProcessDeckOrShelfRequest(state, raw, "127.0.0.1", channel);
                LocalNetworkServers.WriteHttpResponse(channel, reply.Status, reply.ContentType, reply.Body, reply.ExtraHeaders);
            });
            string observedServerFp = "";
            using (var tcp = new TcpClient("127.0.0.1", ((IPEndPoint)listener.LocalEndpoint).Port) { ReceiveTimeout = 5000, SendTimeout = 5000 })
            using (var ssl = new SslStream(tcp.GetStream(), false, (_, srvCert, _, _) =>
            {
                if (srvCert != null)
                {
                    observedServerFp = Convert.ToHexString(SHA256.HashData(srvCert.GetRawCertData())).ToLowerInvariant();
                }
                return observedServerFp == state.PcCertFingerprint;
            }))
            {
                ssl.AuthenticateAsClient("127.0.0.1");
                byte[] reqBytes = Encoding.UTF8.GetBytes("GET /deck/probe HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
                ssl.Write(reqBytes);
                ssl.Flush();
                using var respMs = new MemoryStream();
                byte[] rBuf = new byte[4096];
                int n;
                while ((n = ssl.Read(rBuf, 0, rBuf.Length)) > 0)
                {
                    respMs.Write(rBuf, 0, n);
                }
                string respText = Encoding.UTF8.GetString(respMs.ToArray());
                bool tlsOk = observedServerFp == state.PcCertFingerprint && respText.Contains("200 OK") && respText.Contains(state.PcCertFingerprint);
                if (!tlsOk) Console.WriteLine($"  [DBG] obsFp={observedServerFp} expected={state.PcCertFingerprint} resp={respText}");
                Check("Loopback SslStream authenticates with matching SHA-256 cert fingerprint", tlsOk);
            }

            server.GetAwaiter().GetResult();
            using var udp = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
            udp.Client.ReceiveTimeout = 3000;
            using var sender = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
            sender.Client.ReceiveTimeout = 3000;
            byte[] disc = "OPENPIXEL_DECK_DISCOVER"u8.ToArray();
            sender.Send(disc, disc.Length, (IPEndPoint)udp.Client.LocalEndPoint);
            IPEndPoint remote = new(IPAddress.Loopback, 0);
            string discovery = Encoding.UTF8.GetString(udp.Receive(ref remote));
            bool valid = LocalNetworkServers.TryBuildUdpDiscoveryReply(state, discovery, out var reply);
            udp.Send(Encoding.UTF8.GetBytes(reply), remote);
            Check("Loopback UDP discovery includes the TLS identity", valid &&
                Encoding.UTF8.GetString(sender.Receive(ref remote)).Contains(state.PcCertFingerprint));
        }
        finally
        {
            LocalNetworkServers.ApprovalHandlerForTest = null;
            LocalNetworkServers.PowerActionHandlerForTest = null;
            ConfigManager.TestDataDirectory = null;
            Directory.Delete(sandbox, recursive: true);
        }

        Console.WriteLine($"PC DECK HARNESS SUMMARY: {_passed} passed, {_failed} failed");
        return _failed == 0 ? 0 : 1;
    }
}

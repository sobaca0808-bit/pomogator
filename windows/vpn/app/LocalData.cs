using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text.Json;

namespace Pomogator.Vpn;

internal static class LocalData
{
    private static readonly string Root = Path.Combine(Environment.GetFolderPath(
        Environment.SpecialFolder.LocalApplicationData), "PomogatorVpn");
    internal static string Profiles => Path.Combine(Root, "profiles.dpapi");
    internal static string Recovery => Path.Combine(Root, "proxy-recovery.dpapi");
    internal static string TunRecovery => Path.Combine(Root, "tun-recovery.dpapi");

    internal static FileStream Lock()
    {
        Directory.CreateDirectory(Root);
        return new FileStream(Path.Combine(Root, "instance.lock"), FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
    }

    internal static T? Read<T>(string path)
    {
        if (!File.Exists(path)) return default;
        var json = ProtectedData.Unprotect(File.ReadAllBytes(path), null, DataProtectionScope.CurrentUser);
        try { return JsonSerializer.Deserialize<T>(json); }
        finally { CryptographicOperations.ZeroMemory(json); }
    }

    internal static void Save<T>(string path, T value)
    {
        var temp = path + ".new";
        try
        {
            var json = JsonSerializer.SerializeToUtf8Bytes(value);
            try
            {
                var encrypted = ProtectedData.Protect(json, null, DataProtectionScope.CurrentUser);
                using var file = new FileStream(temp, FileMode.Create, FileAccess.Write, FileShare.None);
                file.Write(encrypted);
                file.Flush(flushToDisk: true);
            }
            finally { CryptographicOperations.ZeroMemory(json); }
            File.Move(temp, path, overwrite: true);
        }
        finally { if (File.Exists(temp)) File.Delete(temp); }
    }
}

internal sealed class SystemProxy
{
    private ProxyRecovery? active;
    internal bool Active => active != null;
    internal bool HasRecovery => File.Exists(LocalData.Recovery);

    internal void Enable(int port, Action<string> log)
    {
        if (active != null || HasRecovery)
            throw new VpnError("Сначала обработайте сохранённую запись восстановления прокси.");
        var connection = RasProxyScope.Active();
        var lan = new WinInet();
        var priorLan = lan.Read();
        if (priorLan.InUse || WinInet.ReadEffective().InUse)
            throw new VpnError("Обнаружен действующий прокси или PAC текущего пользователя. Чужие настройки сохранены.");
        log("WinINet · " + (connection == null ? "LAN" : "PPPoE / RAS") +
            (TunWindows.Administrator() ? " · повышенные права" : " · права пользователя"));
        var settings = new WinInet(connection);
        void Snapshot(string stage)
        {
            var ras = settings.Read();
            var effective = WinInet.ReadEffective();
            var local = lan.Read();
            string Status(ProxyState state) => $"флаги {state.Flags}, наш адрес {state.Server == "127.0.0.1:" + port}, PAC {state.Pac.Length > 0}";
            log($"Прокси {stage} · LAN {Status(local)} · RAS {Status(ras)} · Windows {Status(effective)}");
        }
        Snapshot("до записи");
        var recovery = ProxyControl.Prepare(settings, port) with { Connection = connection };
        if (connection != null)
        {
            var local = ProxyControl.Prepare(lan, port);
            if (local.Before != priorLan) throw new VpnError("Изменились параметры LAN.");
            recovery = recovery with { Lan = local };
        }
        LocalData.Save(LocalData.Recovery, recovery);
        active = recovery;
        if (connection == null)
        {
            if (RasProxyScope.Active() != null || !ProxyControl.TryApply(lan, recovery, WinInet.Refresh, log))
                throw new VpnError("Подключение изменилось или Windows не применила прокси.");
        }
        else
        {
            bool bound = ProxyControl.ApplyPair(lan, settings, recovery, WinInet.Refresh, log,
                () => RasProxyScope.Active() == connection);
            Snapshot("после WinINet W");
            if (!bound)
            {
                if (RasProxyScope.Active() != connection || settings.Read() != recovery.Before ||
                    lan.Read() != recovery.Lan!.Applied)
                    throw new VpnError("Изменились параметры PPPoE, резервная запись отменена.");
                if (!WinInet.ReadEffective().InUse)
                {
                    log("RAS не изменился. Проверка записи WinINet A с обратимой кодировкой имени.");
                    recovery = recovery with { Legacy = true };
                    LocalData.Save(LocalData.Recovery, recovery);
                    active = recovery;
                    settings.WriteLegacy(recovery.Applied);
                    Snapshot("после WinINet A");
                }
                var readback = settings.Read();
                if (readback == recovery.Before)
                {
                    active = recovery with { ActiveRas = connection };
                    LocalData.Save(LocalData.Recovery, active);
                }
                else if (readback != recovery.Applied) throw new VpnError("RAS вернул посторонние параметры.");
            }
        }
        WinInet.Refresh();
        Snapshot("после уведомления");
    }

    internal static bool AnyInUse()
    {
        if (new WinInet().Read().InUse) return true;
        var connection = RasProxyScope.Active();
        return connection != null && new WinInet(connection).Read().InUse;
    }

    internal bool ScopeChanged => active != null &&
        !string.Equals(active.ActiveRas ?? active.Connection, RasProxyScope.Active(), StringComparison.OrdinalIgnoreCase);

    internal static HttpClient Client(int port)
    {
        // Read the active LAN/RAS settings afresh. Environment variables and cached .NET
        // discovery cannot change the selected endpoint, and a bypass cannot dial directly.
        _ = ProxyControl.VerifiedWindowsProxy(WinInet.ReadEffective(), port);
#pragma warning disable SYSLIB0014
        var windows = WebRequest.GetSystemWebProxy();
#pragma warning restore SYSLIB0014
        var handler = new SocketsHttpHandler { Proxy = windows, UseProxy = true, AllowAutoRedirect = false,
            UseCookies = false, ConnectCallback = async (context, token) =>
        {
            if (context.DnsEndPoint.Port != port || context.DnsEndPoint.Host != "127.0.0.1")
                throw new HttpRequestException("Windows did not select the verified loopback proxy.");
            var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            try
            {
                await socket.ConnectAsync(IPAddress.Loopback, port, token);
                return new NetworkStream(socket, ownsSocket: true);
            }
            catch { socket.Dispose(); throw; }
        } };
        return new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(6) };
    }

    internal static async Task VerifyAsync(int port, CancellationToken token)
    {
        bool configurationConfirmed = false;
        for (var attempt = 0; attempt < 3; attempt++)
        {
            token.ThrowIfCancellationRequested();
            try
            {
                using var system = Client(port);
                configurationConfirmed = true;
                if (await InternetHealth.ProbeAsync(system, token) != null) return;
            }
            catch (VpnError) when (!configurationConfirmed && attempt < 2) { WinInet.Refresh(); }
            if (attempt < 2) await Task.Delay(650, token);
        }
        throw new VpnError("Адрес системного прокси подтверждён, но контрольный HTTPS через него недоступен.", Check.Https);
    }

    internal bool ReleaseIfChanged()
    {
        if (active == null) return false;
        var expected = active.Lan != null && active.ActiveRas != null ? active.Before : active.Applied;
        if (new WinInet(active.Connection).Read() == expected &&
            (active.Lan == null || new WinInet().Read() == active.Lan.Applied)) return false;
        // The companion scope can still belong to us. Restore it while preserving foreign settings.
        Restore();
        return true;
    }

    internal RestoreResult Restore(bool fromDisk = false)
    {
        var record = active ?? (fromDisk ? LocalData.Read<ProxyRecovery>(LocalData.Recovery) : null);
        if (record == null) return RestoreResult.AlreadyRestored;
        var primary = new WinInet(record.Connection);
        RestoreResult result;
        try
        {
            if (record.Legacy && primary.Read() == record.Applied)
                primary.WriteLegacy(record.Before);
        }
        finally { result = ProxyControl.RestorePair(primary, new WinInet(), record); }
        File.Delete(LocalData.Recovery);
        active = null;
        return result;
    }
}

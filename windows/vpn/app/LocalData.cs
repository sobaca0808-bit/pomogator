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

    // Keep the existing crash-recovery mechanism armed while the owner uses Internet Properties.
    internal ProxyRecovery BeginNativeComparison(int port, int ownerPid, Action<string> log)
    {
        RequireListener(port, ownerPid);
        if(active!=null || HasRecovery || AnyInUse() || WinInet.ReadEffective().InUse)
            throw new VpnError("Занят системный прокси или ожидается восстановление.");
        var name=RasProxyScope.Active() ?? throw new VpnError("Нет активного PPPoE.");
        var ras=new WinInet(name);
        var plan=ProxyControl.Prepare(ras,port) with {Connection=name, SessionId=Guid.NewGuid()};
        if(plan.Before.Flags!=ProxyState.Direct || plan.Before.Bypass.Length!=0 || plan.Before.Server==plan.Applied.Server)
            throw new VpnError("Опыт требует отключённого прокси RAS без исключений и автонастройки.");
        var lan=new WinInet().Read();
        var staged=plan.Before with {Server=plan.Applied.Server};
        var pending=plan with {PendingAddress=staged};
        LocalData.Save(LocalData.Recovery,pending);
        active=pending;
        if(ScopeChanged || ras.Read()!=plan.Before)throw new VpnError("Параметры RAS изменились.");
        var observed=ras.WriteField(staged,true,log);
        log($"Сравнение PPPoE · WinINet принял отдельный адрес {observed==staged}");
        if(observed==staged)ras.WriteField(plan.Before,true,log);
        if(ScopeChanged || ras.Read()!=plan.Before || new WinInet().Read()!=lan)
            throw new VpnError("Не подтверждён исходный профиль перед открытием окна Windows.");
        LocalData.Save(LocalData.Recovery,plan);
        active=plan;
        return plan;
    }

    private static void RequireListener(int port, int ownerPid)
    {
        if (ownerPid <= 0 || !WindowsLifetime.OwnsLoopback(port, ownerPid))
            throw new VpnError("Локальный вход процесса Xray не подтверждён. Системный прокси не включён.", Check.Proxy);
    }

    internal void Enable(int port, int ownerPid, Action<string> log)
    {
        RequireListener(port, ownerPid);
        if (active != null || HasRecovery)
            throw new VpnError("Сначала обработайте сохранённую запись восстановления прокси.");
        var connection = RasProxyScope.Active();
        var lan = new WinInet();
        var priorLan = lan.Read();
        if (priorLan.InUse || WinInet.ReadEffective().InUse)
            throw new VpnError("Обнаружен действующий прокси или PAC текущего пользователя. Чужие настройки сохранены.");
        log("WinINet · " + (connection == null ? "LAN" : "PPPoE / RAS") +
            (TunWindows.Administrator() ? " · повышенные права" : " · права пользователя"));
        using var owner = System.Security.Principal.WindowsIdentity.GetCurrent();
        bool SameScope()
        {
            using var user=System.Security.Principal.WindowsIdentity.GetCurrent();
            return user.User!=null && user.User.Equals(owner.User) && RasProxyScope.Active()==connection && WindowsLifetime.OwnsLoopback(port,ownerPid);
        }
        var settings = new WinInet(connection);
        void Snapshot(string stage)
        {
            if(!SameScope()) throw new VpnError("Сменился пользователь или точное имя RAS.");
            if(connection!=null && stage=="до записи")
            {
                using var policy=Microsoft.Win32.Registry.LocalMachine.OpenSubKey(@"Software\Policies\Microsoft\Windows\CurrentVersion\Internet Settings");
                using var profile=Microsoft.Win32.Registry.CurrentUser.OpenSubKey(Connections);
                log($"RAS · политика общего прокси {policy?.GetValue("ProxySettingsPerUser") is 0}, запись профиля HKCU существует {profile?.GetValue(connection) is byte[]}");
            }
            var ras = settings.Read();
            var effective = WinInet.ReadEffective();
            var local = lan.Read();
            string Status(ProxyState state) => $"флаги {state.Flags}, наш адрес {state.Server == "127.0.0.1:" + port}, PAC {state.Pac.Length > 0}";
            log($"Прокси {stage} · LAN {Status(local)} · RAS {Status(ras)} · Windows {Status(effective)}");
        }
        Snapshot("до записи");
        var recovery = ProxyControl.Prepare(settings, port) with { Connection = connection, SessionId = Guid.NewGuid() };
        if (connection != null)
        {
            var local = ProxyControl.Prepare(lan, port) with { SessionId = recovery.SessionId };
            if (local.Before != priorLan) throw new VpnError("Изменились параметры LAN.");
            recovery = recovery with { Lan = local };
        }
        ProxyControl.ValidateRecovery(recovery);
        RequireListener(port, ownerPid);
        LocalData.Save(LocalData.Recovery, recovery);
        active = recovery;
        log("Прокси · создана запись собственной транзакции до изменения настроек.");
        if (connection == null)
        {
            if (!SameScope() || !ProxyControl.TryApply(lan, recovery, WinInet.Refresh, log))
                throw new VpnError("Подключение изменилось или Windows не применила прокси.");
        }
        else
        {
            if (recovery.Before.Flags==ProxyState.Direct && recovery.Before.Pac.Length==0 &&
                recovery.Before.Server.Length>0 && recovery.Before.Server!=recovery.Applied.Server)
            {
                // Both transitions are recoverable even if the app stops between writes.
                var staged=recovery.Before with { Server=recovery.Applied.Server };
                recovery=recovery with { PendingAddress=staged };
                LocalData.Save(LocalData.Recovery,recovery);
                active=recovery;
                bool Safe(ProxyState ras) => SameScope() && settings.Read()==ras && lan.Read()==priorLan;
                if(!Safe(recovery.Before)) throw new VpnError("RAS изменился перед записью адреса.");
                var intermediate=settings.WriteField(staged,true,log);
                if(intermediate==staged)
                {
                    if(!Safe(staged)) throw new VpnError("Параметры изменились до включения прокси.");
                    if(settings.WriteField(recovery.Applied,false,log)!=recovery.Applied)
                        throw new VpnError("RAS принял адрес, но не подтвердил включение прокси.");
                    if(!SameScope() || lan.Read()!=priorLan) throw new VpnError("LAN изменилась во время настройки RAS.");
                    RequireListener(port, ownerPid);
                    ProxyControl.Apply(lan,recovery.Lan!);
                    Snapshot("раздельная запись RAS и LAN");
                    return;
                }
                if(!Safe(recovery.Before)) throw new VpnError("Получены посторонние настройки RAS. Запись остановлена.");
                log("RAS · отдельная запись адреса не сохранилась, флаг включения не менялся.");
            }
            bool bound = ProxyControl.ApplyPair(lan, settings, recovery, WinInet.Refresh, log,
                SameScope);
            Snapshot("после WinINet W");
            if (!bound)
            {
                if (!SameScope() || settings.Read() != recovery.Before ||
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
                RequireListener(port, ownerPid);
                if (readback == recovery.Before && ApplyDirect(recovery,log)) Snapshot("после записи профиля");
                else if (readback == recovery.Before)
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

    internal static async Task CheckIndependent(int port, int pid, Action<string> log, CancellationToken token)
    {
        if (!WindowsLifetime.OwnsLoopback(port,pid)) throw new VpnError("Вход Xray не подтверждён.");
        var exe=Path.Combine(AppContext.BaseDirectory,"WindowsProbe.exe");
        var start=new System.Diagnostics.ProcessStartInfo(exe) {
            UseShellExecute=false, CreateNoWindow=true, RedirectStandardInput=true
        };
        start.ArgumentList.Add(port.ToString(System.Globalization.CultureInfo.InvariantCulture));
        using var app=System.Diagnostics.Process.Start(start) ?? throw new VpnError("Не запущена внешняя проверка.");
        using var limit=CancellationTokenSource.CreateLinkedTokenSource(token);
        limit.CancelAfter(TimeSpan.FromSeconds(18));
        try
        {
            using var user=System.Security.Principal.WindowsIdentity.GetCurrent();
            app.StandardInput.WriteLine(user.User?.Value);
            app.StandardInput.Close();
            await app.WaitForExitAsync(limit.Token);
            var outcome=app.ExitCode switch {
                0=>"HTTPS 200, получены данные через выбранный Windows адрес",
                2=>"другой контекст пользователя",
                3=>"Windows не выбрала наш прокси. Прямой запрос запрещён",
                _=>"ответ HTTPS не подтверждён"
            };
            log("WindowsProbe · "+outcome);
            if(app.ExitCode!=0 || !WindowsLifetime.OwnsLoopback(port,pid))
                throw new VpnError("Внешняя проверка системного прокси не пройдена. "+outcome);
        }
        finally { if (!app.HasExited) app.Kill(); }
    }

    internal static HttpClient Client(int port)
    {
        // Read the active LAN/RAS settings afresh. Environment variables and cached .NET
        // discovery cannot change the selected endpoint, and a bypass cannot dial directly.
        var windows = WinInet.SessionProxy(port);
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

    // Existing direct-only RAS record. Never create an entry, import LAN data,
    // modify a PAC, or guess an unknown binary layout.
    private const string Connections = @"Software\Microsoft\Windows\CurrentVersion\Internet Settings\Connections";
    internal static byte[]? PatchDirect(byte[] data, string address, ProxyState? before = null)
    {
        if (data.Length is < 24 or > 65536 || BitConverter.ToInt32(data,0) != 70 ||
            BitConverter.ToInt32(data,8) != 1 ||
            !IPEndPoint.TryParse(address, out var peer) || peer.Port == 0 ||
            !peer.Address.Equals(IPAddress.Loopback) || address != peer.ToString()) return null;

        // A disabled manual server and bypass list can remain in DIRECT mode.
        // Consume each counted string separately. Preserve the bypass and suffix verbatim.
        int offset = 12;
        string? ReadField()
        {
            if (offset > data.Length-4) return null;
            int length = BitConverter.ToInt32(data,offset);
            offset += 4;
            if (length < 0 || length > data.Length-offset) return null;
            for (int i=0;i<length;i++) if (data[offset+i] is < 32 or > 126) return null;
            var value = System.Text.Encoding.ASCII.GetString(data,offset,length);
            offset += length;
            return value;
        }
        var old = ReadField();
        var tail = offset;
        var bypass = ReadField();
        if (old == null || bypass == null || ReadField() != "" ||
            before != new ProxyState(1,old,bypass,"") && !(before == null && old == "" && bypass == "")) return null;
        var bytes = System.Text.Encoding.ASCII.GetBytes(address);
        var result = new byte[data.Length - old.Length + bytes.Length];
        Array.Copy(data, result, 16);
        BitConverter.GetBytes(unchecked(BitConverter.ToUInt32(data,4)+1u)).CopyTo(result,4);
        BitConverter.GetBytes(3).CopyTo(result,8);
        BitConverter.GetBytes(bytes.Length).CopyTo(result,12);
        bytes.CopyTo(result,16);
        Array.Copy(data,tail,result,16+bytes.Length,data.Length-tail);
        return result;
    }

    private static bool Reserved(string name) =>
        new[] { "DefaultConnectionSettings", "SavedLegacySettings", "WinHttpSettings" }.Contains(name, StringComparer.OrdinalIgnoreCase);

    private bool ApplyDirect(ProxyRecovery plan, Action<string> log)
    {
        var name = plan.Connection!;
        bool Skip(string reason) { log("RAS · резервная запись пропущена · " + reason); return false; }
        if (Reserved(name)) return Skip("служебное имя");
        if (plan.Before.Flags != 1 || plan.Before.Pac.Length != 0) return Skip("непрямой режим либо PAC");
        if (RasProxyScope.Active()!=name || new WinInet(name).Read()!=plan.Before)
            return Skip("активное подключение изменилось");
        if (new WinInet().Read()!=plan.Lan!.Applied) return Skip("LAN изменена");
        if (WinInet.ReadEffective().InUse) return Skip("Windows уже выбрала прокси");
        log($"RAS · сохранён адрес {plan.Before.Server.Length>0}, список исключений {plan.Before.Bypass.Length>0}");
        using var key = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(Connections,true);
        if (key?.GetValue(name) is not byte[] original) return Skip("нет отдельной двоичной записи по имени RAS");
        if (PatchDirect(original,plan.Applied.Server,plan.Before) is not byte[] installed)
            return Skip("формат профиля или поля не совпали с WinINet");
        var pending = plan with { Legacy=false, RasOriginal=original, RasInstalled=installed };
        LocalData.Save(LocalData.Recovery,pending);
        active = pending;
        if (RasProxyScope.Active()!=name || key.GetValue(name) is not byte[] now || !now.SequenceEqual(original))
            throw new VpnError("Запись PPPoE изменилась во время проверки.");
        key.SetValue(name,installed,Microsoft.Win32.RegistryValueKind.Binary);
        key.Flush();
        WinInet.Refresh();
        if (key.GetValue(name) is not byte[] after || !after.SequenceEqual(installed) ||
            RasProxyScope.Active()!=name || new WinInet(name).Read()!=plan.Applied)
            throw new VpnError("WinINet не подтвердил резервную запись PPPoE. Выполняется откат.");
        log("RAS · отдельная запись активного профиля подтверждена WinINet.");
        return true;
    }

    private static void UndoDirect(ProxyRecovery plan)
    {
        using var key = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(Connections,true);
        var name = plan.Connection!;
        if (Reserved(name) || key?.GetValue(name) is not byte[] current)
            throw new VpnError("Исходная запись PPPoE недоступна. Снимок сохранён.");
        if (current.SequenceEqual(plan.RasOriginal!)) return;
        if (!current.SequenceEqual(plan.RasInstalled!))
            throw new VpnError("Запись PPPoE изменена извне. Перезапись отменена, снимок сохранён.");
        key.SetValue(name,plan.RasOriginal!,Microsoft.Win32.RegistryValueKind.Binary);
        key.Flush();
        WinInet.Refresh();
        if (key.GetValue(name) is not byte[] restored || !restored.SequenceEqual(plan.RasOriginal!))
            throw new VpnError("Не подтверждён откат записи PPPoE.");
    }

    internal bool ReleaseIfChanged(Action<string>? log = null)
    {
        if (active == null) return false;
        var expected = active.Lan != null && active.ActiveRas != null ? active.Before : active.Applied;
        if (new WinInet(active.Connection).Read() == expected &&
            (active.Lan == null || new WinInet().Read() == active.Lan.Applied)) return false;
        // The companion scope can still belong to us. Restore it while preserving foreign settings.
        Restore(log: log);
        return true;
    }

    internal RestoreResult Restore(bool fromDisk = false, Action<string>? log = null)
    {
        var record = active ?? (fromDisk ? LocalData.Read<ProxyRecovery>(LocalData.Recovery) : null);
        if (record == null) return RestoreResult.AlreadyRestored;
        ProxyControl.ValidateRecovery(record);
        if (record.Connection != null && (string.IsNullOrWhiteSpace(record.Connection) || Reserved(record.Connection)) ||
            record.ActiveRas != null && record.ActiveRas != record.Connection ||
            (record.RasInstalled == null) != (record.RasOriginal == null) ||
            record.RasInstalled != null && (record.Connection == null || record.Lan == null ||
                PatchDirect(record.RasOriginal!, record.Applied.Server, record.Before) is not byte[] expected ||
                !expected.SequenceEqual(record.RasInstalled)))
            throw new VpnError("Не подтверждена принадлежность записи восстановления прокси. Запись сохранена.");
        {
            // HKCU may have been edited after a crash, independently of the cached
            // WinINet per-connection record. Never broadcast/restore over a manual
            // disable or replacement visible in the LAN registry.
            var lanRecord = record.Connection == null ? record : record.Lan;
            if (lanRecord != null && new WinInet().Read() == lanRecord.Applied)
            {
                using var key = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(
                    @"Software\Microsoft\Windows\CurrentVersion\Internet Settings");
                if (key?.GetValue("ProxyEnable") is not int enabled || enabled != 1 ||
                    key.GetValue("ProxyServer") is not string server || server != lanRecord.Applied.Server)
                    throw new VpnError("Параметры LAN изменены либо не подтверждены в реестре. Ничего не восстановлено; запись сохранена.");
            }
        }
        log?.Invoke("Прокси · проверена запись восстановления; режим " + (fromDisk ? "явное восстановление" : "откат своего сеанса") + ".");
        var primary = new WinInet(record.Connection);
        RestoreResult result;
        if (record.RasInstalled != null)
        {
            try { UndoDirect(record); }
            finally { result = ProxyControl.Restore(new WinInet(),record.Lan!); }
            if (primary.Read()!=record.Before) throw new VpnError("Windows не подтвердила откат PPPoE.");
            File.Delete(LocalData.Recovery);
            active=null;
            return result == RestoreResult.ChangedElsewhere ? result : RestoreResult.Restored;
        }
        try
        {
            if (record.PendingAddress is { } pending && !record.Legacy && record.Connection!=null)
            {
                if (primary.Read()==record.Applied && primary.WriteField(pending,false,log ?? (_=>{}))!=pending)
                    throw new VpnError("Не подтверждено отключение прокси RAS.");
                if (primary.Read()==pending && primary.WriteField(record.Before,true,log ?? (_=>{}))!=record.Before)
                    throw new VpnError("Не подтверждён возврат адреса RAS.");
            }
            if (record.Legacy && primary.Read() == record.Applied)
                primary.WriteLegacy(record.Before);
        }
        finally { result = ProxyControl.RestorePair(primary, new WinInet(), record); }
        File.Delete(LocalData.Recovery);
        active = null;
        return result;
    }
}

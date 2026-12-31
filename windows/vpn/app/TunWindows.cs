using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.NetworkInformation;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32;

namespace Pomogator.Vpn;

internal sealed record TunBaseline(int Uplink, string UplinkId, string[] Addresses, string[] Dns, int InternetRoute,
    int? PublicRoute = null, string? SourceIpv4 = null)
{
    internal bool HasSource(IPAddress source) => source.AddressFamily == AddressFamily.InterNetwork &&
        !source.Equals(IPAddress.Any) && !IPAddress.IsLoopback(source) && source.ToString() != TunConfig.Address &&
        Addresses.Contains(source.ToString());
}
internal sealed record TunRecovery(Guid Id, string Peer, TunBaseline Before, string[]? InstalledRoutes = null,
    string InstalledDns = TunConfig.Resolver, string? PnpInstanceId = null, bool DeviceLaunchAttempted = false,
    string? CleanupFailure = null, bool UseTap = false, Guid? TapGuid = null, bool? CoreExitConfirmed = null);

internal static class TunWindows
{
    internal static bool Administrator()
    {
        using var identity = WindowsIdentity.GetCurrent();
        return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
    }

    internal static bool SupportsWindows => OperatingSystem.IsWindowsVersionAtLeast(10, 0, 19045) &&
        RuntimeInformation.ProcessArchitecture == Architecture.X64;

    internal static bool Conflicts(IEnumerable<(string Name, bool Up, NetworkInterfaceType Type)> adapters) =>
        adapters.Any(adapter => adapter.Up &&
            (adapter.Type == NetworkInterfaceType.Tunnel || new[] { "uboost", "wintun", "wireguard",
                "tap-windows", "openvpn", "tailscale", "zerotier", "vpn" }.Any(word =>
                    adapter.Name.Contains(word, StringComparison.OrdinalIgnoreCase))));

    internal static bool OtherVpn(string? own = null)
    {
        if (Conflicts(NetworkInterface.GetAllNetworkInterfaces().Where(adapter => adapter.Name != own)
            .Select(adapter => (adapter.Name + " " + adapter.Description,
                adapter.OperationalStatus == OperationalStatus.Up, adapter.NetworkInterfaceType)))) return true;
        foreach (var process in Process.GetProcesses())
        {
            using (process)
            {
                try { if (process.ProcessName.Contains("uboost", StringComparison.OrdinalIgnoreCase)) return true; }
                catch (Exception error) when (error is InvalidOperationException or Win32Exception) { }
            }
        }
        return false;
    }

    internal static TunBaseline Capture(IPAddress peer)
    {
        var upstream = Index(peer);
        var adapter = NetworkInterface.GetAllNetworkInterfaces().FirstOrDefault(item =>
            item.OperationalStatus == OperationalStatus.Up && Index(item) == upstream);
        if (adapter == null || upstream == 0) throw new VpnError("Не найден рабочий маршрут IPv4 к VPN-серверу.");
        var props = adapter.GetIPProperties();
        return new TunBaseline(upstream, adapter.Id, props.UnicastAddresses.Select(item => item.Address.ToString())
            .Order().ToArray(), props.DnsAddresses.Select(ip => ip.ToString()).Order().ToArray(),
            Index(IPAddress.Parse(TunConfig.Resolver)), Index(IPAddress.Parse(TunConfig.InternetProbe)));
    }

    internal static string UplinkName(TunBaseline baseline, IPAddress source)
    {
        var adapters = NetworkInterface.GetAllNetworkInterfaces();
        var uplink = adapters.SingleOrDefault(adapter => adapter.Id == baseline.UplinkId &&
            Index(adapter) == baseline.Uplink && adapter.OperationalStatus == OperationalStatus.Up);
        if (uplink == null || string.IsNullOrWhiteSpace(uplink.Name) || !baseline.HasSource(source) ||
            !uplink.GetIPProperties().UnicastAddresses.Any(address => address.Address.Equals(source)) ||
            adapters.Count(adapter => string.Equals(adapter.Name, uplink.Name, StringComparison.OrdinalIgnoreCase)) != 1)
            throw new VpnError("Не удалось однозначно подтвердить интерфейс для IPv4 VPN-сервера. TUN не запущен.");
        return uplink.Name;
    }

    internal static bool Same(TunBaseline expected, TunBaseline actual) =>
        expected.Uplink == actual.Uplink && expected.UplinkId == actual.UplinkId &&
        expected.Addresses.SequenceEqual(actual.Addresses) && expected.Dns.SequenceEqual(actual.Dns);

    internal static bool MatchesBaseline(TunBaseline expected, TunBaseline actual) =>
        Same(expected, actual) && expected.InternetRoute == actual.InternetRoute &&
        (expected.PublicRoute == null || expected.PublicRoute == actual.PublicRoute);

    internal static Guid ExpectedGuid(TunRecovery record) => record.UseTap ? record.TapGuid ?? Guid.Empty : TunConfig.AdapterId(record.Id);
    internal static NetworkInterface? Find(TunRecovery record) => NetworkInterface.GetAllNetworkInterfaces().FirstOrDefault(
        adapter => adapter.Name == TunConfig.Adapter(record.Id) && Guid.TryParse(adapter.Id, out var guid) && guid == ExpectedGuid(record));
    internal static NetworkInterface? Find(Guid id)
    {
        // The helper commits the dynamic TAP identity before configuring it.
        // Never discover a TAP from name alone.
        var saved=LocalData.Read<TunRecovery>(LocalData.TunRecovery);
        if(saved?.Id==id) return Find(saved);
        return NetworkInterface.GetAllNetworkInterfaces().FirstOrDefault(adapter =>
            adapter.Name==TunConfig.Adapter(id) && Guid.TryParse(adapter.Id,out var guid) && guid==TunConfig.AdapterId(id));
    }

    internal static TunObservation Observe(TunRecovery record, IPAddress? publicProbe = null)
    {
        var observation = new TunObservation(ExpectedGuid(record), TunConfig.Adapter(record.Id),
            Uplink: record.Before.Uplink, ExpectedDns: record.InstalledDns);
        try
        {
            var adapter = Find(record);
            if (adapter == null) return observation;
            observation = observation with { Status = adapter.OperationalStatus };
            var properties = adapter.GetIPProperties();
            var index = properties.GetIPv4Properties()?.Index ?? 0;
            var addresses = properties.UnicastAddresses.Where(item => item.Address.AddressFamily == AddressFamily.InterNetwork).ToArray();
            var address = addresses.FirstOrDefault(item => item.Address.ToString() == TunConfig.Address);
            observation = observation with { Index = index,
                Ipv4 = addresses.Select(item => item.Address + "/" + item.PrefixLength).ToArray(), AddressState = address == null ? null :
                $"/{address.PrefixLength}, {address.DuplicateAddressDetectionState}",
                AddressReady = address is { PrefixLength: TunConfig.PrefixLength, DuplicateAddressDetectionState: DuplicateAddressDetectionState.Preferred } };
            observation = observation with { PeerRoute = Index(IPAddress.Parse(record.Peer)),
                ResolverRoute = Index(IPAddress.Parse(record.InstalledDns)),
                InternetRoute = Index(publicProbe ?? IPAddress.Parse(TunConfig.InternetProbe)) };
            return observation with { Dns = properties.DnsAddresses.Select(ip => ip.ToString()).ToArray() };
        }
        catch (Exception error) when (error is NetworkInformationException or SocketException)
        {
            return observation with { ErrorCode = "0x" + error.HResult.ToString("X8") };
        }
    }

    internal static Socket OpenSocket(int index, IPAddress target, SocketType type, ProtocolType protocol)
    {
        if (index <= 0 || Index(target) != index)
            throw new SocketException((int)SocketError.NetworkUnreachable);
        var socket = new Socket(AddressFamily.InterNetwork, type, protocol);
        try
        {
            // IP_UNICAST_IF (31) takes a Windows IPv4 interface index in network byte order.
            socket.SetSocketOption(SocketOptionLevel.IP, (SocketOptionName)31, IPAddress.HostToNetworkOrder(index));
            socket.Bind(new IPEndPoint(IPAddress.Parse(TunConfig.Address), 0));
            return socket;
        }
        catch { socket.Dispose(); throw; }
    }

    internal static HttpClient Http(Guid id, RemoteCertificateValidationCallback? validation = null,
        string? requiredHost = null, IPAddress? pinnedAddress = null, Action<int>? connected = null, Action? received = null, Action<string>? readStatus = null)
    {
        var adapter = Find(id) ?? throw new VpnError("Интерфейс TUN пропал.");
        var adapterIndex = Index(adapter);
        var handler = new SocketsHttpHandler { UseProxy = false, AllowAutoRedirect = false, UseCookies = false };
        if (validation != null) handler.SslOptions.RemoteCertificateValidationCallback = validation;
        handler.ConnectCallback = async (context, token) =>
        {
            var addresses = pinnedAddress != null && string.Equals(requiredHost, context.DnsEndPoint.Host, StringComparison.OrdinalIgnoreCase)
                ? new[] { pinnedAddress } : IPAddress.TryParse(context.DnsEndPoint.Host, out var literal) &&
                literal.AddressFamily == AddressFamily.InterNetwork ? new[] { literal } :
                await Dns.GetHostAddressesAsync(context.DnsEndPoint.Host, AddressFamily.InterNetwork, token);
            SocketException? lastError = null;
            foreach (var ip in addresses)
            {
                Socket? socket = null;
                try
                {
                    // Windows still performs TLS validation for the original host.
                    socket = OpenSocket(adapterIndex, ip, SocketType.Stream, ProtocolType.Tcp);
                    await socket.ConnectAsync(ip, context.DnsEndPoint.Port, token);
                    connected?.Invoke(((IPEndPoint)socket.LocalEndPoint!).Port);
                    return received == null ? new NetworkStream(socket,true) : new TracedStream(socket,received,readStatus);
                }
                catch (SocketException error) { socket?.Dispose(); lastError = error; }
                catch { socket?.Dispose(); throw; }
            }
            throw new HttpRequestException("No usable IPv4 route through TUN.", lastError);
        };
        return new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(6) };
    }

    private sealed class TracedStream(Socket socket, Action received, Action<string>? readStatus) : NetworkStream(socket,true)
    {
        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken token = default)
        {
            try
            {
                var count = await base.ReadAsync(buffer,token);
                if(count>0) { received(); readStatus?.Invoke("данные"); }
                else if(buffer.Length>0) readStatus?.Invoke("конец потока");
                return count;
            }
            catch(IOException error) when(error.InnerException is SocketException)
            {
                readStatus?.Invoke("WinSock "+((SocketException)error.InnerException!).NativeErrorCode);
                throw;
            }
            catch(SocketException error)
            {
                readStatus?.Invoke("WinSock "+error.NativeErrorCode);
                throw;
            }
        }
    }

    internal static bool Vacant(TunRecovery record)
    {
        var prefix = IPNetwork.Parse("198.18.240.0/30");
        return Clean(record) && NetworkInterface.GetAllNetworkInterfaces().All(adapter =>
            adapter.Name != TunConfig.Adapter(record.Id) &&
            !adapter.GetIPProperties().UnicastAddresses.Any(entry => entry.Address.AddressFamily == AddressFamily.InterNetwork
                && prefix.Contains(entry.Address)));
    }

    // The device ID is learned only while the matching session interface is visible,
    // before reporting ready. Never discover a deletion target from a later enumeration.
    internal static bool IsWintunInstance(string? id) => id != null && id.Length is > 12 and < 200 &&
        System.Text.RegularExpressions.Regex.IsMatch(id, @"^(SWD|ROOT)\\WINTUN\\[0-9A-Za-z{}._&-]+$", System.Text.RegularExpressions.RegexOptions.IgnoreCase);

    internal static bool SameInstance(string? saved, string? observed) =>
        IsWintunInstance(saved) && IsWintunInstance(observed) &&
        string.Equals(saved, observed, StringComparison.OrdinalIgnoreCase);

    internal static bool IsTapInstance(string? id) => id != null && id.Length is > 8 and < 200 &&
        System.Text.RegularExpressions.Regex.IsMatch(id, @"^ROOT\\NET\\[0-9A-Za-z{}._&-]+$", System.Text.RegularExpressions.RegexOptions.IgnoreCase);

    internal static bool SessionInstance(TunRecovery record, string? id) => record.UseTap ? IsTapInstance(id) : IsWintunInstance(id);

    private static bool TapHardware(string pnp)
    {
        if(!IsTapInstance(pnp))return false;
        using var key=Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Enum\"+pnp);
        return key?.GetValue("HardwareID") is string[] ids &&
            ids.Any(x=>x.Equals(@"root\tap0901",StringComparison.OrdinalIgnoreCase)||x.Equals("tap0901",StringComparison.OrdinalIgnoreCase));
    }

    private enum PnpState { Unknown, Absent, Present, Phantom }

    private const uint NoSuchDevNode = 0x0d;
    [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern uint CM_Locate_DevNodeW(out uint node, string instanceId, uint flags);
    [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern uint CM_Get_Device_IDW(uint node, StringBuilder buffer, uint bufferLen, uint flags);

    private static PnpState DeviceState(string? id)
    {
        if (!IsWintunInstance(id) && !IsTapInstance(id)) return PnpState.Unknown;
        uint result = CM_Locate_DevNodeW(out var node, id!, 0);
        if (result == 0) return Exact(node) ? PnpState.Present : PnpState.Unknown;
        if (result != NoSuchDevNode) return PnpState.Unknown;
        result = CM_Locate_DevNodeW(out node, id!, 1); // include non-present devnodes
        if (result == NoSuchDevNode) return PnpState.Absent;
        return result == 0 && Exact(node) ? PnpState.Phantom : PnpState.Unknown;

        bool Exact(uint devnode)
        {
            var buffer = new StringBuilder(256);
            return CM_Get_Device_IDW(devnode, buffer, (uint)buffer.Capacity, 0) == 0 &&
                string.Equals(id,buffer.ToString(),StringComparison.OrdinalIgnoreCase);
        }
    }

    private static (bool Exists, string? Alias, string? Pnp) Registration(Guid id)
    {
        using var key = Registry.LocalMachine.OpenSubKey(ConnectionKey(id));
        return (key != null, key?.GetValue("Name") as string, key?.GetValue("PnpInstanceID") as string);
    }

    // The PnP driver's network class key is a second way to validate the original
    // NetCfgInstanceId if the Connection key has disappeared. Never use it to pick an ID.
    private static Guid? DriverGuid(string pnp)
    {
        if (!IsWintunInstance(pnp) && !IsTapInstance(pnp)) return Guid.Empty;
        using var device = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Enum\" + pnp);
        var driver = device?.GetValue("Driver") as string;
        if (driver == null) return null;
        if (!System.Text.RegularExpressions.Regex.IsMatch(driver,
            @"^\{4d36e972-e325-11ce-bfc1-08002be10318\}\\[0-9]+$", System.Text.RegularExpressions.RegexOptions.IgnoreCase))
            return Guid.Empty;
        using var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\Class\" + driver);
        var value = key?.GetValue("NetCfgInstanceId") as string;
        return value == null ? null : Guid.TryParse(value, out var guid) ? guid : Guid.Empty;
    }

    internal static bool OwnershipMatches(Guid expectedGuid, string expectedAlias, string? saved,
        bool connectionExists, string? alias, string? observed, Guid? driverGuid)
    {
        if (!IsWintunInstance(saved) || driverGuid.HasValue && driverGuid != expectedGuid) return false;
        if (connectionExists) return string.Equals(alias, expectedAlias, StringComparison.Ordinal) &&
            SameInstance(saved, observed);
        return driverGuid == expectedGuid;
    }

    private static bool CurrentOwnership(TunRecovery record)
    {
        if (!SessionInstance(record,record.PnpInstanceId) || ExpectedGuid(record)==Guid.Empty) return false;
        var reg = Registration(ExpectedGuid(record));
        if(!record.UseTap) return OwnershipMatches(ExpectedGuid(record), TunConfig.Adapter(record.Id),
            record.PnpInstanceId, reg.Exists, reg.Alias, reg.Pnp, DriverGuid(record.PnpInstanceId!));
        // ROOT\NET is shared by many devices. Require exact persisted ID,
        // TAP hardware ID and original NetCfgInstanceId; never delete from enumeration.
        if(!TapHardware(record.PnpInstanceId!) || DriverGuid(record.PnpInstanceId!)!=ExpectedGuid(record))return false;
        return !reg.Exists || reg.Alias==TunConfig.Adapter(record.Id) &&
            string.Equals(reg.Pnp,record.PnpInstanceId,StringComparison.OrdinalIgnoreCase);
    }

    private static bool InterfaceConflict(TunRecovery record)
    {
        var guid = ExpectedGuid(record);
        var name = TunConfig.Adapter(record.Id);
        var matching = NetworkInterface.GetAllNetworkInterfaces().Where(a =>
            string.Equals(a.Name, name, StringComparison.OrdinalIgnoreCase) ||
            guid!=Guid.Empty && Guid.TryParse(a.Id, out var actual) && actual == guid).ToArray();
        return matching.Length > 1 || matching.Any(a => a.Name != name ||
            !Guid.TryParse(a.Id, out var actual) || actual != guid);
    }

    internal static string? CapturePnpInstance(TunRecovery record)
    {
        try
        {
            if (Find(record) == null || InterfaceConflict(record)) return null;
            var reg = Registration(ExpectedGuid(record));
            if (!reg.Exists || !SessionInstance(record,reg.Pnp) || DeviceState(reg.Pnp) != PnpState.Present) return null;
            var learned=record with {PnpInstanceId=reg.Pnp};
            return CurrentOwnership(learned) ? reg.Pnp : null;
        }
        catch (Exception) { return null; }
    }

    internal static bool Clean(TunRecovery record)
    {
        if (Find(record) != null || InterfaceConflict(record) ||
            ExpectedGuid(record)!=Guid.Empty && Registration(ExpectedGuid(record)).Exists) return false;
        if (record.PnpInstanceId == null)
            return !record.DeviceLaunchAttempted || LegacyUncreatedTap(record);
        return SessionInstance(record,record.PnpInstanceId) && DeviceState(record.PnpInstanceId) == PnpState.Absent;
    }


    // 0.4.10 armed the recovery record before checking for tapctl.
    // For this legacy identity-less record, clear only when the original
    // network matches and no TAP devnode (including phantom) exists at all.
    // This path never deletes a device or changes a route.
    private static bool LegacyUncreatedTap(TunRecovery record)
    {
        if(!record.UseTap || record.TapGuid!=null || record.PnpInstanceId!=null || !record.DeviceLaunchAttempted)return false;
        try { return LegacyNoTapDevice(record) && MatchesBaseline(record.Before,Capture(IPAddress.Parse(record.Peer))); }
        catch(Exception){return false;}
    }

    private static bool LegacyNoTapDevice(TunRecovery record)
    {
        try
        {
            if(NetworkInterface.GetAllNetworkInterfaces().Any(a=>a.Name.Equals(TunConfig.Adapter(record.Id),StringComparison.OrdinalIgnoreCase) ||
                a.Description.Contains("TAP-Windows",StringComparison.OrdinalIgnoreCase)))return false;
            using var root=Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Enum\ROOT");
            if(root==null)return false;
            if(root.GetSubKeyNames().Any(x=>x.Equals("NET",StringComparison.OrdinalIgnoreCase)))
            {
                using var net=root.OpenSubKey("NET");
                if(net==null)return false;
                foreach(var sub in net.GetSubKeyNames())
                {
                    using var device=net.OpenSubKey(sub);
                    if(device==null || device.GetValue("HardwareID") is not string[] hardware)return false;
                    if(hardware.Any(x=>x.Contains("tap0901",StringComparison.OrdinalIgnoreCase)))return false;
                }
            }
            using var connections=Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\Network\{4D36E972-E325-11CE-BFC1-08002BE10318}");
            if(connections==null)return false;
            foreach(var sub in connections.GetSubKeyNames())
            {
                using var key=connections.OpenSubKey(sub+@"\Connection");
                if(key?.GetValue("Name") is string alias && alias.Equals(TunConfig.Adapter(record.Id),StringComparison.OrdinalIgnoreCase))return false;
            }
            return true;
        }
        catch(Exception){return false;}
    }

    // Startup inspection is deliberately separate from active-session cleanup.
    // Unknown never authorizes a deletion or removal of the recovery record.
    internal static async Task<StaleTunState> InspectStale(TunRecovery record, Action<string>? diagnostic = null)
    {
        StaleTunState Refuse(string code) { diagnostic?.Invoke(code); return StaleTunState.Unknown; }
        try
        {
            if(record.Id==Guid.Empty || record.Before==null ||
                !IPAddress.TryParse(record.Peer,out var peer) || peer.AddressFamily!=AddressFamily.InterNetwork ||
                record.InstalledDns!=TunConfig.Resolver ||
                record.InstalledRoutes!=null && !record.InstalledRoutes.SequenceEqual(TunConfig.Routes(peer)))
                return Refuse("record-plan-invalid");
            var expected=ExpectedGuid(record);
            if(InterfaceConflict(record))return Refuse("session-interface-conflict");
            var identity=SessionInstance(record,record.PnpInstanceId) && expected!=Guid.Empty && record.DeviceLaunchAttempted;
            bool absent;
            Guid? reusedBy=null;
            bool legacyClean=false, registrationOnly=false;
            if(identity)
            {
                var state=DeviceState(record.PnpInstanceId);
                if(state==PnpState.Present || state==PnpState.Phantom)
                {
                    if(CurrentOwnership(record) && (Find(record)==null || state==PnpState.Present))
                        return StaleTunState.OwnedResidual;
                    // ROOT\NET identifiers may be reused after a prior removal.
                    // A different, currently registered GUID plus alias and PnP
                    // binding proves this is a foreign device; never remove it.
                    // All original-session absence and route checks still follow.
                    var foreign=DriverGuid(record.PnpInstanceId!);
                    if(!PriorCoreStopped(record) || state!=PnpState.Present || foreign is not Guid other || other==Guid.Empty || other==expected ||
                        Find(record)!=null || Registration(expected).Exists)
                        return Refuse("pnp-identity-unconfirmed");
                    var binding=Registration(other);
                    if(!binding.Exists || string.IsNullOrEmpty(binding.Alias) ||
                        binding.Alias.Equals(TunConfig.Adapter(record.Id),StringComparison.OrdinalIgnoreCase) ||
                        !string.Equals(binding.Pnp,record.PnpInstanceId,StringComparison.OrdinalIgnoreCase))
                        return Refuse("pnp-reuse-unconfirmed");
                    absent=true;
                    reusedBy=other;
                }
                else
                {
                    if(state!=PnpState.Absent)return Refuse("pnp-state-unconfirmed");
                    absent=Find(record)==null && !Registration(expected).Exists;
                    // A connection registration can outlive an already removed PnP device.
                    // Archive the journal only, never touch the registry or an adapter.
                    if(!absent && IsExactOrphanRegistration(record,peer))
                        absent=registrationOnly=true;
                }
            }
            else if(record.PnpInstanceId!=null || record.TapGuid!=null)
                return Refuse("saved-device-identity-invalid");
            else if(!record.DeviceLaunchAttempted)
                absent=Find(record)==null && (expected==Guid.Empty || !Registration(expected).Exists);
            else if(record.UseTap)
                {
                absent=LegacyNoTapDevice(record);
                // With no identity, an unrelated TAP is not evidence that the old
                // session is still active. Require confirmed engine exit and the
                // entire original network; do not infer ownership of any device.
                if(!absent && LegacyNetworkClean(record,peer))
                    absent=legacyClean=true;
            }
            else return Refuse("legacy-wintun-identity-missing");
            if(!absent)return Refuse("original-device-absence-unconfirmed");
            if(HasSessionAliasRegistration(record,registrationOnly?expected:null))return Refuse("session-alias-registration-present");
            if(!await NoSessionRouteOrAddress(record,peer,diagnostic))return StaleTunState.Unknown;
            if(legacyClean || registrationOnly)
            {
                if(legacyClean && !LegacyNetworkClean(record,peer) ||
                    registrationOnly && !IsExactOrphanRegistration(record,peer) ||
                    HasSessionAliasRegistration(record,registrationOnly?expected:null))
                    return Refuse("original-network-unconfirmed");
                diagnostic?.Invoke(registrationOnly?"exact-orphan-registration-no-network-effects":"legacy-no-network-effects");
            }
            if(reusedBy is Guid foreignGuid)
            {
                var current=Registration(foreignGuid);
                if(!PriorCoreStopped(record) || DeviceState(record.PnpInstanceId)!=PnpState.Present || DriverGuid(record.PnpInstanceId!)!=foreignGuid ||
                    !current.Exists || !string.Equals(current.Pnp,record.PnpInstanceId,StringComparison.OrdinalIgnoreCase) ||
                    string.IsNullOrEmpty(current.Alias) || current.Alias.Equals(TunConfig.Adapter(record.Id),StringComparison.OrdinalIgnoreCase) ||
                    Find(record)!=null || InterfaceConflict(record) || Registration(expected).Exists || HasSessionAliasRegistration(record) ||
                    !MatchesBaseline(record.Before,Capture(peer)))return Refuse("pnp-reuse-baseline-unconfirmed");
                diagnostic?.Invoke("pnp-reused-by-foreign-device");
            }
            return StaleTunState.AlreadyClean;
        }
        catch(Exception){return Refuse("windows-inspection-failed");}
    }

    // 0.4.13 records do not have CoreExitConfirmed at all. On startup,
    // a fresh absence check is safe only when no production core is running.
    // Review holds the app instance lock and rejects any other helper.
    // Explicit failure is never overridden.
    private static bool PriorCoreStopped(TunRecovery record)
    {
        if(record.CoreExitConfirmed==false)return false;
        foreach(var name in new[]{"xray","xray-tun"})
            foreach(var process in Process.GetProcessesByName(name))
                using(process) { if(!process.HasExited)return false; }
        return true;
    }

    private static bool LegacyNetworkClean(TunRecovery record,IPAddress peer) =>
        PriorCoreStopped(record) && record.UseTap && record.TapGuid==null &&
        record.PnpInstanceId==null && !InterfaceConflict(record) && Find(record)==null &&
        !HasSessionAliasRegistration(record) && MatchesBaseline(record.Before,Capture(peer));

    private static bool IsExactOrphanRegistration(TunRecovery record,IPAddress peer)
    {
        if(!PriorCoreStopped(record) || !SessionInstance(record,record.PnpInstanceId) ||
            DeviceState(record.PnpInstanceId)!=PnpState.Absent || Find(record)!=null || InterfaceConflict(record))
            return false;
        var expected=ExpectedGuid(record);
        var reg=Registration(expected);
        var driver=DriverGuid(record.PnpInstanceId!);
        return expected!=Guid.Empty && reg.Exists && reg.Alias==TunConfig.Adapter(record.Id) &&
            string.Equals(reg.Pnp,record.PnpInstanceId,StringComparison.OrdinalIgnoreCase) &&
            (driver==null || driver==expected) && MatchesBaseline(record.Before,Capture(peer));
    }

    private static bool HasSessionAliasRegistration(TunRecovery record,Guid? allowedExactOrphan = null)
    {
        using var root=Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\Network\{4D36E972-E325-11CE-BFC1-08002BE10318}");
        if(root==null)return true;
        foreach(var sub in root.GetSubKeyNames())
        {
            if(allowedExactOrphan is Guid allowed && Guid.TryParse(sub,out var candidate) && candidate==allowed)continue;
            using var key=root.OpenSubKey(sub+@"\Connection");
            if(key?.GetValue("Name") is string alias && alias.Equals(TunConfig.Adapter(record.Id),StringComparison.OrdinalIgnoreCase))
                return true;
        }
        return false;
    }

    // No interface or DNS settings are changed here. A DNS address on a foreign
    // interface is not evidence of our ownership. Route rows that resemble
    // session residue are a reason to retain the record, never to delete a row.
    private static async Task<bool> NoSessionRouteOrAddress(TunRecovery record,IPAddress peer,Action<string>? diagnostic = null)
    {
        var prefix=IPNetwork.Parse("198.18.240.0/30");
        if(NetworkInterface.GetAllNetworkInterfaces().Any(a=>
            a.Name.Equals(TunConfig.Adapter(record.Id),StringComparison.OrdinalIgnoreCase) ||
            a.GetIPProperties().UnicastAddresses.Any(u=>u.Address.AddressFamily==AddressFamily.InterNetwork && prefix.Contains(u.Address))))
        { diagnostic?.Invoke("session-address-present"); return false; }
        // An absent exact device/GUID has no live DNS binding. Also check both
        // route stores, not only the current best route or the old PPPoE baseline.
        var result=await PowerShellWithTimeout(20,"$ErrorActionPreference='Stop'; foreach($store in @('ActiveStore','PersistentStore')) { " +
            "try { $rows=@(Get-NetRoute -PolicyStore $store -ErrorAction Stop) } catch { if($store -ne 'PersistentStore' -or $_.FullyQualifiedErrorId -notmatch '^CmdletizationQuery_NotFound_PolicyStore(,|$)'){throw}; $rows=@() }; " +
            "'STORE|'+$store+'|'+$rows.Count; $rows | ForEach-Object { $_.DestinationPrefix+'|'+$_.NextHop+'|'+$_.RouteMetric+'|'+$_.InterfaceIndex } }");
        if(result?.Exit!=0){diagnostic?.Invoke(result==null?"route-inspection-timeout":"route-inspection-command-failed");return false;}
        var clean=SessionRoutesAbsent(result.Value.Output,record.InstalledRoutes??TunConfig.Routes(peer));
        if(!clean)diagnostic?.Invoke("route-residue-or-incomplete-table");
        return clean;
    }

    internal static bool SessionRoutesAbsent(string output,string[] planned)
    {
        var plan=planned.ToHashSet(StringComparer.Ordinal);
        var lines=output.Split('\n',StringSplitOptions.RemoveEmptyEntries|StringSplitOptions.TrimEntries);
        int i=0;
        foreach(var store in new[]{"ActiveStore","PersistentStore"})
        {
            if(i>=lines.Length)return false;
            var header=lines[i++].Split('|');
            if(header.Length!=3 || header[0]!="STORE" || header[1]!=store ||
                !int.TryParse(header[2],out int count) || count<0 || count>lines.Length-i ||
                store=="ActiveStore" && count==0)return false;
            for(int n=0;n<count;n++)
            {
                var row=lines[i++].Split('|');
                if(row.Length!=4 || !IPNetwork.TryParse(row[0],out _) || !IPAddress.TryParse(row[1],out _) ||
                    !int.TryParse(row[2],out var metric) || !int.TryParse(row[3],out var index) || index<=0)return false;
                if(row[1]=="198.18.240.2" || row[0] is "198.18.240.0/30" or "198.18.240.1/32" or "198.18.240.2/32" or "198.18.240.3/32" ||
                    row[1]=="0.0.0.0" && metric==0 && plan.Contains(row[0]))return false;
            }
        }
        return i==lines.Length;
    }

    internal static async Task<TunRecovery> CreateTap(TunRecovery record,CancellationToken token)
    {
        if(!record.UseTap || record.TapGuid!=null || record.PnpInstanceId!=null || !record.DeviceLaunchAttempted)
            throw new VpnError("Некорректная запись создания TAP.");
        TapDriverSetup.RequireReady();
        var exe=TapDriverSetup.ToolPath;
        using var root=Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Enum\ROOT\NET");
        var prior=(root?.GetSubKeyNames()??[]).Select(x=>@"ROOT\NET\"+x).ToHashSet(StringComparer.OrdinalIgnoreCase);
        token.ThrowIfCancellationRequested();
        var result=await Run(exe,"create","--hwid",@"root\tap0901","--name",TunConfig.Adapter(record.Id));
        if(result?.Exit!=0)throw new VpnError("TAPCTL_CREATE_FAILED exit="+(result?.Exit.ToString()??"TIMEOUT")+" · Штатное создание TAP не завершилось.");
        var ids=System.Text.RegularExpressions.Regex.Matches(result.Value.Output,@"\{[0-9A-Fa-f-]{36}\}").Select(m=>m.Value).Distinct().ToArray();
        if(ids.Length!=1 || !Guid.TryParse(ids[0],out var guid)||guid==Guid.Empty)
            throw new VpnError("TAP не вернул точный GUID. Неподтверждённое устройство не удаляется.");
        var candidate=record with {TapGuid=guid};
        var watch=Stopwatch.StartNew();
        do {
            var pnp=CapturePnpInstance(candidate);
            if(pnp!=null && !prior.Contains(pnp))return candidate with {PnpInstanceId=pnp};
            await Task.Delay(200);
        }while(watch.Elapsed<TimeSpan.FromSeconds(8));
        throw new VpnError("Не подтверждён точный GUID/PnP ID TAP.");
    }

    internal static async Task<bool> Recover(TunRecovery record, Action<string>? diagnostic = null)
    {
        try
        {
            if (Clean(record)) { diagnostic?.Invoke("already-clean"); return true; }
            if (!SessionInstance(record,record.PnpInstanceId)) return Refuse("session-pnp-id-unknown");
            if (InterfaceConflict(record) || !CurrentOwnership(record)) return Refuse("session-pnp-ownership-mismatch");
            var pnp = record.PnpInstanceId!;
            var state = DeviceState(pnp);
            if (state is PnpState.Unknown or PnpState.Absent)
                return Refuse("pnp-state-unconfirmed");
            var adapter = Find(record);
            if (adapter != null && state != PnpState.Present) return Refuse("pnp-network-state-mismatch");
            // A newly created TAP can acquire driver-default addresses and DNS
            // before startup finishes. The saved per-session GUID + PnP + hardware
            // identity already prove exclusive device ownership. Remove only that
            // owned device; do not mutate global or foreign routes/DNS.
            if (adapter != null && !record.UseTap)
            {
                var props = adapter.GetIPProperties();
                if (props.UnicastAddresses.Any(a => !a.Address.IsIPv6LinkLocal && a.Address.ToString() != TunConfig.Address &&
                        !a.Address.ToString().StartsWith("169.254.", StringComparison.Ordinal)) ||
                    props.DnsAddresses.Any(a => a.ToString() != record.InstalledDns)) return Refuse("unrecognized-address-or-dns");
                var routes = await ReadRoutes(Index(adapter));
                if (routes == null) return Refuse("could-not-read-routes");
                var planned = (record.InstalledRoutes ?? TunConfig.Routes(IPAddress.Parse(record.Peer))).ToHashSet();
                if (routes.Any(route => !OwnRoute(route, planned, record.UseTap))) return Refuse("unrecognized-route");
            }
            // Revalidate after asynchronous checks. Present-to-PnP-only and phantom are
            // both eligible only with the exact saved ID and the current original GUID binding.
            if (Clean(record)) { diagnostic?.Invoke("already-clean"); return true; }
            if (InterfaceConflict(record) || !CurrentOwnership(record) ||
                DeviceState(pnp) != state || (Find(record) != null) != (adapter != null))
                return Refuse("session-pnp-state-changed");
            // No wildcard, /deviceid, /subtree, driver removal, or enumeration-based fallback.
            var result = await Run(Path.Combine(Environment.SystemDirectory, "pnputil.exe"), "/remove-device", pnp);
            if (result?.Exit != 0) return Refuse("device-remove-failed");
            if (!await WaitClean(record, TimeSpan.FromSeconds(5))) return Refuse("device-still-present");
            diagnostic?.Invoke("removed-exact-session-instance");
            return true;
        }
        catch (Exception) { return Refuse("pnp-cleanup-unconfirmed"); }

        bool Refuse(string reason)
        {
            diagnostic?.Invoke(reason);
            return false;
        }
    }

    internal static bool OwnRoute(string row, IReadOnlySet<string> planned, bool tap=false)
    {
        var parts = row.Split('|');
        if (parts.Length != 3 || parts[1] is not ("0.0.0.0" or "::" or "198.18.240.2") ||
            !int.TryParse(parts[2], out var metric)) return false;
        if (planned.Contains(parts[0])) return metric == 0 && parts[1]==(tap ? "198.18.240.2" : "0.0.0.0");
        if(parts[1]=="198.18.240.2")return false;
        return parts[0] is TunConfig.Address + "/32" or "198.18.240.0/30" or "198.18.240.3/32" or
            "255.255.255.255/32" or "224.0.0.0/4" or "ff00::/8" or "fe80::/64" or "169.254.0.0/16" ||
            parts[0].StartsWith("fe80:", StringComparison.OrdinalIgnoreCase) && parts[0].EndsWith("/128", StringComparison.Ordinal);
    }

    internal static async Task<bool> WaitClean(TunRecovery record, TimeSpan limit)
    {
        var watch = Stopwatch.StartNew();
        while (!Clean(record) && watch.Elapsed < limit) await Task.Delay(200);
        return Clean(record);
    }

    private static string ConnectionKey(Guid id) =>
        @"SYSTEM\CurrentControlSet\Control\Network\{4D36E972-E325-11CE-BFC1-08002BE10318}\" + id.ToString("B") + @"\Connection";

    private static async Task<string[]?> ReadRoutes(int index)
    {
        if (index <= 0) return null;
        var command = "$ErrorActionPreference='Stop'; Get-NetRoute -InterfaceIndex " + index + " | ForEach-Object { $_.DestinationPrefix + '|' + $_.NextHop + '|' + $_.RouteMetric }";
        var result = await PowerShell(command);
        return result?.Exit == 0 ? result.Value.Output.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries) : null;
    }

    private static Task<(int Exit, string Output)?> PowerShell(string command) => PowerShellWithTimeout(5,command);
    private static Task<(int Exit, string Output)?> PowerShellWithTimeout(int seconds,string command) =>
        RunWithTimeout(seconds,Path.Combine(Environment.SystemDirectory, "WindowsPowerShell", "v1.0", "powershell.exe"),
            "-NoProfile", "-NonInteractive", "-EncodedCommand", Convert.ToBase64String(Encoding.Unicode.GetBytes(command)));

    private static Task<(int Exit, string Output)?> Run(string executable, params string[] args) =>
        RunWithTimeout(Path.GetFileName(executable).Equals("tapctl.exe",StringComparison.OrdinalIgnoreCase)?25:5,executable,args);
    private static async Task<(int Exit, string Output)?> RunWithTimeout(int seconds,string executable, params string[] args)
    {
        var start = new ProcessStartInfo(executable) { UseShellExecute = false, CreateNoWindow = true,
            RedirectStandardOutput = true, RedirectStandardError = true };
        foreach (var arg in args) start.ArgumentList.Add(arg);
        using var process = Process.Start(start);
        if (process == null) return null;
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(seconds));
        var read = process.StandardOutput.ReadToEndAsync(timeout.Token);
        var errors = process.StandardError.ReadToEndAsync(timeout.Token);
        try
        {
            await process.WaitForExitAsync(timeout.Token);
            await errors;
            return (process.ExitCode, await read);
        }
        catch (OperationCanceledException)
        {
            if (!process.HasExited) process.Kill(entireProcessTree: true);
            return null;
        }
    }

    internal static int Index(NetworkInterface adapter) => adapter.GetIPProperties().GetIPv4Properties()?.Index ?? 0;

    internal static int Index(IPAddress address)
    {
        if (address.AddressFamily != AddressFamily.InterNetwork) return 0;
        return GetBestInterface(BitConverter.ToUInt32(address.GetAddressBytes()), out var index) == 0 ? index : 0;
    }

    [DllImport("iphlpapi.dll")]
    private static extern uint GetBestInterface(uint address, out int index);
}


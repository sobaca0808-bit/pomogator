using System.Net;

namespace Pomogator.Vpn;

internal sealed class TunEngineDiagnostic(IPAddress? peer = null, int port = 0, bool rawTransport = false)
{
    private readonly List<string> stages = new();
    internal string? Stages { get { lock (stages) return stages.Count == 0 ? null : "TCP до сервера из Xray · " + string.Join(" → ", stages); } }
    private readonly Dictionary<int,List<string>> flows = new();
    private string? detail;
    private int? exitCode;
    private readonly object startupLock = new();
    private string? firstError, firstSource, genericFailure;
    private string helperPhase = "helper-entry", processPhase = "not-started";
    private int pid, stdout, stderr;
    private bool stdoutEof, stderrEof;
    private string? helperFailure;

    internal void HelperStage(string stage) { lock(startupLock) helperPhase=stage; }
    internal void ProcessStage(string stage,int processId) { lock(startupLock) { processPhase=stage; pid=processId; } }
    internal void HelperError(Exception error)
    {
        lock(startupLock)
            helperFailure=error.GetType().Name+" 0x"+error.HResult.ToString("X8")+
                (error is System.ComponentModel.Win32Exception win ? " Win32="+win.NativeErrorCode : "");
    }

    // The pipes already exist. Never copy raw lines into a journal, even on a crash.
    internal void ReadStream(string source,string? line)
    {
        lock(startupLock)
        {
            if (line == null)
            {
                if(source=="stdout")stdoutEof=true;
                else if(source=="stderr")stderrEof=true;
                return;
            }
            if(source=="stdout")stdout++;
            else if(source=="stderr")stderr++;
            bool Has(string value)=>line.Contains(value,StringComparison.OrdinalIgnoreCase);
            var reason = Has("PMT_SYSTEM_TCP_PEER_ROUTE_UNKNOWN") ? "Windows TCP NAT: synthetic peer route not confirmed" :
                Has("PMT_SYSTEM_TCP_LISTENER_FAILED") ? "Windows TCP NAT: local listener failed" :
                Has("PMT_SYSTEM_TCP_ADDRESS_NOT_READY") ? "Windows TCP NAT: owned adapter address not ready" :
                Has("invalid memory address or nil pointer dereference") ? "Go runtime: nil pointer dereference" :
                Has("unexpected signal during runtime execution") ? "Go runtime: unexpected signal" :
                Has("concurrent map writes") ? "Go runtime: concurrent map writes" :
                Has("send on closed channel") ? "Go runtime: send on closed channel" :
                Has("index out of range") ? "Go runtime: index out of range" :
                Has("0xc0000005") && (Has("exception")||Has("signal")) ? "Windows exception 0xC0000005" :
                Has("address already in use") || Has("Only one usage of each socket address") ? "socket address already in use" :
                Has("access is denied") || Has("permission denied") ? "access denied" :
                Has("invalid TUN peer endpoint") || Has("invalid TUN transport protocol") ? "invalid TUN peer/transport" :
                Has("invalid TUN uplink interface index") || Has("TUN uplink interface unavailable") ? "TUN uplink interface unavailable" :
                Has("invalid TUN uplink source address") || Has("TUN source IPv4 is not preferred on the uplink") ? "invalid TUN source IPv4" :
                Has("FwpmFilterAdd") || Has("unable to block") ? "WFP filter installation failed" :
                Has("unable to set routes") ? "route installation failed" :
                Has("unable to set ips") ? "IPv4 assignment failed" :
                Has("unable to set DNS") ? "DNS assignment failed" :
                Has("unable to set metric and MTU") ? "metric/MTU assignment failed" :
                Has("unable to create") && Has("Wintun") ? "Wintun creation failed" :
                null;
            if(reason!=null && firstError==null){firstError=reason;firstSource=source;}
            if(genericFailure==null && (Has("panic:") || Has("fatal error:") || Has("failed to start") || Has("[Error]")))
                genericFailure=source+" · generic failure marker; unclassified body omitted";
        }
        Read(line);
    }
    internal string StartupReport
    {
        get { lock(startupLock) return
            $"B_STARTUP tcp_stack={ (WindowsSystem ? "windows-system" : "UNKNOWN") } helper={helperPhase} process={processPhase} xray_pid={pid} exit={exitCode?.ToString()??"UNKNOWN"} "+
            $"stdout_lines={stdout} stdout_eof={stdoutEof} stderr_lines={stderr} stderr_eof={stderrEof} "+
            $"first_error={firstError??"UNKNOWN"} source={firstSource??"UNKNOWN"} "+
            $"marker={genericFailure??"none"} helper_error={helperFailure??"none"}"; }
    }
    private int started, windowsSystem;
    internal bool WindowsSystem => Volatile.Read(ref windowsSystem) != 0;
    internal bool Started => Volatile.Read(ref started) != 0;
    private static readonly string[] Labels = [
        "маршрут контрольной пробы выбрал VLESS", "маршрут контрольной пробы отклонён",
        "сбой открытия исходящего сокета", "TLS или REALITY внешнего соединения",
        "сбой DNS-over-HTTPS", "сбой чтения или передачи VLESS", "исходящий сбой без уточнённой стадии",
        "TUN перехватил трафик к VPN-серверу, повторная отправка заблокирована",
        "открыт защищённый транспорт VLESS"
    ];
    private readonly int[] counters = new int[Labels.Length];
    private readonly TunSocketDiagnostic? sockets = peer == null ? null : new(peer, port, rawTransport);

    internal string[] TakeEvents() => TakeEvents(out _);

    internal string[] TakeEvents(out TunDialDenial[] denials)
    {
        var result = new List<string>();
        for (var i = 0; i < counters.Length; i++)
        {
            var count = Interlocked.Exchange(ref counters[i], 0);
            if (count > 0) result.Add(Labels[i] + " × " + count);
        }
        lock (flows)
        {
            foreach (var flow in flows) result.Add($"FLOW/{flow.Key}/" + string.Join(" → ", flow.Value));
            flows.Clear();
        }
        denials = [];
        if (sockets != null) result.AddRange(sockets.TakeEvents(out denials));
        return result.ToArray();
    }

    internal void Read(string line)
    {
        if (line == "PMT_TCP_STACK windows-system") { Interlocked.Exchange(ref windowsSystem, 1); return; }
        if (line.StartsWith("PMT_FLOW ", StringComparison.Ordinal))
        {
            var f=line.Split(' ');
            if(f.Length!=3 || !ushort.TryParse(f[1],out var n) || n==0 ||
                f[2] is not ("dispatch" or "dispatch-up" or "dispatch-down" or "stack-write-error" or
                    "system-accept" or "win-ack-first" or "tun-submitted" or "tun-repeat" or "tun-closed" or "tun-ring-full" or "tun-alloc-failed" or "win-data" or "win-syn" or "win-fin" or "win-rst" or "tun-data" or "tun-syn" or "tun-fin" or "tun-rst")) return;
            lock(flows)
            {
                if(!flows.TryGetValue(n,out var list))
                {
                    if(flows.Count>=8) return;
                    flows[n]=list=new();
                }
                if(!list.Contains(f[2])) list.Add(f[2]);
            }
            return;
        }
        if (line.StartsWith("PMT_STAGE ", StringComparison.Ordinal))
        {
            var fields = line.Split(' ');
            if (fields.Length != 3) return;
            var stage = fields[1] switch { "adapter" => "Wintun", "routes" => "маршруты", "address" => "IPv4", "metric" => "метрика и MTU",
                "dns" => "DNS", "filters" => "фильтры TUN", _ => null };
            if (System.Text.RegularExpressions.Regex.IsMatch(fields[1], @"^WFP/[0-9]{1,20}/(IN|OUT)[46]/(permit|block)/[0-9]{1,3}/[0-9]{1,3}$"))
                stage = fields[1];
            var status = fields[2] switch { "OK" => "доступен", "DENIED" => "10013", "TIMEOUT" => "тайм-аут", "ERROR" => "ошибка", _ => null };
            if (fields[1] is "tuple" or "image" or "native" or "removed")
            {
                stage = "Контроль " + fields[1];
                if (fields[1] != "removed" && fields[2] == "DENIED") status = "совпадение";
            }
            if (fields[1] == "previous") { stage = "Старое правило"; if (fields[2] == "DENIED") status = "отказ 10013"; }
            lock (stages) if (stage != null && status != null && stages.Count < 96) stages.Add(stage + " " + status);
            return;
        }
        sockets?.Read(line);
        if (line.Contains("core: Xray ", StringComparison.Ordinal) && line.EndsWith(" started", StringComparison.Ordinal))
            Interlocked.Exchange(ref started, 1);
        bool Has(string fragment) => line.Contains(fragment, StringComparison.OrdinalIgnoreCase);
        var known = Has("invalid TUN peer endpoint") || Has("invalid TUN transport protocol") ? "проверка адреса, порта и транспорта VPN-сервера" :
            Has("invalid TUN uplink interface index") || Has("TUN uplink interface unavailable") ? "проверка исходящего интерфейса Windows" :
            Has("invalid TUN uplink source address") || Has("TUN source IPv4 is not preferred on the uplink") ? "проверка исходного IPv4 на выбранном интерфейсе" :
            Has("FwpmFilterAdd") || Has("unable to block") ? "установка временной защиты TUN в WFP" :
            Has("unable to set routes") ? "установка маршрутов" :
            line.Contains("unable to set ips", StringComparison.OrdinalIgnoreCase) ? "назначение IPv4" :
            line.Contains("unable to set DNS", StringComparison.OrdinalIgnoreCase) ? "назначение DNS" :
            line.Contains("unable to set metric and MTU", StringComparison.OrdinalIgnoreCase) ? "назначение метрики и MTU" :
            line.Contains("unable to create", StringComparison.OrdinalIgnoreCase) &&
                line.Contains("Wintun", StringComparison.OrdinalIgnoreCase) ? "создание адаптера Wintun" : null;
        if (known != null) Volatile.Write(ref detail, known);

        if (Has("Hit route rule: [pmt-control-vless]")) Interlocked.Increment(ref counters[0]);
        if (Has("Hit route rule: [pmt-control-block]")) Interlocked.Increment(ref counters[1]);
        if (Has("transport/internet/tcp: failed to dial to dest"))
            Interlocked.Increment(ref counters[2]);
        if (Has("app/proxyman/outbound: failed to process outbound traffic") &&
            (Has("REALITY:") || Has("x509:") || Has("tls:")))
            Interlocked.Increment(ref counters[3]);
        if (Has("failed to retrieve response for") || Has("failed to handle DOH response") || Has("failed to lookup IP"))
            Interlocked.Increment(ref counters[4]);
        if (Has("failed to decode response header") || Has("failed to transfer request payload") ||
            Has("failed to transfer response payload"))
            Interlocked.Increment(ref counters[5]);
        if (Has("failed to process outbound traffic") || Has("failed to find an available destination"))
            Interlocked.Increment(ref counters[6]);
        if (Has("Hit route rule: [pmt-peer-reentry]")) Interlocked.Increment(ref counters[7]);
        if (Has("proxy/vless/outbound: tunneling request to")) Interlocked.Increment(ref counters[8]);
    }

    internal void Exited(int code) => exitCode = code;

    internal string? Description
    {
        get
        {
            var stage = Volatile.Read(ref detail);
            return (exitCode, stage) switch
            {
                (int code, not null) => $"Xray TUN завершился с кодом {code}. Последняя распознанная ошибка ядра: {stage}.",
                (int code, null) => $"Xray TUN завершился с кодом {code}. Причина завершения ядром не подтверждена.",
                (null, not null) => $"Последняя распознанная ошибка Xray TUN: {stage}.",
                _ => null
            };
        }
    }
}

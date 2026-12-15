using System.Net;

namespace Pomogator.Vpn;

internal sealed class TunEngineDiagnostic(IPAddress? peer = null, int port = 0, bool rawTransport = false)
{
    private readonly List<string> stages = new();
    internal string? Stages { get { lock (stages) return stages.Count == 0 ? null : "TCP до сервера из Xray · " + string.Join(" → ", stages); } }
    private readonly Dictionary<int,List<string>> flows = new();
    private string? detail;
    private int? exitCode;
    private int started;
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
        if (line.StartsWith("PMT_FLOW ", StringComparison.Ordinal))
        {
            var f=line.Split(' ');
            if(f.Length!=3 || !ushort.TryParse(f[1],out var n) || n==0 ||
                f[2] is not ("dispatch" or "dispatch-up" or "dispatch-down" or "stack-write-error" or
                    "win-ack-first" or "tun-submitted" or "tun-repeat" or "tun-closed" or "tun-ring-full" or "tun-alloc-failed" or "win-data" or "win-syn" or "win-fin" or "win-rst" or "tun-data" or "tun-syn" or "tun-fin" or "tun-rst")) return;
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

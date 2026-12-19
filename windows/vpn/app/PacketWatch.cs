using System.Text.Json;
using System.Buffers.Binary;
using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.IO;
using System.Net;
using System.Runtime.InteropServices;
using System.Xml.Linq;

namespace Pomogator.Vpn;

// Short, opt-in observation in the elevated worker. No paths or commands from IPC.
internal sealed class PacketWatch(string target,int remotePort, Guid? sessionId=null, int expectedIndex=0) : IDisposable
{
    readonly string tag="PMT"+Guid.NewGuid().ToString("N")[..9];
    readonly string path=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "PMT-"+Guid.NewGuid().ToString("N")+".etl");
    bool installed, running;
    bool Strict => sessionId.HasValue;
    bool startAttempted;
    TraceOwner? finalTrace;
    internal bool Clean {get; private set;}
    internal bool RawAbsent => !File.Exists(path);
#if PACKET_TESTS
    internal bool SmallLogControl { get; init; }
#endif
    Dictionary<uint,string> components=new();
    readonly HashSet<uint> adapterIds=new();
    string baseline="";
    readonly Stopwatch age=new();
    internal bool Expired=>running && age.Elapsed.TotalSeconds>15;
    static string Run(params string[] args)
    {
        var info=new ProcessStartInfo(Path.Combine(Environment.SystemDirectory,"pktmon.exe"))
            {UseShellExecute=false,CreateNoWindow=true,RedirectStandardOutput=true,RedirectStandardError=true};
        foreach(var arg in args)info.ArgumentList.Add(arg);
        using var p=Process.Start(info)!;
        var output=p.StandardOutput.ReadToEndAsync();
        var error=p.StandardError.ReadToEndAsync();
        if(!p.WaitForExit(6000)){p.Kill();throw new TimeoutException();}
        if(p.ExitCode!=0 || !string.IsNullOrWhiteSpace(error.Result))throw new IOException();
        return output.Result.Trim();
    }
    static string ListFilters()=>Run("filter","list");
    string own="";
    internal string Start()
    {
        try
        {
            try
            {
                var layout=Run("list","--json");
                // Keep bindings for the Wintun adapter even if no packet event matches.
                var nic=Strict?TunWindows.Find(sessionId!.Value):System.Net.NetworkInformation.NetworkInterface.GetAllNetworkInterfaces()
                    .FirstOrDefault(n=>n.Name.StartsWith("PmtVpn-",StringComparison.Ordinal) &&
                        n.GetIPProperties().UnicastAddresses.Any(u=>u.Address.ToString()==TunConfig.Address));
                components=PacketComponents.Read(layout,nic?.GetIPProperties().GetIPv4Properties()?.Index,adapterIds);
            }
            catch { components.Clear(); adapterIds.Clear(); }
            if(Strict && (expectedIndex<=0 || TunWindows.Find(sessionId!.Value) is not { } exact || TunWindows.Index(exact)!=expectedIndex || adapterIds.Count==0))
                return "PktMon · компонент текущего Wintun не подтверждён";
            if(Strict && TraceOwner.All().Any(x=>x.IsPktMon)) return "PktMon · чужой сеанс уже работает";
            // Small circular ETL files lost whole portions of short successful TCP traces in CI.
            if(new DriveInfo(Path.GetPathRoot(path)!).AvailableFreeSpace<512L*1024*1024)
                return "PktMon · недостаточно свободного места для временной записи";
            baseline=ListFilters();
            var state=Run("status");
            if(baseline.Length==0 || baseline.Any(char.IsDigit) || baseline.Length>180 ||
                state.Length==0 || state.Any(char.IsDigit) || state.Length>160)
                return "PktMon · занято или состояние неизвестно, пропуск";
            if(Strict)installed=true; // Recover partial add only if unique tag is sole filter.
            Run("filter","add",tag,"-i",target,"-t","TCP","-p",remotePort.ToString());
            installed=true;
            var listing=ListFilters();
            if(!listing.Contains(tag) || listing.Split('\n').Count(l=>l.TrimStart().FirstOrDefault() is >= '0' and <= '9')!=1)
                return "PktMon · изменён список фильтров, запуск отменён";
            own=listing;
            string size="256";
#if PACKET_TESTS
            if(SmallLogControl)size="8";
#endif
            startAttempted=true;
            Run("start","--capture","--pkt-size","54","--file-name",path,"--file-size",size);
            running=true;
            age.Start();
            Thread.Sleep(350);
            if(Strict && TraceOwner.Own(path)==null){running=false;return "PktMon · собственная запись не подтверждена";}
            return "PktMon · начата запись "+target+":"+remotePort;
        }
        catch {return "PktMon · запуск недоступен";}
        finally {if(!running)Dispose();}
    }
    bool Cleanup()
    {
        try
        {
            if(Strict)return StrictCleanup();
            if(running){Run("stop");running=false;}
            if(installed)
            {
                // Older Windows removes all filters, even with a name. Never remove a foreign list.
                if(own.Length==0 || ListFilters()!=own)return false;
                Run("filter","remove");
                installed=false;
                if(ListFilters()!=baseline)return false;
            }
            return true;
        }
        catch {return false;}
    }
    bool StrictCleanup()
    {
        if(startAttempted)
        {
            var current=TraceOwner.Own(path);
            if(current!=null)
            {
                finalTrace=current;
                Run("stop");
                if(TraceOwner.Own(path)!=null)return false;
            }
            running=false;
        }
        if(installed)
        {
            var list=ListFilters();
            if(list==baseline){installed=false;return true;}
            // Old PktMon can remove every filter. Refuse when anything other than our tag is present.
            if(!list.Contains(tag) || list.Split('\n').Count(l=>l.TrimStart().FirstOrDefault() is >= '0' and <= '9')!=1 ||
                own.Length!=0 && list!=own || TraceOwner.All().Any(x=>x.IsPktMon) || ListFilters()!=list)return false;
            Run("filter","remove");installed=false;
            return ListFilters()==baseline;
        }
        return true;
    }
    internal string Finish(int localPort) => Finish(localPort,out _);
    internal string Finish(int localPort,out bool verified)
    {
        verified=false;
        bool capture=running;
        if(!Cleanup())return "PktMon · очистка не подтверждена, проверьте состояние монитора";
        if(!capture || localPort<=0)return "PktMon · нет сопоставленной записи";
        try
        {
            using var reader=new EventLogReader(new EventLogQuery(path,PathType.FilePath));
            var evidence=new TcpEvidence(components,adapterIds);
            int records=0,decoded=0;
            for(int i=0;i<20000;i++)
            {
                using var ev=reader.ReadEvent();
                if(ev==null)break;
                records++;
                if(ev.ProviderName!="Microsoft-Windows-PktMon")continue;
                var xml=XElement.Parse(ev.ToXml());
                var fields=xml.Descendants().Where(x=>x.Name.LocalName=="Data" && x.Attribute("Name")!=null)
                    .ToDictionary(x=>(string)x.Attribute("Name")!,x=>x.Value);
                if(!fields.TryGetValue("Payload",out var hex)) continue;
                uint Number(string key)=>uint.TryParse(fields.GetValueOrDefault(key),out var n)?n:0;
                decoded++;
                ulong.TryParse(fields.GetValueOrDefault("PktGroupId"),out var group);
                evidence.Accept(Convert.FromHexString(hex),target,remotePort,localPort,
                    Number("ComponentId"),Number("DropReason"),Number("DropLocation"),ev.TimeCreated,group,Number("EdgeId"));
            }
            verified=Strict && records<20000 && finalTrace is { EventsLost:0, LogBuffersLost:0, RealTimeBuffersLost:0 } && evidence.ConfirmedWintunFlow();
            var report=evidence.Report(localPort,records,decoded,records==20000);
            if(Strict)report+="\nEXAMPLE_PATH "+(verified?"MATCH":"UNKNOWN")+" · ETW "+(finalTrace==null?"потери неизвестны":$"EventsLost={finalTrace.EventsLost}, LogBuffersLost={finalTrace.LogBuffersLost}, RealTimeBuffersLost={finalTrace.RealTimeBuffersLost}");
            return report;
        }
        catch(Exception ex){return "PktMon · ошибка чтения ETL "+ex.GetType().Name;}
        finally { Dispose(); }
    }
    public void Dispose()
    {
        Clean=Cleanup();
        if(!running && (!Strict||Clean))try{File.Delete(path);}catch{Clean=false;}
        if(!RawAbsent)Clean=false;
    }
}

internal static class PacketComponents
{
    // Do not export the full inventory, binding properties, interface GUIDs or MAC addresses.
    internal static Dictionary<uint,string> Read(string json,int? ifIndex=null,HashSet<uint>? bindings=null)
    {
        using var doc=JsonDocument.Parse(json);
        var map=new Dictionary<uint,string>();
        void Visit(JsonElement value)
        {
            if(value.ValueKind==JsonValueKind.Array){foreach(var item in value.EnumerateArray())Visit(item);return;}
            if(value.ValueKind!=JsonValueKind.Object)return;
            if(value.TryGetProperty("Id",out var key) && key.ValueKind==JsonValueKind.Number &&
                key.TryGetUInt32(out uint id) && value.TryGetProperty("Name",out var n))
            {
                if(ifIndex>0 && value.TryGetProperty("Properties",out var props) && props.ValueKind==JsonValueKind.Array)
                    foreach(var prop in props.EnumerateArray())
                        if(prop.TryGetProperty("Name",out var keyName) &&
                            keyName.GetString() is "ifIndex" or "Miniport ifIndex" &&
                            prop.TryGetProperty("Value",out var val) && int.TryParse(val.ToString(),out var idx) && idx==ifIndex)
                            bindings?.Add(id);
                string Clean(string field)
                {
                    if(!value.TryGetProperty(field,out var v) || v.ValueKind!=JsonValueKind.String)return "";
                    var label=v.GetString()??"";
                    if(label.Contains("://") || label.Contains('@') || label.Contains('\\'))return "[скрыто]";
                    return new string(label.Where(c=>!char.IsControl(c)).Take(64).ToArray());
                }
                var name=string.Join("/",new[]{Clean("Name"),Clean("DriverName"),Clean("Type")}.Where(s=>s.Length>0));
                if(name.Length>0 && map.TryGetValue(id,out var prior) && prior!=name)
                    name=prior.Contains(name,StringComparison.Ordinal)?prior:prior+" | "+name;
                if(name.Length>0)map[id]=name[..Math.Min(name.Length,160)];
            }
            foreach(var child in value.EnumerateObject())
                if(child.Name is not ("Properties" or "Counters"))Visit(child.Value);
        }
        Visit(doc.RootElement);
        return map;
    }
}

internal sealed class TcpEvidence
{
    readonly record struct Sample(DateTime? Time,uint Component,ulong Group,uint Edge,bool Back,uint Seq,
        uint Ack,byte Flags,int Length,uint Reason,uint Location);
    readonly List<Sample> samples=new();
    readonly Dictionary<uint,string> names;
    readonly HashSet<uint> bindings;
    internal TcpEvidence(Dictionary<uint,string>? names=null,HashSet<uint>? bindings=null)
    {
        this.names=names??new();
        this.bindings=bindings??new();
    }
    internal void Accept(ReadOnlySpan<byte> b,string remote,int remotePort,int localPort,uint component,uint reason,uint location,
        DateTime? timestamp=null,ulong group=0,uint edge=0)
    {
        if(b.Length>=34 && b[12]==8 && b[13]==0 && (b[14]>>4)==4)b=b[14..];
        if(b.Length<40 || b[0]>>4!=4 || b[9]!=6 || (BinaryPrimitives.ReadUInt16BigEndian(b[6..])&0x3fff)!=0)return;
        int ip=(b[0]&15)*4;
        if(ip<20 || ip+20>b.Length)return;
        var t=b[ip..];
        var src=new IPAddress(b[12..16]).ToString();
        var dst=new IPAddress(b[16..20]).ToString();
        int a=BinaryPrimitives.ReadUInt16BigEndian(t), z=BinaryPrimitives.ReadUInt16BigEndian(t[2..]);
        bool back=src==remote && dst==TunConfig.Address && a==remotePort && z==localPort;
        if(!back && !(src==TunConfig.Address && dst==remote && a==localPort && z==remotePort))return;
        int h=(t[12]>>4)*4, data=BinaryPrimitives.ReadUInt16BigEndian(b[2..])-ip-h;
        if(h<20 || data<0)return;
        samples.Add(new(timestamp?.ToUniversalTime(),component,group,edge,back,
            BinaryPrimitives.ReadUInt32BigEndian(t[4..]),BinaryPrimitives.ReadUInt32BigEndian(t[8..]),t[13],data,reason,location));
    }
    // Only the exact four-tuple was admitted by Accept. Require packet events on
    // the mapped adapter itself, a unique initial SYN and the matching SYN-ACK.
    internal bool ConfirmedWintunFlow()
    {
        var seen=samples.Where(x=>bindings.Contains(x.Component)&&x.Time.HasValue).OrderBy(x=>x.Time).ToArray();
        var syn=seen.Where(x=>!x.Back&&(x.Flags&0x12)==0x02).ToArray();
        if(syn.Length==0 || syn.Select(x=>x.Seq).Distinct().Count()!=1)return false;
        var synAck=seen.FirstOrDefault(x=>x.Back&&(x.Flags&0x12)==0x12&&x.Ack==unchecked(syn[0].Seq+1)&&x.Time>=syn[0].Time);
        if(!synAck.Time.HasValue)return false;
        return seen.Any(x=>!x.Back&&x.Length>0&&(x.Flags&4)==0&&x.Time>=synAck.Time) &&
               seen.Any(x=>x.Back&&x.Length>0&&(x.Flags&4)==0&&x.Time>=synAck.Time);
    }
    internal string Report(int port,int records=0,int decoded=0,bool limit=false)
    {
        var ordered=samples.OrderBy(x=>x.Time).ToArray();
        int first=Array.FindIndex(ordered,x=>x.Back && x.Length>0 && (x.Flags&6)==0);
        Sample segment=first<0?default:ordered[first];
        uint end=unchecked(segment.Seq+(uint)segment.Length);
        bool Same(Sample s)=>first>=0 && s.Back && s.Seq==segment.Seq && s.Length==segment.Length && (s.Flags&6)==0;
        bool Confirms(Sample s)=>!s.Back && (s.Flags&22)==16 && unchecked((int)(s.Ack-end))>=0;
        bool Alert(Sample s)=>(s.Flags&4)!=0 || s.Reason!=0 || s.Location!=0;
        int ack=first<0?-1:Array.FindIndex(ordered,first+1,Confirms);
        int reset=Array.FindIndex(ordered,x=>(x.Flags&4)!=0);
        int drop=Array.FindIndex(ordered,x=>x.Reason!=0||x.Location!=0);
        string side(Sample s)=>s.Back?"к Windows":"из Windows";
        var lines=new List<string>{
            $"PktMon · порт {port} · ETL {records} · заголовков {decoded} · совпадений {ordered.Length} · предел {limit}",
            $"SYN {ordered.Any(x=>(x.Flags&2)!=0)} · ответ с данными {first>=0} · ACK наблюдаемого ответа {ack>=0} · RST {(reset<0?"не виден":side(ordered[reset]))} · Drop потока {(drop<0?"не виден":"reason="+ordered[drop].Reason)}"
        };
        if(first>=0)lines.Add($"Первый видимый ответ SEQ [{segment.Seq},{end}) LEN={segment.Length}. Повторы с тем же диапазоном возможны.");
        else lines.Add("Нет сопоставленного ответа. ACK данных оценить нельзя.");
        var ids=ordered.Where(Same).Select(x=>x.Component)
            .Concat(ack>=0?new[]{ordered[ack].Component}:Array.Empty<uint>())
            .Concat(ordered.Where(Alert).Select(x=>x.Component)).Concat(bindings).Distinct().ToArray();
        foreach(var id in ids.Take(8))lines.Add($"C{id}{(bindings.Contains(id)?" (IF Wintun)":"")}={names.GetValueOrDefault(id,"имя недоступно")}");
        var indexes=Enumerable.Range(0,ordered.Length).Where(i=>Same(ordered[i])||Alert(ordered[i])||i==ack).ToArray();
        var keep=new[]{first,ack,reset,drop}.Where(i=>i>=0).Concat(indexes).Distinct().Take(15).OrderBy(i=>i);
        var events=new List<string>();
        foreach(var i in keep)
        {
            var s=ordered[i];
            string a=(s.Flags&16)!=0?s.Ack.ToString():"-";
            var role=Same(s)?"DATA":i==ack?"ACK":"FLOW";
            events.Add($"{role} {s.Time:yyyy-MM-dd HH:mm:ss.fffffff}Z C{s.Component}/{s.Edge} G{s.Group} {side(s)} SEQ={s.Seq} LEN={s.Length} ACK={a} RST={(s.Flags&4)!=0} reason={s.Reason} location={s.Location}");
        }
        // Keep space for the pipe envelope and preserve the first ACK, reset and drop.
        var result=string.Join("\n",lines.Concat(events));
        while(JsonSerializer.SerializeToUtf8Bytes(result).Length>6700)
        {
            if(lines.Count>3)lines.RemoveAt(lines.Count-1);
            else if(events.Count>0)events.RemoveAt(events.Count-1);
            else break;
            result=string.Join("\n",lines.Concat(events));
        }
        if(lines.Count<3+ids.Length || events.Count<indexes.Length)result+="\nСводка ограничена по объёму.";
        return result;
    }
}

// Existing PktMon capture ownership, not a second capture. QueryAllTracesW
// provides the exact log path and loss counters on Windows x64.
internal sealed record TraceOwner(string Name,string Path,uint EventsLost,uint LogBuffersLost,uint RealTimeBuffersLost)
{
    internal bool IsPktMon => Name.Contains("PktMon",StringComparison.OrdinalIgnoreCase);
    [DllImport("advapi32.dll",CharSet=CharSet.Unicode)]
    static extern uint QueryAllTracesW([In,Out] IntPtr[] entries,uint count,out uint used);
    internal static TraceOwner? Own(string file)=>All().SingleOrDefault(x=>x.Path.Equals(file,StringComparison.OrdinalIgnoreCase));
    internal static List<TraceOwner> All()
    {
        var buffers=new IntPtr[128];
        try
        {
            for(int i=0;i<buffers.Length;i++)
            {
                var p=buffers[i]=Marshal.AllocHGlobal(8320);
                Marshal.Copy(new byte[8320],0,p,8320);
                Marshal.WriteInt32(p,0,8320);Marshal.WriteInt32(p,112,4224);Marshal.WriteInt32(p,116,128);
            }
            uint error=QueryAllTracesW(buffers,(uint)buffers.Length,out var n);
            if(error!=0||n>buffers.Length)throw new IOException("ETW inventory unavailable.");
            return buffers.Take((int)n).Select(p=>{
                string Get(int offset)
                {
                    int i=Marshal.ReadInt32(p,offset);
                    if(i<120||i>=8318)return "";
                    return (Marshal.PtrToStringUni(p+i,Math.Min(2048,(8320-i)/2))??"").Split('\0')[0];
                }
                return new TraceOwner(Get(116),Get(112),(uint)Marshal.ReadInt32(p,88),(uint)Marshal.ReadInt32(p,96),(uint)Marshal.ReadInt32(p,100));
            }).ToList();
        }
        finally {foreach(var p in buffers)if(p!=IntPtr.Zero)Marshal.FreeHGlobal(p);}
    }
}

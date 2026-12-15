using System.Buffers.Binary;
using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.IO;
using System.Net;
using System.Xml.Linq;

namespace Pomogator.Vpn;

// Short, opt-in observation in the elevated worker. No paths or commands from IPC.
internal sealed class PacketWatch(string target,int remotePort) : IDisposable
{
    readonly string tag="PMT"+Guid.NewGuid().ToString("N")[..9];
    readonly string path=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "PMT-"+Guid.NewGuid().ToString("N")+".etl");
    bool installed, running;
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
            baseline=ListFilters();
            var state=Run("status");
            if(baseline.Length==0 || baseline.Any(char.IsDigit) || baseline.Length>180 ||
                state.Length==0 || state.Any(char.IsDigit) || state.Length>160)
                return "PktMon · занято или состояние неизвестно, пропуск";
            Run("filter","add",tag,"-i",target,"-t","TCP","-p",remotePort.ToString());
            installed=true;
            var listing=ListFilters();
            if(!listing.Contains(tag) || listing.Split('\n').Count(l=>l.TrimStart().FirstOrDefault() is >= '0' and <= '9')!=1)
                return "PktMon · изменён список фильтров, запуск отменён";
            own=listing;
            Run("start","--capture","--pkt-size","54","--file-name",path,"--file-size","8");
            running=true;
            age.Start();
            Thread.Sleep(350);
            return "PktMon · начата запись "+target+":"+remotePort;
        }
        catch {return "PktMon · запуск недоступен";}
        finally {if(!running)Dispose();}
    }
    bool Cleanup()
    {
        try
        {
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
    internal string Finish(int localPort)
    {
        bool capture=running;
        if(!Cleanup())return "PktMon · очистка не подтверждена, проверьте состояние монитора";
        if(!capture || localPort<=0)return "PktMon · нет сопоставленной записи";
        try
        {
            using var reader=new EventLogReader(new EventLogQuery(path,PathType.FilePath));
            var evidence=new TcpEvidence();
            for(int i=0;i<20000;i++)
            {
                using var ev=reader.ReadEvent();
                if(ev==null)break;
                if(ev.ProviderName!="Microsoft-Windows-PktMon")continue;
                var xml=XElement.Parse(ev.ToXml());
                var fields=xml.Descendants().Where(x=>x.Name.LocalName=="Data" && x.Attribute("Name")!=null)
                    .ToDictionary(x=>(string)x.Attribute("Name")!,x=>x.Value);
                if(!fields.TryGetValue("Payload",out var hex)) continue;
                uint Number(string key)=>uint.TryParse(fields.GetValueOrDefault(key),out var n)?n:0;
                evidence.Accept(Convert.FromHexString(hex),target,remotePort,localPort,
                    Number("ComponentId"),Number("DropReason"),Number("DropLocation"));
            }
            return evidence.Report(localPort);
        }
        catch(Exception ex){return "PktMon · ошибка чтения ETL "+ex.GetType().Name;}
        finally { Dispose(); }
    }
    public void Dispose()
    {
        Cleanup();
        if(!running)try{File.Delete(path);}catch{}
    }
}

internal sealed class TcpEvidence
{
    uint? end;
    bool ack,syn;
    readonly HashSet<uint> components=new();
    readonly HashSet<string> drops=new(),resets=new();
    internal void Accept(ReadOnlySpan<byte> b,string remote,int remotePort,int localPort,uint component,uint reason,uint location)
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
        var direction=back?"к Windows":"из Windows";
        if(reason!=0 && drops.Count<6)drops.Add($"{direction} component={component} reason={reason} location={location}");
        if((t[13]&4)!=0){resets.Add(direction);return;}
        if((t[13]&2)!=0){syn=true;return;}
        int h=(t[12]>>4)*4, data=BinaryPrimitives.ReadUInt16BigEndian(b[2..])-ip-h;
        if(h<20 || data<0)return;
        if(back && data>0)
        {
            end??=unchecked(BinaryPrimitives.ReadUInt32BigEndian(t[4..])+(uint)data);
            if(components.Count<20)components.Add(component);
        }
        if(!back && end.HasValue && (t[13]&16)!=0 && unchecked((int)(BinaryPrimitives.ReadUInt32BigEndian(t[8..])-end.Value))>=0)ack=true;
    }
    internal string Report(int port)=>$"PktMon · порт {port} · SYN {syn} · ответ с данными {end.HasValue} · компоненты {string.Join(",",components)} · ACK наблюдаемого ответа {ack} · RST {string.Join(",",resets.DefaultIfEmpty("не виден"))} · Drop {string.Join(", ",drops.DefaultIfEmpty("не виден"))}";
}

#if TUN_AB_UI
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Security;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Pomogator.Vpn;

// Runner-only, not compiled into the field client. No real profile or VLESS server.
// The transport is a scoped raw TCP relay to ONE public TLS endpoint, not a VPN.
// All TUN input is blackholed. No public listening socket or unscoped freedom outbound.
internal static class Wfp006Stand
{
    private static IPAddress Peer = IPAddress.None;
    private const string Host = "httpbin.org";
    private static string Stamp => $"utc={DateTimeOffset.UtcNow:O} qpc={Stopwatch.GetTimestamp()} hz={Stopwatch.Frequency}";

    internal static async Task<int> Run(string dir)
    {
        if(Environment.GetEnvironmentVariable("GITHUB_ACTIONS")!="true" ||
           Environment.GetEnvironmentVariable("RUNNER_ENVIRONMENT")!="github-hosted" ||
           Environment.GetEnvironmentVariable("PMT_WFP006_STAND")!="1" || !TunWindows.Administrator()) return 90;
        Directory.CreateDirectory(dir);
        var report=Path.Combine(dir,"RESULT.txt");
        void Note(string line) => File.AppendAllText(report,Stamp+" "+line+Environment.NewLine);
        async Task Gate(string name, CancellationToken token)
        {
            File.WriteAllText(Path.Combine(dir,name+".tmp"),Stamp);
            File.Move(Path.Combine(dir,name+".tmp"),Path.Combine(dir,name+".txt"));
            using var timeout=CancellationTokenSource.CreateLinkedTokenSource(token);
            timeout.CancelAfter(TimeSpan.FromSeconds(25));
            while(!File.Exists(Path.Combine(dir,name+"-RELEASE.txt")))
                await Task.Delay(50,timeout.Token);
        }
        using var limit=new CancellationTokenSource(TimeSpan.FromSeconds(155));
        var token=limit.Token;
        TunRecovery? record=null;
        Xray? engine=null;
        TunConsole? console=null;
        bool clean=false,success=false,armed=false;
        FileStream? instance=null;
        try
        {
            Peer=(await Dns.GetHostAddressesAsync(Host,AddressFamily.InterNetwork,token))
                .First(x=>x.GetAddressBytes() is var b && !IPAddress.IsLoopback(x) &&
                    b[0]!=0 && b[0]!=10 && b[0]!=127 && b[0]<224 &&
                    !(b[0]==169&&b[1]==254) && !(b[0]==192&&b[1]==168) && !(b[0]==172&&b[1]>=16&&b[1]<=31));
        }
        catch(Exception ex){Note("BASELINE_DNS_UNKNOWN "+Describe(ex));return 3;}
        var diagnostic=new TunEngineDiagnostic(Peer,443,true);
        try
        {
            instance=LocalData.Lock(); // same initialization and exclusion as the normal UI
            if(File.Exists(LocalData.TunRecovery)||TunWindows.OtherVpn()||SystemProxy.AnyInUse())
                throw new InvalidOperationException("Stand is not clean");
            var snapshot=TunWindows.Capture(Peer);
            IPAddress source;
            using(var socket=new Socket(AddressFamily.InterNetwork,SocketType.Stream,ProtocolType.Tcp))
            {
                using var connect=CancellationTokenSource.CreateLinkedTokenSource(token);
                connect.CancelAfter(TimeSpan.FromSeconds(8));
                await socket.ConnectAsync(Peer,443,connect.Token);
                source=((IPEndPoint)socket.LocalEndPoint!).Address;
            }
            if(!snapshot.HasSource(source))throw new InvalidOperationException("Source mismatch");
            var uplink=TunWindows.UplinkName(snapshot,source);
            var id=Guid.NewGuid();
            var image=Path.Combine(AppContext.BaseDirectory,TunConfig.Executable);
            var pre=Endpoint();
            using(var reference=await Xray.StartAsync(image,Config(id,source,uplink,pre,pre.Port,false),pre.Port,
                token,WindowsLifetime.Attach,WindowsLifetime.OwnsLoopback,startupSeconds:15))
            {
                if(!await Delayed(pre,reference.ProcessId,"BEFORE",Note,null,token))throw new InvalidOperationException("No delayed external HTTPS baseline");
            }
            if(!TunWindows.MatchesBaseline(snapshot,TunWindows.Capture(Peer)))throw new InvalidOperationException("Baseline changed");
            record=new TunRecovery(id,Peer.ToString(),snapshot with {SourceIpv4=source.ToString()},TunConfig.Routes(Peer),
                DeviceLaunchAttempted:true,UseTap:true);
            if(!TunWindows.Vacant(record with {DeviceLaunchAttempted=false}))throw new InvalidOperationException("Adapter not vacant");
            diagnostic.HelperStage("arm-recovery");
            LocalData.Save(LocalData.TunRecovery,record);
            armed=true;
            diagnostic.HelperStage("tap-create");
            record=await TunWindows.CreateTap(record,token);
            LocalData.Save(LocalData.TunRecovery,record);
            var active=Endpoint();
            int ready;
            do{ready=Xray.FreePort();}while(ready==active.Port);
            diagnostic.HelperStage("native-start");
            console=new TunConsole();
            engine=await Xray.StartAsync(image,Config(id,source,uplink,active,ready,true),ready,token,
                WindowsLifetime.Attach,WindowsLifetime.OwnsLoopback,inheritConsole:true,startupSeconds:30,
                diagnosticStream:diagnostic.ReadStream,startupStage:diagnostic.ProcessStage,startupExit:diagnostic.Exited,
                tunEgress:new TunEgress(new IPEndPoint(Peer,443),source,snapshot.Uplink),stageTcp:true,filterLab:false,tapGuid:record.TapGuid);
            var observed=await TunReadiness.Wait(()=>{
                var state=TunWindows.Observe(record);
                return state.Ready && (!diagnostic.Started||!diagnostic.Tap||!diagnostic.GVisor)
                    ?state with {ErrorCode="TUN_ENGINE_NOT_READY"}:state;
            },()=>engine.Running,TimeSpan.FromSeconds(20),TimeSpan.FromMilliseconds(200),token);
            Note(diagnostic.StartupReport);
            if(!observed.Ready || record.PnpInstanceId==null || TunWindows.CapturePnpInstance(record)!=record.PnpInstanceId)
                throw new InvalidOperationException("TAP readiness or identity unconfirmed");
            // Internal gate data only. Never uploaded.
            File.WriteAllText(Path.Combine(dir,"PRIVATE.json"),JsonSerializer.Serialize(new{
                pid=engine.ProcessId,source=source.ToString(),peer=Peer.ToString(),port=443,host=Host,
                uplink=snapshot.Uplink,tap=observed.Index,alias=observed.Alias}));
            Note($"ACTIVE tap_if={observed.Index} uplink_if={snapshot.Uplink} peer_route={observed.PeerRoute} " +
                $"dns_route={observed.ResolverRoute} public_route={observed.InternetRoute} tap={diagnostic.Tap} gvisor={diagnostic.GVisor} exact_pnp=True");
            await Gate("READY",token);
            success=await Delayed(active,engine.ProcessId,"ACTIVE",Note,()=>Gate("FIRST",token),token);
            await Gate("SECOND",token);
            Note("ENGINE_STAGES "+(diagnostic.Stages??"UNKNOWN"));
            foreach(var line in diagnostic.TakeEvents())Note("ENGINE_EVENT "+line);
        }
        catch(Exception ex)
        {
            Note("BLOCKER "+Describe(ex));
            Note(diagnostic.StartupReport);
            Note("ENGINE_STAGES "+(diagnostic.Stages??"UNKNOWN"));
            foreach(var line in diagnostic.TakeEvents())Note("ENGINE_EVENT "+line);
        }
        finally
        {
            try
            {
                Note("STOP_BEGIN");
                try{if(engine!=null && console!=null)engine.RequestGracefulStop(console.Signal);}
                finally{try{engine?.Dispose();}finally{console?.Dispose();}}
                if(armed && record!=null)
                {
                    if(TunWindows.Clean(record) || await TunWindows.Recover(record,reason=>Note("RECOVERY "+reason)))
                    {
                        clean=TunWindows.Clean(record)&&TunWindows.MatchesBaseline(record.Before,TunWindows.Capture(Peer));
                        if(clean)
                        {
                            var saved=LocalData.Read<TunRecovery>(LocalData.TunRecovery);
                            if(saved==null || saved.Id!=record.Id)clean=false;
                            else File.Delete(LocalData.TunRecovery);
                        }
                    }
                }
                else clean=!File.Exists(LocalData.TunRecovery);
            }
            catch(Exception ex){Note("RECOVERY_ERROR "+Describe(ex));clean=false;}
            instance?.Dispose();
            Note($"STOP_RESULT clean={clean} recovery_record_absent={!File.Exists(LocalData.TunRecovery)}");
        }
        Note($"OUTER_DELAY_HTTPS={success} CLEAN={clean} RELEASE=False VLESS=NOT_TESTED INNER_TUN_HTTPS=NOT_TESTED");
        return clean&&success?0:3;
    }

    private static TunControlEndpoint Endpoint()=>new(Xray.FreePort(),"stand",Guid.NewGuid().ToString("N"),Peer.ToString(),443);

    private static string Config(Guid id,IPAddress source,string uplink,TunControlEndpoint ep,int ready,bool active)
    {
        var dummy=new Profile("stand-only",Peer.ToString(),443,Guid.NewGuid(),"tls","raw",
            new Dictionary<string,string>{{"sni",Host}});
        var config=JsonNode.Parse(TunConfig.Engine(id,Peer,source,uplink,dummy,ready,control:ep))!.AsObject();
        config.Remove("dns");
        var inbounds=config["inbounds"]!.AsArray();
        if(!active)
        {
            for(int i=inbounds.Count-1;i>=0;i--)
                if(inbounds[i]!["tag"]!.GetValue<string>()!="pmt-tun-control")inbounds.RemoveAt(i);
        }
        // The only permitted application endpoint is fixed; never allow arbitrary outbound traffic.
        config["outbounds"]=JsonSerializer.SerializeToNode(new object[]{
            new{tag="vpn",protocol="freedom",sendThrough=source.ToString(),
                settings=new{redirect=Peer+":443",finalRules=new[]{new{action="allow",ip=new[]{Peer+"/32"}}}},
                streamSettings=new{sockopt=new{@interface=uplink}}},
            new{tag="block",protocol="blackhole"}
        });
        // Default is block as well. Local listener is authenticated, exact IP/port/network.
        var outbounds=config["outbounds"]!.AsArray();
        var block=outbounds[1]!.DeepClone();outbounds.RemoveAt(1);outbounds.Insert(0,block);
        config["routing"]=JsonSerializer.SerializeToNode(new{domainStrategy="AsIs",rules=new object[]{
            new{type="field",ruleTag="pmt-stand-outer",inboundTag=new[]{"pmt-tun-control"},ip=new[]{Peer+"/32"},
                port="443",network="tcp",outboundTag="vpn"},
            new{type="field",inboundTag=new[]{"pmt-tun-control","pomogator-tun","readiness"},outboundTag="block"}
        }});
        return config.ToJsonString();
    }

    private static async Task<string> Header(Stream stream,CancellationToken token)
    {
        var b=new byte[16384];
        for(int i=0;i<b.Length;i++)
        {
            await stream.ReadExactlyAsync(b.AsMemory(i,1),token);
            if(i>=3&&b[i-3]==13&&b[i-2]==10&&b[i-1]==13&&b[i]==10)
                return Encoding.ASCII.GetString(b,0,i+1);
        }
        throw new IOException("Header limit");
    }

    private static async Task<bool> Delayed(TunControlEndpoint ep,int pid,string stage,Action<string> note,Func<Task>? gate,CancellationToken parent)
    {
        using var deadline=CancellationTokenSource.CreateLinkedTokenSource(parent);
        deadline.CancelAfter(TimeSpan.FromSeconds(28));
        var token=deadline.Token;
        try
        {
            if(!WindowsLifetime.OwnsLoopback(ep.Port,pid))throw new IOException("Listener owner mismatch");
            using var sock=new Socket(AddressFamily.InterNetwork,SocketType.Stream,ProtocolType.Tcp);
            await sock.ConnectAsync(IPAddress.Loopback,ep.Port,token);
            if(!WindowsLifetime.OwnsLoopback(ep.Port,pid))throw new IOException("Listener owner changed");
            using var stream=new NetworkStream(sock);
            var auth=Convert.ToBase64String(Encoding.UTF8.GetBytes(ep.User+":"+ep.Password));
            string authority=ep.Destination+":"+ep.DestinationPort;
            await stream.WriteAsync(Encoding.ASCII.GetBytes($"CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nProxy-Authorization: Basic {auth}\r\n\r\n"),token);
            if(!(await Header(stream,token)).StartsWith("HTTP/1.1 200 ") )throw new IOException("CONNECT rejected");
            using var tls=new SslStream(stream);
            await tls.AuthenticateAsClientAsync(new SslClientAuthenticationOptions{TargetHost=Host},token);
            string nonce=Guid.NewGuid().ToString("N");
            await tls.WriteAsync(Encoding.ASCII.GetBytes($"GET /delay/8?run={nonce} HTTP/1.1\r\nHost: {Host}\r\nConnection: close\r\nAccept: application/json\r\n\r\n"),token);
            var written=Stopwatch.GetTimestamp();
            note($"{stage}_REQUEST_WRITTEN TLS_VALIDATED=True write_qpc={written}");
            async Task<(string,long)> ReadHeader()
            {
                byte[] first=new byte[1];
                await tls.ReadExactlyAsync(first,token);
                long q=Stopwatch.GetTimestamp();
                note($"{stage}_FIRST_READ first_qpc={q} elapsed_ms={(q-written)*1000.0/Stopwatch.Frequency:F1}");
                return (Encoding.ASCII.GetString(first)+await Header(tls,token),q);
            }
            var pending=ReadHeader();
            if(gate!=null)await gate();
            var (header,firstQ)=await pending;
            var line=header.Split("\r\n");
            var code=line[0].Split(' ');
            if(code.Length<2||!int.TryParse(code[1],out int status))throw new IOException("HTTP status unknown");
            var lenHeader=line.SingleOrDefault(x=>x.StartsWith("Content-Length:",StringComparison.OrdinalIgnoreCase));
            if(lenHeader==null||!int.TryParse(lenHeader.Split(':',2)[1].Trim(),out int length)||length<=0||length>65536)
                throw new IOException("Content length unavailable or out of bounds");
            var body=new byte[length];await tls.ReadExactlyAsync(body,token);
            using var json=JsonDocument.Parse(body);
            bool echo=json.RootElement.TryGetProperty("args",out var args)&&args.TryGetProperty("run",out var run)&&run.GetString()==nonce;
            double elapsed=(firstQ-written)*1000.0/Stopwatch.Frequency;
            bool ok=status==200&&echo&&elapsed>=6000;
            note($"{stage}_RESULT HTTP={status} BODY_BYTES={length} REQUEST_ECHO={echo} delayed_ms={elapsed:F1} PASS={ok}");
            return ok;
        }
        catch(Exception ex){note(stage+" FAIL "+Describe(ex));return false;}
    }
    private static string Describe(Exception e)
    {
        var parts=new List<string>();
        for(Exception? x=e;x!=null;x=x.InnerException)parts.Add(x is SocketException s?"WinSock="+s.NativeErrorCode:
            x is HttpRequestException h?"HttpRequestError="+h.HttpRequestError:x.GetType().Name+" 0x"+x.HResult.ToString("X8"));
        return string.Join("|",parts);
    }
}
#endif

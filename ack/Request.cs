using System.Net;
using System.Net.Http;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.IO;
using System.Text;
using System.Diagnostics;
namespace Pomogator.Vpn;
internal partial class Trial(string id,string test,CancellationToken cancel)
{
    internal Capture cap=new(id);
    internal bool asked,https,ready,clean,paired,secondFailed,cancelled;
    public StringBuilder report=new();
    DateTime start,end;
    int port,adapter;
    static IPAddress Route(){
        using var s=new Socket(AddressFamily.InterNetwork,SocketType.Dgram,ProtocolType.Udp);
        s.Connect(IPAddress.Parse("1.1.1.1"),443); // local route selection only, no send
        return ((IPEndPoint)s.LocalEndPoint!).Address;
    }
    static (NetworkInterface nic,bool ppp) Select(IPAddress ip){
        var all=NetworkInterface.GetAllNetworkInterfaces().Where(n=>n.OperationalStatus==OperationalStatus.Up).ToArray();
        var route=all.Single(n=>n.GetIPProperties().UnicastAddresses.Any(u=>u.Address.Equals(ip)));
        if(route.NetworkInterfaceType==NetworkInterfaceType.Ppp){
            var eth=all.Where(n=>n.NetworkInterfaceType==NetworkInterfaceType.Ethernet &&
                !System.Text.RegularExpressions.Regex.IsMatch(n.Description,"Virtual|Hyper-V|Tunnel|TAP-|Wintun|VPN|Loopback",System.Text.RegularExpressions.RegexOptions.IgnoreCase)).ToArray();
            if(eth.Length!=1)throw new IOException();
            return(eth.Single(),true);
        }
        if(route.NetworkInterfaceType!=NetworkInterfaceType.Ethernet || ip.ToString().StartsWith("198.18."))throw new IOException();
        return(route,false);
    }
    async Task Probe(Socket bound){
        using var handler=new SocketsHttpHandler{UseProxy=false,UseCookies=false,AllowAutoRedirect=false,MaxConnectionsPerServer=1};
        int calls=0;
        handler.ConnectCallback=async(ctx,ct)=>{
            if(Interlocked.Increment(ref calls)!=1)throw new IOException();
            await bound.ConnectAsync(IPAddress.Parse("1.1.1.1"),443,ct);
            return new NetworkStream(bound,false);
        };
        using var http=new HttpClient(handler){Timeout=TimeSpan.FromSeconds(8),MaxResponseContentBufferSize=65536};
        http.DefaultRequestHeaders.Accept.ParseAdd("application/dns-json");
        cancel.ThrowIfCancellationRequested();
        start=DateTime.UtcNow;asked=true;
        using var reply=await http.GetAsync("https://cloudflare-dns.com/dns-query?name=example.com&type=A",cancel);
        https=reply.StatusCode==HttpStatusCode.OK && (await reply.Content.ReadAsByteArrayAsync(cancel)).Length>0;
    }
    public void Execute(){
        report.AppendLine($"AckCheck Control · {id[..8]} · UTC {DateTime.UtcNow:O}");
        try{
            cap.stage="выбор интерфейса";
            Fixtures.Run();
            var ip=Route();
            var (nic,ppp)=Select(ip);
            if(!Guid.TryParse(nic.Id,out var guid))throw new IOException();
            report.AppendLine($"Маршрут {(ppp?"PPP · единственный кандидат Ethernet":"Ethernet")} · IF {nic.GetIPProperties().GetIPv4Properties().Index}");
            adapter=nic.GetIPProperties().GetIPv4Properties().Index;
            Endpoint.Address=ip.ToString();
            using var bound=new Socket(AddressFamily.InterNetwork,SocketType.Stream,ProtocolType.Tcp);
            bound.Bind(new IPEndPoint(ip,0));port=((IPEndPoint)bound.LocalEndPoint!).Port;
            cancel.ThrowIfCancellationRequested();
            cap.StartP(port);
            report.AppendLine("PktMon готов");
            cancel.ThrowIfCancellationRequested();
            try{cap.StartN(guid.ToString("B"),ppp,test=="fail");}
            catch{secondFailed=cap.stage=="старт NDISCAP";throw;}
            cap.stage="сверка двух записей";
            if(test=="fail")throw new IOException();
            cap.before=Capture.Counts();
            if(!cap.SameFilter()||!ip.Equals(Route())||Select(ip).nic.Id!=nic.Id || cap.Own(cap.P)==null || cap.Own(cap.N)==null)throw new IOException();
            ready=true;
            report.AppendLine($"Оба источника активны UTC {DateTime.UtcNow:O} · локальный порт {port} · 1.1.1.1:443");
            using var linked=CancellationTokenSource.CreateLinkedTokenSource(cancel);
            if(test=="cancel")linked.Cancel();
            linked.Token.ThrowIfCancellationRequested();
            cap.stage="прямой HTTPS";
            Probe(bound).GetAwaiter().GetResult();
            Thread.Sleep(400);
        }catch(OperationCanceledException){cancelled=true;report.AppendLine("Отмена или истёк срок · "+cap.stage);}
        catch(Exception e){report.AppendLine("Остановка · "+cap.stage+" · "+e.GetType().Name);}
        finally{
            end=DateTime.UtcNow;
            report.AppendLine(!asked?"HTTPS не отправлен":https?"HTTPS · TLS + HTTP 200 и тело":"HTTPS не подтверждён");
            try{
                if(ready&&cap.Own(cap.P)!=null)cap.counters=Capture.Counts();
                foreach(var f in new[]{cap.P,cap.N}){
                    var stats=cap.Own(f);
                    report.AppendLine("ETW "+Path.GetFileName(f)+" перед остановкой · "+(stats?.Summary??"не измерено"));
                }
            }catch{report.AppendLine("ETW · не измерено");}
            cap.Stop();
            clean=cap.pDone&&cap.nDone&&cap.fDone;
            report.AppendLine($"Подтверждена остановка · PktMon {cap.pDone} · NDISCAP {cap.nDone} · фильтр снят {cap.fDone}");
        }
        if(!clean||!asked){report.AppendLine("Оценка потока не выполнялась");return;}
        var a=new TcpEvidence();var b=new TcpEvidence();
        foreach(var v in new[]{a,b}){
            bool nd=v==b;
            report.AppendLine(nd?"NDISCAP · IFIndex":"PktMon · компонент/точка");
            try{v.Read(nd?cap.N:cap.P,nd,port,start,end);report.AppendLine(v.Report(port));}
            catch(Exception e){report.AppendLine("Чтение не подтверждено · "+e.GetType().Name);}
        }
        report.AppendLine("Критерий независимого источника · "+(b.AckSeen?"выполнен":"не подтверждён"));
        if(a.AckSeen&&b.AckSeen){
            paired=b.Components.Contains((uint)adapter) && a.firstSeq==b.firstSeq && a.end==b.end &&
                Math.Abs((a.firstTime!.Value-b.firstTime!.Value).TotalMilliseconds)<1000 &&
                Math.Abs((a.ackTime!.Value-b.ackTime!.Value).TotalMilliseconds)<1000;
            report.AppendLine("Один диапазон в пределах 1 с · "+paired);
        }
        Summary(a);
    }
}

using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Security;
using System.Net.Sockets;

namespace Pomogator.Vpn;

// Diagnostic fallback only; reuses the existing elevated PacketWatch, never starts a separate observer.
internal static class TunExampleProbe
{
    internal const string Host="example.com";
    internal const int StartCommand=300000, FinishCommand=400000;
    internal const int WindowSeconds=60;

    internal static bool Accepted(bool https,bool sameInterface,bool packetMatch,bool cleanup,bool oneConnection) =>
        https && sameInterface && packetMatch && cleanup && oneConnection;

    internal static bool PeerConfirmed(PeerTcp flags,int route,int uplink,int wintun) =>
        route==uplink && uplink>0 && route!=wintun &&
        flags.HasFlag(PeerTcp.ExpectedSource|PeerTcp.Established|PeerTcp.Seen) &&
        (flags&(PeerTcp.TunSource|PeerTcp.OtherSource))==0;

    internal static async Task<TunProbe> Run(TunSession session,CancellationToken token,Action<string> log)
    {
        var time=Stopwatch.StartNew();
        var prepared=await session.SampleEvents(token,StartCommand);
        if(prepared!=null)foreach(var line in prepared)log(line);
        token.ThrowIfCancellationRequested();
        var ready=prepared?.FirstOrDefault(x=>x.StartsWith("EXAMPLE_READY ",StringComparison.Ordinal))?.Split(' ');
        if(ready is not {Length:3} || !IPAddress.TryParse(ready[1],out var target) ||
            target.AddressFamily!=AddressFamily.InterNetwork || !int.TryParse(ready[2],out int expectedIndex) || expectedIndex<=0)
            return new(false,"EXAMPLE_ROUTE_OR_CAPTURE_UNKNOWN · HTTPS не отправлен; "+(prepared==null?"помощник не ответил":"см. причину выше"),time.ElapsedMilliseconds);

        bool RouteMatches()
        {
            if(!session.Running || target.ToString()==session.Record.Peer)return false;
            var observed=TunWindows.Observe(session.Record,target);
            return observed.Ready && observed.Index==expectedIndex && observed.InternetRoute==expectedIndex;
        }

        string stage="маршрут перед Connect", outcome="нет результата";
        int port=0, connections=0;
        bool https=false, route=false, packet=false, clean=false;
        SslPolicyErrors? policy=null;
        using var deadline=CancellationTokenSource.CreateLinkedTokenSource(token);
        deadline.CancelAfter(TimeSpan.FromSeconds(8));
        // Use the existing owner/tuple TCP table sampling; no second capture.
        PeerTcp seen=PeerTcp.None;
        using var sampleStop=CancellationTokenSource.CreateLinkedTokenSource(deadline.Token);
        async Task SamplePeer()
        {
            if(!session.PeerTcpTransport)return;
            var peer=IPAddress.Parse(session.Record.Peer);
            var source=IPAddress.Parse(session.Record.Before.SourceIpv4!);
            try
            {
                while(!sampleStop.IsCancellationRequested)
                {
                    if(WindowsLifetime.ReadPeerTcp(session.CarrierPid,peer,session.PeerPort,source) is { } flags)
                        seen|=flags;
                    await Task.Delay(20,sampleStop.Token);
                }
            }
            catch(OperationCanceledException) when(sampleStop.IsCancellationRequested){}
            catch(Exception){seen=PeerTcp.None;}
        }
        var peerSample=SamplePeer();
        try
        {
            if(!RouteMatches())throw new VpnError("EXAMPLE_ROUTE_MISMATCH_BEFORE_CONNECT");
            using var handler=new SocketsHttpHandler{
                UseProxy=false,AllowAutoRedirect=false,UseCookies=false,MaxResponseHeadersLength=16,MaxResponseDrainSize=0
            };
            // Same policy as the standard Windows TLS client: no untrusted certificates,
            // no name mismatch, no missing certificate.
            handler.SslOptions.RemoteCertificateValidationCallback=(_,cert,_,errors)=>{
                policy=errors;
#if TUN_AB_UI
                if(TunAbFixture.Active) {
                    var valid=TunAbFixture.Validate(cert, errors);
                    if(valid)policy=SslPolicyErrors.None;
                    return valid;
                }
#endif
                return cert!=null && errors==SslPolicyErrors.None;
            };
            handler.ConnectCallback=async (context,ct)=>{
                if(Interlocked.Increment(ref connections)!=1 || context.DnsEndPoint.Port!=443 ||
                    !string.Equals(context.DnsEndPoint.Host,Host,StringComparison.OrdinalIgnoreCase))
                    throw new HttpRequestException("EXAMPLE_EXTRA_CONNECTION_DENIED");
                stage="TCP Connect";
                if(!RouteMatches())throw new VpnError("EXAMPLE_ROUTE_MISMATCH_AT_CONNECT");
                var socket=TunWindows.OpenSocket(expectedIndex,target,SocketType.Stream,ProtocolType.Tcp);
                try
                {
                    if(socket.LocalEndPoint is not IPEndPoint bound || bound.Address.ToString()!=TunConfig.Address || bound.Port<=0)
                        throw new VpnError("EXAMPLE_LOCAL_BIND_UNKNOWN");
                    port=bound.Port;
                    await socket.ConnectAsync(target,443,ct);
                    if(socket.LocalEndPoint is not IPEndPoint local || !local.Equals(bound) ||
                        socket.RemoteEndPoint is not IPEndPoint remote || !remote.Address.Equals(target) || remote.Port!=443 ||
                        !RouteMatches())
                        throw new VpnError("EXAMPLE_TUPLE_OR_ROUTE_UNKNOWN");
                    stage="TLS и HTTP";
                    return new NetworkStream(socket,ownsSocket:true);
                }
                catch{socket.Dispose();throw;}
            };
            using var http=new HttpClient(handler){Timeout=Timeout.InfiniteTimeSpan};
            using var request=new HttpRequestMessage(HttpMethod.Get,"https://"+Host+"/"){
                Version=HttpVersion.Version11,VersionPolicy=HttpVersionPolicy.RequestVersionExact
            };
            request.Headers.ConnectionClose=true;
            log($"EXAMPLE_REQUEST HTTPS GET {Host} · без прокси · IPv4 IF={expectedIndex} target={target}:443 · попытка 1");
            using var response=await http.SendAsync(request,HttpCompletionOption.ResponseHeadersRead,deadline.Token);
            stage="чтение ответа HTTP";
            await using var stream=await response.Content.ReadAsStreamAsync(deadline.Token);
            var b=new byte[4096];
            int count=0,n;
            while((n=await stream.ReadAsync(b.AsMemory(),deadline.Token))>0)
            {
                count+=n;
                if(count>65536)throw new VpnError("EXAMPLE_BODY_LIMIT");
            }
            https=response.StatusCode==HttpStatusCode.OK && count>0 && policy==SslPolicyErrors.None;
            route=RouteMatches();
            outcome=$"HTTP {(int)response.StatusCode} · TLS={policy?.ToString()??"UNKNOWN"} · body_bytes={count} · route_after={route}";
        }
        catch(OperationCanceledException) when(token.IsCancellationRequested){log("EXAMPLE_CANCELLED пользователем; штатное отключение");throw;}
        catch(OperationCanceledException){outcome=$"EXAMPLE_TIMEOUT · этап {stage} · TLS={policy?.ToString()??"UNKNOWN"}";}
        catch(Exception error)
        {
            var codes=new List<string>();
            for(Exception? e=error;e!=null;e=e.InnerException)
            {
                codes.Add(e.GetType().Name+" 0x"+e.HResult.ToString("X8"));
                if(e is HttpRequestException h)codes.Add(h.HttpRequestError.ToString());
                if(e is SocketException sock)codes.Add("WinSock "+sock.NativeErrorCode);
                if(e is VpnError v)codes.Add(v.Message); // Only our fixed readiness/bind errors here.
            }
            outcome=$"EXAMPLE_FAILED · этап {stage} · {string.Join(" · ",codes)} · TLS={policy?.ToString()??"UNKNOWN"}";
        }
        finally
        {
            sampleStop.Cancel();
            await peerSample;
            if(!token.IsCancellationRequested)
            {
                var report=await session.SampleEvents(token,FinishCommand+port);
                if(report!=null)foreach(var line in report)log(line);
                packet=report?.Contains("EXAMPLE_CAPTURE_RESULT match=True cleanup=True raw_removed=True")==true;
                clean=report?.Any(x=>x.StartsWith("EXAMPLE_CAPTURE_RESULT ",StringComparison.Ordinal)&&x.EndsWith("cleanup=True raw_removed=True",StringComparison.Ordinal))==true;
            }
        }
        token.ThrowIfCancellationRequested();
        var routeFinal=RouteMatches();
        var peerRoute=TunWindows.Index(IPAddress.Parse(session.Record.Peer));
        var external=PeerConfirmed(seen,peerRoute,session.Record.Before.Uplink,expectedIndex);
        log("EXAMPLE_PEER "+TunConnectivity.PeerLine(seen,peerRoute,session.Record.Before.Uplink)+
            $" · PID={session.CarrierPid} · scope_confirmed={external} · transport_tcp={session.PeerTcpTransport}");
        var accepted=Accepted(https,route&&routeFinal,packet,clean,connections==1) && external;
        return new(accepted,$"{(session.Record.UseTap ? (accepted?"EXAMPLE_TAP_CONFIRMED":"EXAMPLE_TAP_NOT_CONFIRMED") : (accepted?"EXAMPLE_WINTUN_CONFIRMED":"EXAMPLE_WINTUN_NOT_CONFIRMED"))} · {outcome} · IF={expectedIndex} · порт={port} · packets={packet} · cleanup={clean} · route_after_read={route} · route_final={routeFinal} · peer_scope={external} · connects={connections}",time.ElapsedMilliseconds);
    }
}

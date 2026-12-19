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
        try
        {
            if(!RouteMatches())throw new VpnError("EXAMPLE_ROUTE_MISMATCH_BEFORE_CONNECT");
            using var handler=new SocketsHttpHandler{
                UseProxy=false,AllowAutoRedirect=false,UseCookies=false,MaxResponseHeadersLength=16,MaxResponseDrainSize=0
            };
            // Same policy as the standard Windows TLS client: no untrusted certificates,
            // no name mismatch, no missing certificate.
            handler.SslOptions.RemoteCertificateValidationCallback=(_,cert,_,errors)=>{
                policy=errors;return cert!=null && errors==SslPolicyErrors.None;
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
            var b=new byte[1];
            int count=await stream.ReadAsync(b.AsMemory(),deadline.Token);
            https=response.StatusCode==HttpStatusCode.OK && count==1 && policy==SslPolicyErrors.None;
            route=RouteMatches();
            outcome=$"HTTP {(int)response.StatusCode} · TLS={policy?.ToString()??"UNKNOWN"} · данные ответа={count>0} · route_after={route}";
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
            if(!token.IsCancellationRequested)
            {
                var report=await session.SampleEvents(token,FinishCommand+port);
                if(report!=null)foreach(var line in report)log(line);
                packet=report?.Contains("EXAMPLE_CAPTURE_RESULT match=True cleanup=True raw_removed=True")==true;
                clean=report?.Any(x=>x.StartsWith("EXAMPLE_CAPTURE_RESULT ",StringComparison.Ordinal)&&x.EndsWith("cleanup=True raw_removed=True",StringComparison.Ordinal))==true;
            }
        }
        token.ThrowIfCancellationRequested();
        route=route && RouteMatches();
        var accepted=Accepted(https,route,packet,clean,connections==1);
        return new(accepted,$"{(accepted?"EXAMPLE_WINTUN_CONFIRMED":"EXAMPLE_WINTUN_NOT_CONFIRMED")} · {outcome} · IF={expectedIndex} · порт={port} · packets={packet} · cleanup={clean} · route_final={route} · connects={connections}",time.ElapsedMilliseconds);
    }
}

using System.Net.Http;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Net.Security;
using System.Diagnostics;
using System.Text;
using System.Buffers.Binary;
using System.Text.Json;

class Probe {
 [DllImport("iphlpapi.dll")] static extern uint GetBestInterface(uint dst,out uint idx);
 static int calls,port;
 public static async Task<int> Run(){


  var entry=DateTime.UtcNow;
  Console.WriteLine("ARMED"); var a=(Console.ReadLine()??"").Split(); if(a.Length!=6||!Guid.TryParse(a[0],out var id)||!int.TryParse(a[1],out var index)||index<=0||!int.TryParse(a[2],out int owner)||!IPAddress.TryParse(a[3],out var src)||src.AddressFamily!=AddressFamily.InterNetwork||!int.TryParse(a[4],out int ownedPort)||ownedPort is <=0 or >65535||!long.TryParse(a[5],out long ownerQpc))return 5;
  Console.WriteLine($"ENTRY {entry:O} RECEIVED {DateTime.UtcNow:O}");
  var dst=RouteGate.Target;
  var route=new TunRoute(id,index,src);
  void Verify()=>RouteGate.Verify(route);
  DateTime start=DateTime.UtcNow;
  string stage="route";
  try{
   Verify();
   using var timeout=new CancellationTokenSource(19000);
   Console.WriteLine($"HANDLER {DateTime.UtcNow:O}");
   using var handler=new SocketsHttpHandler{UseProxy=false,AllowAutoRedirect=false,UseCookies=false,ConnectTimeout=TimeSpan.FromSeconds(18)};
   handler.ConnectCallback=(ctx,ct)=>{
    if(Interlocked.Increment(ref calls)!=1||ctx.DnsEndPoint.Host!="cloudflare-dns.com"||ctx.DnsEndPoint.Port!=443)throw new IOException();
    Console.WriteLine($"CALLBACK {DateTime.UtcNow:O}");
    Verify();
    var sock=new Socket(AddressFamily.InterNetwork,SocketType.Stream,ProtocolType.Tcp);
    try{
     sock.SetSocketOption(SocketOptionLevel.IP,(SocketOptionName)31,IPAddress.HostToNetworkOrder(index));
     sock.Bind(new IPEndPoint(src,0));
     port=((IPEndPoint)sock.LocalEndPoint!).Port;
       var endpoint=new IPEndPoint(dst,443);
       var gate=new Gate(sock,id,()=>{
         stage="owner";
         using var expectedOwner=Process.GetProcessById(owner);
         if(expectedOwner.HasExited||Stopwatch.GetElapsedTime(ownerQpc).TotalMilliseconds>1500||ownedPort==port)throw new IOException("stale or conflicting owner");
         Verify();
         ct.ThrowIfCancellationRequested();
         stage="connect";
         using var reg=ct.Register(()=>sock.Dispose());
         var call=DateTime.UtcNow;
         Console.WriteLine($"CONNECTING {port} {call:O}");
         sock.Connect(endpoint);
         var done=DateTime.UtcNow;
         if(!sock.LocalEndPoint!.Equals(new IPEndPoint(src,port)))throw new IOException();
         Verify();
         Console.WriteLine($"FLOW {port} {start:O} pid={Environment.ProcessId} {src}:{port} -> {dst}:443 if={index} UTC={call:O}");
         Console.WriteLine($"CONNECTED {port} {done:O}");
         stage="TLS";
       });
       Console.WriteLine($"STREAM {DateTime.UtcNow:O}");
       return ValueTask.FromResult<Stream>(gate);
    }catch{sock.Dispose();throw;}
   };
   handler.SslOptions.RemoteCertificateValidationCallback=(_,_,_,err)=>{
    Console.WriteLine($"VALIDATION {err} {DateTime.UtcNow:O}");return err==SslPolicyErrors.None;
   };
   handler.PlaintextStreamFilter=(ctx,ct)=>{
    if(ctx.PlaintextStream is not SslStream tls||!tls.IsAuthenticated||!tls.IsEncrypted)throw new IOException();
    Console.WriteLine($"TLS {tls.SslProtocol} port={port} {DateTime.UtcNow:O}");
    stage="HTTP";return ValueTask.FromResult(ctx.PlaintextStream);
   };
   using var client=new HttpClient(handler){MaxResponseContentBufferSize=65536};
   client.DefaultRequestHeaders.Accept.ParseAdd("application/dns-json");
   using var reply=await client.GetAsync("https://cloudflare-dns.com/dns-query?name=example.com&type=A",timeout.Token);
   var data=await reply.Content.ReadAsByteArrayAsync(timeout.Token);
   Console.WriteLine($"HTTP {(int)reply.StatusCode} bytes={data.Length} port={port} {DateTime.UtcNow:O}");
   stage="route-after";Verify();
   if(reply.StatusCode!=HttpStatusCode.OK||data.Length==0||calls!=1)return 3;
   using var json=JsonDocument.Parse(data);
   if(json.RootElement.GetProperty("Status").GetInt32()!=0||json.RootElement.GetProperty("Answer").GetArrayLength()<1)return 4;
   Console.WriteLine($"VERIFIED route={index} DNS JSON body, one connection");
   return 0;
  }catch(Exception e){
    Console.WriteLine($"ERROR {DateTime.UtcNow:O} {stage} {e.GetBaseException().GetType().Name} {(e.GetBaseException() as SocketException)?.NativeErrorCode}");return 2;
  }
 }
}

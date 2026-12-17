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
 static async Task<int> Main(string[] args){
  if(Environment.GetEnvironmentVariable("GITHUB_ACTIONS")!="true")return 5;
  string mode=args.Single();
  var entry=DateTime.UtcNow;
  Console.WriteLine("ARMED"); var a=(Console.ReadLine()??"").Split(); if(a.Length!=3||!Guid.TryParse(a[0],out var id)||!int.TryParse(a[1],out var index)||index<=0)return 5;
  Console.WriteLine($"ENTRY {entry:O} RECEIVED {DateTime.UtcNow:O}");
  var dst=IPAddress.Parse("1.1.1.1");
  var src=IPAddress.Parse("198.18.240.1");
  void Verify(){
   var nic=NetworkInterface.GetAllNetworkInterfaces().Single(n=>Guid.Parse(n.Id)==id);
   if(nic.OperationalStatus!=OperationalStatus.Up || !nic.Name.StartsWith("PmtVpn-",StringComparison.Ordinal)
      ||nic.GetIPProperties().GetIPv4Properties()?.Index!=index
      ||!nic.GetIPProperties().UnicastAddresses.Any(u=>u.Address.Equals(src))
      ||GetBestInterface(BinaryPrimitives.ReadUInt32LittleEndian(dst.GetAddressBytes()),out var best)!=0||best!=index)
       throw new IOException("TUN unavailable");
  }
  DateTime start=DateTime.UtcNow;
  string stage="route";
  try{
   Verify();
   using var timeout=new CancellationTokenSource(19000);
   Console.WriteLine($"HANDLER {DateTime.UtcNow:O}");
   using var handler=new SocketsHttpHandler{UseProxy=false,AllowAutoRedirect=false,UseCookies=false};
   handler.ConnectCallback=async(ctx,ct)=>{
    if(Interlocked.Increment(ref calls)!=1||ctx.DnsEndPoint.Host!="cloudflare-dns.com"||ctx.DnsEndPoint.Port!=443)throw new IOException();
    Console.WriteLine($"CALLBACK {DateTime.UtcNow:O}");
    Verify();
    var sock=new Socket(AddressFamily.InterNetwork,SocketType.Stream,ProtocolType.Tcp);
    try{
     sock.SetSocketOption(SocketOptionLevel.IP,(SocketOptionName)31,IPAddress.HostToNetworkOrder(index));
     sock.Bind(new IPEndPoint(src,0));
     port=((IPEndPoint)sock.LocalEndPoint!).Port;
     if(mode!="cold"){
       var endpoint=new IPEndPoint(dst,443);
       var owner=int.Parse(a[2]);
       var gate=new Gate(sock,()=>{
         stage="owner";
         if(mode=="gated")Trigger.WaitFor(owner);
         if(GetBestInterface(0x01010101,out var current)!=0||current!=index)throw new IOException();
         ct.ThrowIfCancellationRequested();
         stage="connect";
         using var reg=ct.Register(()=>sock.Dispose());
         var call=DateTime.UtcNow;
         sock.Connect(endpoint);
         var done=DateTime.UtcNow;
         if(!sock.LocalEndPoint!.Equals(new IPEndPoint(src,port))||GetBestInterface(0x01010101,out current)!=0||current!=index)throw new IOException();
         Console.WriteLine($"FLOW {port} {start:O} pid={Environment.ProcessId} {src}:{port} -> {dst}:443 if={index} UTC={call:O}");
         Console.WriteLine($"CONNECTED {port} {done:O}");
         stage="TLS";
       });
       Console.WriteLine($"STREAM {DateTime.UtcNow:O}");
       return gate;
     }
     stage="owner";Trigger.WaitFor(int.Parse(a[2]));
     // Socket already bound to the verified address and IP_UNICAST_IF. Check the route again immediately.
     if(GetBestInterface(0x01010101,out var bestNow)!=0||bestNow!=index)throw new IOException();
     timeout.CancelAfter(6000);stage="connect";
     Console.WriteLine($"FLOW {port} {start:O} pid={Environment.ProcessId} {src}:{port} -> {dst}:443 if={index} UTC={DateTime.UtcNow:O}");
     await sock.ConnectAsync(dst,443,ct);Console.WriteLine($"CONNECTED {port} {DateTime.UtcNow:O}");
     Verify();
     if(!sock.LocalEndPoint!.Equals(new IPEndPoint(src,port)))throw new IOException();
     stage="TLS";
     var result=new Measured(sock,port);
     Console.WriteLine($"STREAM {DateTime.UtcNow:O}");
     return result;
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
   using var client=new HttpClient(handler);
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
sealed class Measured(Socket sock,int port):NetworkStream(sock,true){
 int seen,wrote;
 public override ValueTask WriteAsync(ReadOnlyMemory<byte> data,CancellationToken t=default){
   if(Interlocked.Exchange(ref wrote,1)==0)Console.WriteLine($"HELLO {DateTime.UtcNow:O} bytes={data.Length}");
   return base.WriteAsync(data,t);
 }
 public override async ValueTask<int> ReadAsync(Memory<byte> buffer,CancellationToken token=default){
  try{
   var n=await base.ReadAsync(buffer,token);
   var t=DateTime.UtcNow;
   if(buffer.Length>0&&Interlocked.Exchange(ref seen,1)==0)Console.WriteLine($"READ {port} {t:O} bytes={n}");
   return n;
  }catch(Exception ex){
   var t=DateTime.UtcNow;
   Console.WriteLine($"READ_ERROR {port} {t:O} {ex.GetBaseException().GetType().Name} {(ex.GetBaseException() as SocketException)?.NativeErrorCode}");throw;
  }
 }
}

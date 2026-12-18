global using System.IO;
global using System.Net;
global using System.Net.Sockets;
global using System.Net.NetworkInformation;
global using System.Diagnostics;
global using System.Runtime.InteropServices;
global using Pomogator.Vpn;
using System.Security.Authentication;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Text.RegularExpressions;

internal static class Peer{
 public static readonly string root=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"PomogatorVpn");
 public static volatile bool Deny;public static volatile bool Stall;public static int Drops;
 static IPAddress? resolved;
 static X509Certificate2 cert=null!;
 static TcpListener Listen(){var l=new TcpListener(IPAddress.Loopback,0);l.Start();return l;}
 static int Port(TcpListener l)=>((IPEndPoint)l.LocalEndpoint).Port;
 static async Task Serve(TcpListener listener,bool decoy){
  while(true){
   var c=await listener.AcceptTcpClientAsync();
   _=Task.Run(async()=>{
    using(c)using(var ct=new CancellationTokenSource(9000)){
     try{
      var stream=c.GetStream();
      if(!decoy && Program.Route()!=Program.BaseIndex){
        if(Deny){Interlocked.Increment(ref Drops);c.Client.LingerState=new LingerOption(true,0);return;}
        if(Stall){await Task.Delay(15000);return;} // withhold TLS response only after TUN activation
        Console.WriteLine($"TEST TLS negative {DateTime.UtcNow:O}");
        await Task.Delay(180,ct.Token); // short certificate-failure fixture; actual duration from PktMon
      }else if(!decoy){
        using var remote=new TcpClient(AddressFamily.InterNetwork);
        Console.WriteLine("Preflight TLS stream");await remote.ConnectAsync(resolved!,443,ct.Token);
        var b=remote.GetStream();
        await Task.WhenAny(stream.CopyToAsync(b,ct.Token),b.CopyToAsync(stream,ct.Token));
        return;
      }
      using var ssl=new SslStream(stream);
      await ssl.AuthenticateAsServerAsync(new SslServerAuthenticationOptions{ServerCertificate=cert,EnabledSslProtocols=SslProtocols.Tls13,ApplicationProtocols=new(){SslApplicationProtocol.Http2,SslApplicationProtocol.Http11}},ct.Token);
      await ssl.ReadAsync(new byte[1],ct.Token);
     }catch(Exception){ }
    }
   });
  }
 }
 public static async Task<Xray> Start(){
  if(Directory.Exists(root))throw new Exception("nonempty sandbox");
  string binary=Path.GetFullPath("kit/xray.exe");
  using var gen=Process.Start(new ProcessStartInfo(binary,"x25519"){RedirectStandardOutput=true,RedirectStandardError=true,UseShellExecute=false})!;
  var values=Regex.Matches(await gen.StandardOutput.ReadToEndAsync(),@"(?m):\s*([A-Za-z0-9_-]{43})\s*$");
  await gen.WaitForExitAsync();
  if(values.Count<2)throw new Exception("fixture key generation");
  resolved=(await Dns.GetHostAddressesAsync("cloudflare-dns.com",AddressFamily.InterNetwork)).First();
  var originPort=Xray.FreePort();var relay=Listen();
  const string host="peer.test";
  using var k=RSA.Create(2048);
  var req=new CertificateRequest("CN="+host,k,HashAlgorithmName.SHA256,RSASignaturePadding.Pkcs1);
  var san=new SubjectAlternativeNameBuilder();san.AddDnsName(host);req.CertificateExtensions.Add(san.Build());
  using var tmp=req.CreateSelfSigned(DateTimeOffset.Now.AddMinutes(-1),DateTimeOffset.Now.AddMinutes(20));
  cert=new X509Certificate2(tmp.Export(X509ContentType.Pfx));
  var cover=Process.Start(new ProcessStartInfo(Path.GetFullPath("fixture.exe"),"127.0.0.1:"+originPort){RedirectStandardInput=true,UseShellExecute=false})!;
  cover.StandardInput.WriteLine(cert.ExportCertificatePem());
  cover.StandardInput.WriteLine(k.ExportPkcs8PrivateKeyPem());
  cover.StandardInput.Close();
  await Task.Delay(500);if(cover.HasExited)throw new Exception("TLS fixture");_=Serve(relay,false);
  var nic=NetworkInterface.GetAllNetworkInterfaces().Single(n=>n.GetIPProperties().GetIPv4Properties()?.Index==Program.BaseIndex);
  var ip=nic.GetIPProperties().UnicastAddresses.First(u=>u.Address.AddressFamily==AddressFamily.InterNetwork).Address;
  var id=Guid.NewGuid();var port=Xray.FreePort();var ready=Xray.FreePort();
  var cfg=JsonSerializer.Serialize(new{
   log=new{loglevel="none"},
   inbounds=new object[]{new{listen="127.0.0.1",port=ready,protocol="http"},
     new{listen=ip.ToString(),port,protocol="vless",settings=new{clients=new[]{new{id=id.ToString(),flow="xtls-rprx-vision"}},decryption="none"},
     streamSettings=new{network="raw",security="reality",realitySettings=new{target="127.0.0.1:"+originPort,serverNames=new[]{host},privateKey=values[0].Groups[1].Value,shortIds=new[]{"0102"}}}}},
   outbounds=new object[]{new{protocol="blackhole",tag="deny"},new{protocol="freedom",tag="test",settings=new{redirect="127.0.0.1:"+Port(relay),finalRules=new[]{new{action="allow",ip=new[]{"127.0.0.1/32"}}}}}},
   routing=new{rules=new[]{new{type="field",network="tcp",ip=new[]{"1.1.1.1/32"},port="443",outboundTag="test"}}}
  });
  var profile=Profiles.Parse($"vless://{id}@{ip}:{port}?security=reality&type=tcp&flow=xtls-rprx-vision&fp=chrome&sni={host}&pbk={values[1].Groups[1].Value}&sid=0102#Synthetic");
  Directory.CreateDirectory(root);
  File.WriteAllBytes(Path.Combine(root,"profiles.dpapi"),ProtectedData.Protect(JsonSerializer.SerializeToUtf8Bytes(new[]{profile}),null,DataProtectionScope.CurrentUser));
  return await Xray.StartAsync(binary,cfg,ready,CancellationToken.None);
 }
}

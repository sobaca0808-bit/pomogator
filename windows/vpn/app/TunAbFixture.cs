#if TUN_AB_UI
using System.Buffers.Binary;
using System.IO;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Pomogator.Vpn;

// Compiled into a runner-only application, never into the candidate ZIP.
// Server stays on this isolated runner. Exact same profile and server for A and B.
// No Windows certificate store edits; fixture-only roots are used in each process.
internal static class TunAbFixture
{
    internal const string Target="198.51.100.10";
    internal static bool Active => Environment.GetEnvironmentVariable("PMT_AB_FIXTURE")=="1";
    internal static bool Direct {get;set;}
    internal static string? RollbackMode => Environment.GetEnvironmentVariable("PMT_AB_ROLLBACK_MODE");

    // This directory is set only by the isolated runner. Snapshot before releasing the gate.
    internal static async Task RollbackGate(int index,int pid,CancellationToken token)
    {
        if(RollbackMode is not ("normal" or "fault" or "active-fault"))
            throw new InvalidOperationException("Rollback mode missing");
        var dir=Environment.GetEnvironmentVariable("PMT_AB_ROLLBACK_GATE");
        if(string.IsNullOrWhiteSpace(dir) || !Directory.Exists(dir))
            throw new InvalidOperationException("Rollback gate directory missing");
        var ready=Path.Combine(dir,"READY.txt");
        var release=Path.Combine(dir,"RELEASE.txt");
        File.WriteAllText(ready+".tmp",$"{index}|{pid}");
        File.Move(ready+".tmp",ready);
        using var limit=CancellationTokenSource.CreateLinkedTokenSource(token);
        limit.CancelAfter(TimeSpan.FromSeconds(30));
        while(!File.Exists(release))
            await Task.Delay(100,limit.Token);
    }

    internal static bool Wfp004 => Environment.GetEnvironmentVariable("PMT_WFP004") is "baseline" or "policy" or "deny";
    private static string WfpPath(string name) => Path.Combine(Environment.GetEnvironmentVariable("PMT_AB_ROLLBACK_GATE")!,name);
    internal static string WfpStamp(string stage) => $"{stage} utc={DateTimeOffset.UtcNow:O} qpc={System.Diagnostics.Stopwatch.GetTimestamp()} hz={System.Diagnostics.Stopwatch.Frequency}";
    internal static void WfpWrite(string name,string line) => File.WriteAllText(WfpPath(name),line);
    internal static async Task<bool> WfpRead(int index, Action<string> note)
    {
        if(!Wfp004 || index<=0)return false;
        using var limit=new CancellationTokenSource(TimeSpan.FromSeconds(35));
        using var socket=TunWindows.OpenSocket(index,IPAddress.Parse(Target),SocketType.Stream,ProtocolType.Tcp);
        string stage="connect";
        try {
            await socket.ConnectAsync(IPAddress.Parse(Target),443,limit.Token);
            var local=(IPEndPoint)socket.LocalEndPoint!;
            var remote=(IPEndPoint)socket.RemoteEndPoint!;
            if(local.Address.ToString()!=TunConfig.Address || remote.Address.ToString()!=Target || remote.Port!=443 || TunWindows.Index(remote.Address)!=index)
                throw new InvalidOperationException("WFP004 tuple mismatch");
            WfpWrite("WFP-FLOW.txt",$"{Environment.ProcessId}|{local.Address}|{local.Port}|{remote.Address}|{remote.Port}|{index}");
            File.AppendAllText(WfpPath("WFP-TIMING.txt"),WfpStamp("CONNECTED")+Environment.NewLine);
            stage="tls";
            using var network=new NetworkStream(socket,false);
            using var ssl=new SslStream(network,false,(_,cert,_,errors)=>Validate(cert,errors));
            await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions{TargetHost="example.com"},limit.Token);
            stage="send";
            await ssl.WriteAsync(Encoding.ASCII.GetBytes("GET /wfp004 HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n"),limit.Token);
            stage="read";
            using var body=new MemoryStream();
            var data=new byte[4096];
            bool pass=false;
            while(body.Length<8192)
            {
                int n;
                try { n=await ssl.ReadAsync(data,limit.Token); }
                catch(Exception e)
                {
                    var stamp=WfpStamp("READ_ERROR");
                    var chain=new List<string>();
                    for(Exception? x=e;x!=null;x=x.InnerException)chain.Add(x is SocketException se?"WinSock "+se.NativeErrorCode:x.GetType().Name);
                    File.AppendAllText(WfpPath("WFP-TIMING.txt"),stamp+" "+string.Join("|",chain)+Environment.NewLine);
                    throw;
                }
                if(n==0)break;
                body.Write(data,0,n);
                string received=Encoding.ASCII.GetString(body.ToArray());
                int offset=received.IndexOf("\r\n\r\n",StringComparison.Ordinal);
                if(offset>=0 && received.Length-offset-4>=1265)
                {
                    pass=received.StartsWith("HTTP/1.1 200 OK\r\n",StringComparison.Ordinal) &&
                        received[(offset+4)..]==new string('X',1265) && TunWindows.Index(remote.Address)==index;
                    File.AppendAllText(WfpPath("WFP-TIMING.txt"),WfpStamp("READ_COMPLETE")+$" HTTP200_BODY1265={pass}"+Environment.NewLine);
                    break;
                }
            }
            note($"WFP004_READ pass={pass} port={local.Port}");
            return pass && Environment.GetEnvironmentVariable("PMT_WFP004")!="deny";
        }catch(Exception e){
            var stamp=WfpStamp("PROBE_ERROR");
            File.AppendAllText(WfpPath("WFP-TIMING.txt"),stamp+$" stage={stage} type={e.GetType().Name}"+Environment.NewLine);
            note($"WFP004_READ failed stage={stage} type={e.GetType().Name}");
            return Environment.GetEnvironmentVariable("PMT_WFP004")=="deny" && stage=="read" && e is IOException && e.InnerException is SocketException se && se.NativeErrorCode is 10054 or 10053;
        }finally{
            WfpWrite("WFP-RESULT.txt",WfpStamp("PROBE_FINISHED"));
            using var wait=new CancellationTokenSource(TimeSpan.FromSeconds(20));
            while(!File.Exists(WfpPath("WFP-STOP-RELEASE.txt")) && !wait.IsCancellationRequested)
                await Task.Delay(100);
        }
    }

    private static readonly System.Collections.Concurrent.ConcurrentQueue<string> errors=new();
    private const string RootVariable="PMT_AB_ROOT", PinVariable="PMT_AB_PIN";
    internal static bool Validate(X509Certificate? cert,SslPolicyErrors errors)
    {
        if(!Active||cert==null||(errors&~SslPolicyErrors.RemoteCertificateChainErrors)!=0)return false;
        using var root=new X509Certificate2(Convert.FromBase64String(Environment.GetEnvironmentVariable(RootVariable)!));
        using var leaf=new X509Certificate2(cert);
        using var chain=new X509Chain();
        chain.ChainPolicy.TrustMode=X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.CustomTrustStore.Add(root);
        chain.ChainPolicy.RevocationMode=X509RevocationMode.NoCheck; // ephemeral private CA, no CRL
        chain.ChainPolicy.DisableCertificateDownloads=true;
        chain.ChainPolicy.ApplicationPolicy.Add(new Oid("1.3.6.1.5.5.7.3.1"));
        return chain.Build(leaf) && chain.ChainElements.Count==2 &&
            chain.ChainElements[^1].Certificate.RawData.SequenceEqual(root.RawData);
    }

    internal static string Adapt(string json)
    {
        var config=JsonNode.Parse(json)!.AsObject();
        var outbounds=config["outbounds"]!.AsArray();
        foreach(var outbound in outbounds)
            if(outbound?["tag"]?.GetValue<string>()=="vpn" &&
                outbound["streamSettings"]?["tlsSettings"] is JsonObject tls)
                tls["pinnedPeerCertSha256"]=Environment.GetEnvironmentVariable(PinVariable)!;
        // The VM has no independent public VLESS host. Forward its DNS test
        // via the same VLESS backend to our local UDP fixture (both A/B).
        if(config.Remove("dns"))
        {
            for(int i=outbounds.Count-1;i>=0;i--)
                if(outbounds[i]?["tag"]?.GetValue<string>()=="pmt-dns")outbounds.RemoveAt(i);
            var rules=config["routing"]!["rules"]!.AsArray();
            for(int i=rules.Count-1;i>=0;i--)
                if(rules[i]?["outboundTag"]?.GetValue<string>()=="pmt-dns" ||
                    rules[i]?["ruleTag"]?.GetValue<string>()=="pmt-doh-vless")rules.RemoveAt(i);
        }
        return config.ToJsonString();
    }

    // Independent Windows application, separate process. The fixture CA is
    // scoped to curl's command line; the Windows trust store is untouched.
    internal static async Task<bool> Independent(int index, Action<string> note)
    {
        if(!Active||index<=0)return false;
        string folder=Path.Combine(Path.GetTempPath(),"pmt-curl-"+Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(folder);
        try {
            using var ca=new X509Certificate2(Convert.FromBase64String(Environment.GetEnvironmentVariable(RootVariable)!));
            string root=Path.Combine(folder,"ca.pem"), body=Path.Combine(folder,"body.txt");
            await File.WriteAllTextAsync(root,ca.ExportCertificatePem());
            for(int i=1;i<=3;i++)
            {
                var psi=new System.Diagnostics.ProcessStartInfo(Path.Combine(Environment.SystemDirectory,"curl.exe")) {
                    UseShellExecute=false,CreateNoWindow=true,RedirectStandardOutput=true,RedirectStandardError=true
                };
                foreach(var a in new[]{"--noproxy","*","--cacert",root,"--ssl-revoke-best-effort",
                    "--resolve","example.com:443:"+Target,"--max-time","9","--silent","--show-error",
                    "--output",body,"--write-out","%{http_code}|%{local_ip}|%{remote_ip}|%{size_download}","https://example.com/"})
                    psi.ArgumentList.Add(a);
                using var process=System.Diagnostics.Process.Start(psi)!;
                var stdout=process.StandardOutput.ReadToEndAsync();
                var stderr=process.StandardError.ReadToEndAsync();
                using var limit=new CancellationTokenSource(TimeSpan.FromSeconds(12));
                try{await process.WaitForExitAsync(limit.Token);}catch{if(!process.HasExited)process.Kill();throw;}
                var fields=(await stdout).Trim().Split('|');
                await stderr; // no raw network data in evidence
                bool path=fields.Length==4 && IPAddress.TryParse(fields[1],out var local) &&
                    TunWindows.Index(local)==index && fields[2]==Target;
                bool success=process.ExitCode==0 && path && fields[0]=="200" &&
                    fields[3]=="1265" && File.Exists(body) && (await File.ReadAllBytesAsync(body)).SequenceEqual(Enumerable.Repeat((byte)'X',1265));
                note($"AB_CURL {i}/3 EXIT={process.ExitCode} WINTUN={path} HTTP_BODY_1265={success}");
                if(!success)return false;
                await Task.Delay(250);
            }
            return true;
        }finally{Directory.Delete(folder,true);}
    }

    internal static async Task<int> Run(MainWindow window,string directory)
    {
        Directory.CreateDirectory(directory);
        var summary=new List<string>();
        void Note(string line){summary.Add(line);File.WriteAllLines(Path.Combine(directory,"AB-summary.txt"),summary);}
        using var timeout=new CancellationTokenSource(TimeSpan.FromMinutes(5));
        try
        {
            if(!TunWindows.Administrator()||!TunWindows.SupportsWindows||SystemProxy.AnyInUse()||
                TunWindows.OtherVpn()||File.Exists(LocalData.TunRecovery)||File.Exists(LocalData.Recovery))
                throw new InvalidOperationException("Isolated admin WPF runner prerequisites not met");
            Note("Windows "+Environment.OSVersion.Version+" · actual WPF MainWindow");
            var snapshot=TunWindows.Capture(IPAddress.Parse("203.0.113.21"));
            var uplink=snapshot.Addresses.Select(IPAddress.Parse).First(snapshot.HasSource);
            if(TunWindows.Index(uplink)!=snapshot.Uplink)throw new InvalidOperationException("Local VLESS peer is not on expected interface");
            var dnsAnswers=new Dictionary<string,IPAddress>(StringComparer.OrdinalIgnoreCase);
            foreach(var name in new[]{"www.cloudflare.com","example.com"})
            {
                var ip=(await Dns.GetHostAddressesAsync(name,AddressFamily.InterNetwork,timeout.Token)).First();
                dnsAnswers[name]=ip;
            }
            using var caKey=RSA.Create(2048);
            var caRequest=new CertificateRequest("CN=Pomogator isolated AB CA",caKey,HashAlgorithmName.SHA256,RSASignaturePadding.Pkcs1);
            caRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true,false,0,true));
            caRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign|X509KeyUsageFlags.CrlSign,true));
            using var ca=caRequest.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5),DateTimeOffset.UtcNow.AddHours(1));
            using var key=RSA.Create(2048);
            var request=new CertificateRequest("CN=example.com",key,HashAlgorithmName.SHA256,RSASignaturePadding.Pkcs1);
            var san=new SubjectAlternativeNameBuilder();
            foreach(var name in new[]{"example.com","cloudflare-dns.com","dns.google"})san.AddDnsName(name);
            request.CertificateExtensions.Add(san.Build());
            request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false,false,0,true));
            request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature|X509KeyUsageFlags.KeyEncipherment,true));
            request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection{new Oid("1.3.6.1.5.5.7.3.1")},false));
            using var unsigned=request.Create(ca,DateTimeOffset.UtcNow.AddMinutes(-3),DateTimeOffset.UtcNow.AddMinutes(40),RandomNumberGenerator.GetBytes(16));
            using var leaf=unsigned.CopyWithPrivateKey(key);
            // Schannel needs a usable Windows key handle. NativeTunTests uses
            // a PFX round-trip with the user key set, without trusting the CA globally.
            using var httpsCert=new X509Certificate2(leaf.Export(X509ContentType.Pfx),(string?)null,X509KeyStorageFlags.UserKeySet);
            using var upstreamKey=RSA.Create(2048);
            var upstreamRequest=new CertificateRequest("CN=vless-fixture.test",upstreamKey,HashAlgorithmName.SHA256,RSASignaturePadding.Pkcs1);
            var upstreamSan=new SubjectAlternativeNameBuilder();upstreamSan.AddDnsName("vless-fixture.test");
            upstreamRequest.CertificateExtensions.Add(upstreamSan.Build());
            using var transportCert=upstreamRequest.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-3),DateTimeOffset.UtcNow.AddMinutes(40));
            Environment.SetEnvironmentVariable("PMT_AB_FIXTURE","1");
            Environment.SetEnvironmentVariable(RootVariable,Convert.ToBase64String(ca.RawData));
            Environment.SetEnvironmentVariable(PinVariable,Convert.ToHexString(SHA256.HashData(transportCert.RawData)));
            if(!Validate(httpsCert,SslPolicyErrors.RemoteCertificateChainErrors) ||
                Validate(httpsCert,SslPolicyErrors.RemoteCertificateNameMismatch) ||
                Validate(transportCert,SslPolicyErrors.RemoteCertificateChainErrors))
                throw new InvalidOperationException("Fixture certificate validation controls failed");
            Note("TLS: private CA chain and name verified; wrong name and foreign chain rejected, system trust unchanged");

            using var http=new TcpListener(IPAddress.Loopback,0);
            http.Start();
            int httpPort=((IPEndPoint)http.LocalEndpoint).Port;
            using var dns=new UdpClient(new IPEndPoint(IPAddress.Loopback,0));
            int dnsPort=((IPEndPoint)dns.Client.LocalEndPoint!).Port;
            var web=ServeHttps(http,httpsCert,timeout.Token);
            // Isolate server TLS before testing either TUN topology.
            using(var local=new TcpClient())
            {
                await local.ConnectAsync(IPAddress.Loopback,httpPort,timeout.Token);
                await using var ssl=new SslStream(local.GetStream(),false,(_,c,_,e)=>Validate(c,e));
                using var shortTime=CancellationTokenSource.CreateLinkedTokenSource(timeout.Token);
                shortTime.CancelAfter(TimeSpan.FromSeconds(8));
                await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions{TargetHost="example.com"},shortTime.Token);
                await ssl.WriteAsync(Encoding.ASCII.GetBytes("GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n"),shortTime.Token);
                var buf=new byte[4096]; int n=await ssl.ReadAsync(buf,shortTime.Token);
                if(n==0||!Encoding.ASCII.GetString(buf,0,n).StartsWith("HTTP/1.1 200 OK"))throw new InvalidOperationException("Fixture direct TLS/HTTP self-check failed");
            }
            Note("PASS TLS fixture direct loopback self-check, name/chain and HTTP response");
            var dnsTask=ServeDns(dns,dnsAnswers,timeout.Token);
            int upstreamPort=Xray.FreePort(), ready;
            do{ready=Xray.FreePort();}while(ready==upstreamPort);
            var identity=Guid.NewGuid();
            var server=JsonSerializer.Serialize(new{
                log=new{loglevel="none"},
                inbounds=new object[]{
                    new{tag="stand-readiness",listen="127.0.0.1",port=ready,protocol="http"},
                    new{tag="stand-vless",listen=uplink.ToString(),port=upstreamPort,protocol="vless",
                        settings=new{clients=new[]{new{id=identity.ToString("D")}},decryption="none"},
                        streamSettings=new{network="raw",security="tls",tlsSettings=new{certificates=new[]{
                            new{certificate=transportCert.ExportCertificatePem().Split('\n'),key=upstreamKey.ExportRSAPrivateKeyPem().Split('\n')}
                        }}}}
                },
                outbounds=new object[]{new{tag="block",protocol="blackhole"},Redirect("web",httpPort),Redirect("dns",dnsPort)},
                routing=new{rules=new object[]{
                    new{type="field",inboundTag=new[]{"stand-vless"},ip=new[]{"1.1.1.1","8.8.8.8",Target},port="443",network="tcp",outboundTag="web"},
                    new{type="field",inboundTag=new[]{"stand-vless"},ip=new[]{TunConfig.Resolver},port="53",network="udp",outboundTag="dns"}
                }}
            });
            using var backend=await Xray.StartAsync(Path.Combine(AppContext.BaseDirectory,TunConfig.Executable),
                server,ready,timeout.Token,WindowsLifetime.Attach,WindowsLifetime.OwnsLoopback);
            var profile=new Profile("AB fixture",uplink.ToString(),upstreamPort,identity,"tls","raw",
                new Dictionary<string,string>{{"sni","vless-fixture.test"}});
            Note("Same local nonloopback VLESS backend, raw TLS, same fixture server, same expected 1265-byte GET body; no real user profile");
            Note("FIXTURE_VLESS_ONLY_ROUTE=True authenticated stand-vless inbound; readiness inbound blackholed; ephemeral credentials and certificate");
            Note("Fixture-only DNS redirects resolver UDP to local server; example.com is pinned to documentation IPv4, no public proxy service");
            Note("B_ATTEMPT=1; A_NOT_RUN; ROLLBACK_MODE="+RollbackMode);
            bool b=await window.RunAbUi(profile,true,Path.Combine(directory,"B.txt"));
            Note("B="+(b?"PASS":"FAIL"));
            Note("Decision=NO_PACKAGE");
            timeout.Cancel();
            await Task.WhenAll(web,dnsTask);
            foreach(var error in errors.Take(12))Note("FIXTURE_SERVER "+error);
            return b?0:3;
        }
        catch(Exception error)
        {
            Note("BLOCKER "+error.GetType().Name+" 0x"+error.HResult.ToString("X8"));
            foreach(var detail in errors.Take(12))Note("FIXTURE_SERVER "+detail);
            return 2;
        }
        finally
        {
            timeout.Cancel();
            foreach(var v in new[]{"PMT_AB_FIXTURE",RootVariable,PinVariable})Environment.SetEnvironmentVariable(v,null);
        }
    }

    private static object Redirect(string tag,int port)=>new{
        tag,protocol="freedom",settings=new{redirect="127.0.0.1:"+port,
            finalRules=new[]{new{action="allow",ip=new[]{"127.0.0.1/32"}}}}
    };

    private static async Task ServeHttps(TcpListener listener,X509Certificate2 cert,CancellationToken token)
    {
        try
        {
            while(!token.IsCancellationRequested)
            {
                var socket=await listener.AcceptTcpClientAsync(token);
                _=Answer(socket,cert,token);
            }
        }
        catch(OperationCanceledException) when(token.IsCancellationRequested){}
        catch(ObjectDisposedException) when(token.IsCancellationRequested){}
    }
    private static async Task Answer(TcpClient socket,X509Certificate2 cert,CancellationToken token)
    {
        using(socket)
        using(var shortTime=CancellationTokenSource.CreateLinkedTokenSource(token))
        {
            shortTime.CancelAfter(TimeSpan.FromSeconds(Wfp004 ? 40 : 10));
            try
            {
                await using var ssl=new SslStream(socket.GetStream());
                await ssl.AuthenticateAsServerAsync(new SslServerAuthenticationOptions{ServerCertificate=cert,AllowTlsResume=false},shortTime.Token);
                var header=new List<byte>();var one=new byte[1];
                while(header.Count<8192)
                {
                    if(await ssl.ReadAsync(one,shortTime.Token)==0)return;
                    header.Add(one[0]);
                    if(header.Count>=4&&header[^4]==13&&header[^3]==10&&header[^2]==13&&header[^1]==10)break;
                }
                if(!Encoding.ASCII.GetString(header.ToArray()).StartsWith("GET ",StringComparison.Ordinal))return;
                if(Wfp004 && Encoding.ASCII.GetString(header.ToArray()).StartsWith("GET /wfp004 ",StringComparison.Ordinal))
                {
                    WfpWrite("WFP-SERVER-READY.txt",WfpStamp("SERVER_GOT_REQUEST"));
                    while(!File.Exists(WfpPath("WFP-SERVER-RELEASE.txt")))await Task.Delay(100,shortTime.Token);
                }
                // Keep the connection alive briefly so the existing owner/tuple table can see it.
                await Task.Delay(150,shortTime.Token);
                byte[] body=Enumerable.Repeat((byte)'X',1265).ToArray();
                var response=Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 1265\r\nConnection: close\r\n\r\n");
                await ssl.WriteAsync(response,shortTime.Token);
                await ssl.WriteAsync(body,shortTime.Token);
                await ssl.FlushAsync(shortTime.Token);
            }catch(Exception error){errors.Enqueue(error.GetType().Name+" 0x"+error.HResult.ToString("X8"));}
        }
    }
    private static async Task ServeDns(UdpClient socket,Dictionary<string,IPAddress> answers,CancellationToken token)
    {
        try
        {
            while(!token.IsCancellationRequested)
            {
                var message=await socket.ReceiveAsync(token);
                var q=message.Buffer;
                if(q.Length<17||q[4]!=0||q[5]!=1)continue;
                int i=12;var labels=new List<string>();
                while(i<q.Length&&q[i]>0&&q[i]<=63&&i+q[i]<q.Length)
                {int len=q[i++];labels.Add(Encoding.ASCII.GetString(q,i,len));i+=len;}
                if(i+5>q.Length||q[i]!=0)continue;
                i++;ushort type=BinaryPrimitives.ReadUInt16BigEndian(q.AsSpan(i));
                var response=q[..(i+4)].ToList();
                bool known=answers.TryGetValue(string.Join(".",labels),out var address);
                bool data=known&&type==1;
                response[2]=0x81;response[3]=(byte)(known?0x80:0x82);
                response[6]=0;response[7]=(byte)(data?1:0);
                response[8]=response[9]=response[10]=response[11]=0;
                if(data){response.AddRange(new byte[]{0xc0,0x0c,0,1,0,1,0,0,0,0,0,4});response.AddRange(address!.GetAddressBytes());}
                await socket.SendAsync(response.ToArray(),message.RemoteEndPoint,token);
            }
        }
        catch(OperationCanceledException) when(token.IsCancellationRequested){}
        catch(ObjectDisposedException) when(token.IsCancellationRequested){}
    }
}
#endif

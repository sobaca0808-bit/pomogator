                // The test peer forwards ciphertext only. End-to-end public TLS validation remains with each client.
                async Task Relay(){
                    using var incoming=await httpDestination.AcceptTcpClientAsync(timeLimit.Token);
                    using var upstreamWeb=new TcpClient(AddressFamily.InterNetwork);
                    await upstreamWeb.ConnectAsync(IPAddress.Parse(Environment.GetEnvironmentVariable("BENCH_ORIGIN")!),443,timeLimit.Token);
                    Console.WriteLine("PEER ready through VLESS");
                    var a=incoming.GetStream(); var b=upstreamWeb.GetStream();
                    await Task.WhenAny(a.CopyToAsync(b,timeLimit.Token), b.CopyToAsync(a,timeLimit.Token));
                }
                var dll=System.Reflection.Assembly.LoadFrom(Path.Combine(Path.GetDirectoryName(executable)!,"PomogatorVpn.dll"));
                const System.Reflection.BindingFlags f=System.Reflection.BindingFlags.NonPublic|System.Reflection.BindingFlags.Static;
                var method=dll.GetType("Pomogator.Vpn.TunConnectivity",true)!.GetMethod("PinnedHttps",f)!;
                var make=dll.GetType("Pomogator.Vpn.TunWindows",true)!.GetMethod("Http",f)!;
                int builtin=0;
                Func<RemoteCertificateValidationCallback,HttpClient> open=cb=>(HttpClient)make.Invoke(null,new object?[]{fixtureId,cb,"cloudflare-dns.com",web,(Action<int>)(p=>{builtin=p;Console.WriteLine($"BUILTIN CONNECT port={p} {DateTime.UtcNow:O}");}),(Action)(()=>{}),(Action<string>)(v=>Console.WriteLine($"BUILTIN port={builtin} read={v} UTC={DateTime.UtcNow:O}"))})!;
                Console.WriteLine("Fixed origin before Wintun, six second HTTPS budget each");
                var relay=Relay();
                var test=(Task)method.Invoke(null,new object[]{open,timeLimit.Token,"cloudflare-dns.com"})!;
                await test;
                var result=test.GetType().GetProperty("Result")!.GetValue(test);
                Console.WriteLine($"BUILTIN HTTPS port={builtin} {result}");
                if(relay.IsFaulted)Console.WriteLine("RELAY ERROR "+relay.Exception!.GetBaseException().GetType().Name);
                var watch=Capture.Begin(webTarget,443);
                string[] lines;
                int code;
                var start=DateTime.UtcNow;
                using(watch){
                    var outside=Relay();
                    var psi=new ProcessStartInfo(Environment.GetEnvironmentVariable("EXTERNAL_PROBE")!){RedirectStandardOutput=true,UseShellExecute=false};
                    psi.ArgumentList.Add(TunConfig.AdapterId(fixtureId).ToString());
                    psi.ArgumentList.Add(active.Index.ToString());
                    using var childProbe=Process.Start(psi)!;
                    var output=childProbe.StandardOutput.ReadToEndAsync();
                    await childProbe.WaitForExitAsync(timeLimit.Token);
                    code=childProbe.ExitCode;
                    lines=(await output).Split(new[]{'\r','\n'},StringSplitOptions.RemoveEmptyEntries);
                    foreach(var line in lines)Console.WriteLine("EXTERNAL "+line);
                    if(outside.IsFaulted)Console.WriteLine("RELAY ERROR "+outside.Exception!.GetBaseException().GetType().Name);
                    await Task.Delay(350);
                }
                var flow=lines.Single(s=>s.StartsWith("FLOW ")).Split(' ');
                var p=int.Parse(flow[1]);
                var begin=DateTimeOffset.Parse(flow[2]).UtcDateTime;
                Require(begin>=start&&p!=builtin,"wrong tuple");
                var e=new AckReadOffline.TcpEvidence(false,new AckReadOffline.Spec("external",begin,p,active.Index,webTarget,443,TunConfig.Address,DateTime.UtcNow));
                e.FileRead(watch.P);Console.WriteLine(e.Describe());
                Console.WriteLine($"ETL total={e.total} EOF={e.complete} unknown={e.unparsed} errors={e.bad}");
                Require(code==0&&e.ack!=null&&e.seg!=null&&e.complete,"external control failure");
                var first=DateTimeOffset.Parse(lines.Single(s=>s.StartsWith($"READ {p} ")).Split(' ')[2]).UtcDateTime;
                Require(e.seg!.Time<=first,"read mismatch");
                Console.WriteLine("PASS independent process + internal tuple + ACK + first read + TLS + HTTP");
            }
            crashed.RequestGracefulStop(console.Signal);
        }
        finally { if(!await TunWindows.WaitClean(recovery,TimeSpan.FromSeconds(5)))Require(await TunWindows.Recover(recovery),"cleanup"); }
        Require(TunWindows.Index(web)==beforeWeb && TunWindows.Index(dns)==beforeDns && TunWindows.MatchesBaseline(snapshot,TunWindows.Capture(peer)),"restore");
        Console.WriteLine("PASS route and DNS baseline");

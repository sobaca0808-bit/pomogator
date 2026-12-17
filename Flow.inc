                var watch=Capture.Begin(webTarget,httpPort);
                var start=DateTime.UtcNow;
                DateTime first=default;
                string status="unknown";
                using(watch){
                    using var http=TunWindows.Http(fixtureId,(_,candidate,_,errors)=>
                        candidate?.GetCertHashString()==certificate.Thumbprint &&
                        (errors&SslPolicyErrors.RemoteCertificateNameMismatch)==0,
                        requiredHost:tlsHost,pinnedAddress:web,
                        connected:p=>{sourcePort=p;Console.WriteLine($"CONNECT UTC {DateTime.UtcNow:O} port {p} destination {webTarget}:{httpPort} Wintun IF {active.Index}");},
                        received:()=>{if(!received)first=DateTime.UtcNow;received=true;},readStatus:v=>status=v);
                    using var reply=await http.PostAsync(endpoint,new ByteArrayContent(requestBody),timeLimit.Token);
                    var body=await reply.Content.ReadAsByteArrayAsync(timeLimit.Token);
                    Require(reply.StatusCode==HttpStatusCode.OK&&body.SequenceEqual(responseBody)&&received,"HTTPS mismatch");
                    Console.WriteLine($"READ first UTC {first:O} port {sourcePort} last={status} HTTP 200 verified {body.Length} bytes UTC {DateTime.UtcNow:O}");
                    await tcp;
                    await Task.Delay(400);
                }
                var e=new AckReadOffline.TcpEvidence(false,new AckReadOffline.Spec("bench",start,sourcePort,active.Index,webTarget,httpPort,TunConfig.Address,DateTime.UtcNow));
                e.FileRead(watch.P);
                Console.WriteLine(e.Describe());
                Require(e.ack!=null&&e.seg!=null&&e.seg.Time<=first&&e.complete,"Inner ACK evidence missing");
                Console.WriteLine("PASS inner Wintun tuple + first read + TLS + body");
            }
            crashed.RequestGracefulStop(console.Signal);
        }
        finally { if(!await TunWindows.WaitClean(recovery,TimeSpan.FromSeconds(5)))Require(await TunWindows.Recover(recovery),"cleanup"); }
        Require(TunWindows.Index(web)==beforeWeb && TunWindows.Index(dns)==beforeDns && TunWindows.MatchesBaseline(snapshot,TunWindows.Capture(peer)),"restore");
        Console.WriteLine("PASS route and DNS baseline");

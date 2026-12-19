using Microsoft.Diagnostics.Tracing;
using System.Globalization;
using System.Text.Json;
using System.Text.RegularExpressions;

record Meta011(string Name,string Type,string? Raw,string? Hex,string? Decoded);
record Afd011(int Id,int Version,string Name,int HeaderPid,int HeaderTid,long Qpc,bool Undecoded,List<Meta011> Fields);
record Tcp011(int Id,string Name,int Pid,long Qpc,Dictionary<string,string> Fields);
static class Decoder014{
 const string TCP="Microsoft-Windows-TCPIP",AFD="Microsoft-Windows-Winsock-AFD";
 // Only structured address/port and socket/event identity metadata, never traffic contents,
 // credentials, paths, arbitrary string or packet buffers.
 static bool Address(string n)=>Regex.IsMatch(n,@"(?i)^(address|addr|localaddress|remoteaddress|localsockaddr|remotesockaddr|sockaddr|sourceaddress|destinationaddress|srcaddr|dstaddr|localaddr|remoteaddr|peeraddress|bindaddress|connectaddress|ipaddress|ipv4address|ipv6address|sourceaddr|destaddr|transportaddress|localendpointaddress|remoteendpointaddress|address[12])$");
 static bool Meta(string n)=>Address(n)||Regex.IsMatch(n,@"(?i)port|addr(length|family|type|size)|endpoint|handle|socket|fileobject|(^|_)pid|processid|processstartkey|threadid|(^|_)tid|tcb|connection|connid|status|error|reason|flags|operation|protocol|family|request|(^|_)id$|^type$|^length$|^size$|^numbytes$|^bufferlength$|^bytes$|^count$|^state$|^enterexit$|^location$|^buffercount$|^seqno$|^requestflags$");
 static string? IPv4(byte[] b)=>b.Length>=8&&b[0]==2&&b[1]==0?$"{new IPAddress(b.AsSpan(4,4))}:{(b[2]<<8)|b[3]}":null;
 static Meta011 Field(TraceEvent e,int i,string n){
  try{
   object? v=e.PayloadValue(i);
   string type=v?.GetType().FullName??"null";
   if(v==null)return new(n,type,null,null,null);
   bool allowed=Meta(n)&&!Regex.IsMatch(n,@"(?i)path|image|command|payload|userdata|packet|content|secret|key(?!$)|name$|^buffer$");
   // ProcessStartKey is an identifier, not connection material.
   if(n.Equals("ProcessStartKey",StringComparison.OrdinalIgnoreCase))allowed=true;
   if(!allowed)return new(n,type,null,null,null);
   if(v is byte[] b){
    if(!Address(n)||b.Length>128)return new(n,type,null,null,null);
    return new(n,type,null,Convert.ToHexString(b),IPv4(b));
   }
   if(v is Array ar){
    if(!Address(n)||ar.Length>128)return new(n,type,null,null,null);
    if(ar.Cast<object>().Any(x=>x is not (byte or sbyte or short or ushort or int or uint or long or ulong)))return new(n,type,null,null,null);
    return new(n,type,string.Join(",",ar.Cast<object>().Select(x=>Convert.ToString(x,CultureInfo.InvariantCulture))),null,null);
   }
   if(v is string s){
    if(!Address(n)&&!Regex.IsMatch(n,@"(?i)port"))return new(n,type,null,null,null);
    if(s.Length>200||!Regex.IsMatch(s,@"^[0-9A-Fa-fxX.:\[\]()% ,\-]+$"))return new(n,type,null,null,null);
    return new(n,type,s,null,null);
   }
   if(v is IPAddress or IPEndPoint)return Address(n)?new(n,type,v.ToString(),null,null):new(n,type,null,null,null);
   if(v is byte or sbyte or short or ushort or int or uint or long or ulong or IntPtr or UIntPtr or bool||v.GetType().IsEnum)
    return new(n,type,Convert.ToString(v,CultureInfo.InvariantCulture),null,null);
   return new(n,type,null,null,null);
  }catch{return new(n,"decode-error",null,null,null);}
 }
 static string F(Tcp011 r,string k)=>r.Fields.TryGetValue(k,out var v)?v:"";
 static long N(Tcp011 r,string k)=>long.TryParse(F(r,k),out var n)?n:long.MinValue;
 static bool Tuple(Tcp011 r,string a,string b)=>F(r,"LocalAddress")==a&&F(r,"RemoteAddress")==b||F(r,"LocalSockAddr")==a&&F(r,"RemoteSockAddr")==b;
 public static bool Run(string etl,string report,int probePid,long traceReady,string output){
  var lines=new List<string>();
  void L(string s)=>lines.Add(s);
  bool ok=false;
  try{
   var flow=Regex.Matches(report,@"(?m)^FLOW (\d+) \S+ pid=(\d+) ([\d.]+):(\d+) -> ([\d.]+):443 if=(\d+) UTC=\S+");
   var route=Regex.Matches(report,@"(?m)^ROUTE_READY \S+ IF=(\d+) session=([0-9a-f]{32}) source=([\d.]+)");
   var reads=Regex.Matches(report,@"(?m)^READ ([\d.]+):(\d+) \S+ bytes=(\d+)");
   var cnt=Regex.Matches(report,@"(?m)^CONNECTING (\d+) ");
   if(flow.Count!=1||route.Count!=1||reads.Count!=1||cnt.Count!=1)throw new IOException("missing/ambiguous 007 tuple/read/route");
   var f=flow[0];var r=route[0];var read=reads[0];
   int port=int.Parse(f.Groups[1].Value),pid=int.Parse(f.Groups[2].Value),n=int.Parse(read.Groups[3].Value);
   string local=f.Groups[3].Value+":"+port,remote=f.Groups[5].Value+":443";
   bool identity=pid==probePid&&port==int.Parse(f.Groups[4].Value)&&port==int.Parse(cnt[0].Groups[1].Value)&&f.Groups[3].Value==r.Groups[3].Value&&f.Groups[6].Value==r.Groups[1].Value&&f.Groups[5].Value=="1.1.1.1"&&read.Groups[1].Value+":"+read.Groups[2].Value==local&&n>0;
   bool packet=report.Contains("OBSERVATION MATCHED")&&report.Contains("REQUEST_COUNT=1 TLS_HELLO_COUNT=1 AUTHORIZED=1")&&report.Contains("WINTUN_COMPONENT verified")&&!report.Contains("WINTUN_COMPONENT UNKNOWN")&&!report.Contains("INCOMPLETE");
   bool pLoss=report.Contains("ETW перед остановкой · EventsLost=0, LogBuffersLost=0, RealTimeBuffersLost=0");
   L($"APP PROBE=P1 local=TUN:{port} remote=TARGET:443 IF={r.Groups[1].Value} READ_BYTES={n} IDENTITY={identity} PKTMON_MATCH={packet} PKTMON_ZERO_LOSS={pLoss} REQUESTS=1");
   var err=Regex.Match(report,@"(?m)^PROBE_READ_ERROR .*?socket_code=(\d+)");
   L($"APP_TLS_VALIDATION_TEST_CERTIFICATE; HTTP200={Regex.IsMatch(report,@"(?m)^HTTP 200 ")} READ_ERROR_CODE={(err.Success?err.Groups[1].Value:"not_recorded")} SUCCESSFUL_READ_QPC=UNKNOWN (007 logs successful read UTC only)");
   var afd=new List<Afd011>();var tcp=new List<Tcp011>();int total=0,unhandled=0,selected=0;bool capped=false;
   using var src=new ETWTraceEventSource(etl);
   Guid ap=Guid.Parse("E53C6823-7BB8-44BB-90DC-3F86090D48A6"),tp=Guid.Parse("2F07E2EE-15DB-40F1-90EF-9D7BA282188A");
   void Capture(TraceEvent e,bool und){
    bool a=e.ProviderGuid==ap,t=e.ProviderGuid==tp;if(!a&&!t)return;total++;if(und)unhandled++;
    if(total>600000){capped=true;return;}
    if(e.TimeStampQPC<traceReady)return;var name=e.EventName;
    if(t&&!Regex.IsMatch(name,@"(?i)connect|delivery|DataTransferReceive|FastRx|request|close|abort|rst|drop"))return;
    if(a&&!Regex.IsMatch(name,@"(?i)create|bind|connect|receive|cleanup|close|abort|disconnect"))return;
    if(++selected>200000){capped=true;return;}
    var fields=new List<Meta011>();var names=e.PayloadNames??Array.Empty<string>();
    for(int i=0;i<names.Length;i++)fields.Add(Field(e,i,names[i]));
    if(a)afd.Add(new((int)e.ID,(int)e.Version,e.EventName,e.ProcessID,e.ThreadID,e.TimeStampQPC,und,fields));
    else{var vals=new Dictionary<string,string>();foreach(var m in fields){var val=m.Decoded??m.Raw;if(val!=null)vals[m.Name]=val;}tcp.Add(new((int)e.ID,e.EventName,e.ProcessID,e.TimeStampQPC,vals));}
   }
   src.Dynamic.All+=e=>Capture(e,false);src.UnhandledEvents+=e=>Capture(e,true);
   bool eof=src.Process();
   L($"ETW DECODE_COMPLETE={eof} ETL_EVENTS_LOST={src.EventsLost} TOTAL={total} SELECTED={selected} UNHANDLED={unhandled} CAP={capped} FREQ={Stopwatch.Frequency}");
   string A(Afd011 x,string k)=>x.Fields.FirstOrDefault(z=>z.Name.Equals(k,StringComparison.OrdinalIgnoreCase)) is { } v?v.Decoded??v.Raw??"":"";
   bool Status(Afd011 x)=>A(x,"Status")=="0";
   bool Name(Afd011 x,string v)=>x.Name.Contains(v,StringComparison.OrdinalIgnoreCase);
   var locals=afd.Where(x=>Name(x,"Bind")&&A(x,"Address")==local&&Status(x)).ToArray();
   var remotes=afd.Where(x=>Name(x,"Connect")&&A(x,"Address")==remote&&Status(x)).ToArray();
   var eps=locals.Select(x=>A(x,"Endpoint")).Where(x=>x!="").Intersect(remotes.Select(x=>A(x,"Endpoint"))).Distinct().ToArray();
   L($"CANDIDATES LOCAL={locals.Length} REMOTE={remotes.Length} ENDPOINT_INTERSECTION={eps.Length}");
   if(eps.Length!=1)throw new IOException("Endpoint intersection not unique");
   string ep=eps[0];
   var eRows=afd.Where(x=>A(x,"Endpoint")==ep).OrderBy(x=>x.Qpc).ToArray();
   var creates=eRows.Where(x=>Name(x,"Create")&&A(x,"ProcessId")==pid.ToString()&&A(x,"AddressFamily")=="2"&&A(x,"SocketType")=="1"&&A(x,"Protocol")=="6"&&Status(x)).ToArray();
   var b0=eRows.Where(x=>Name(x,"Bind")&&A(x,"Address")==f.Groups[3].Value+":0"&&Status(x)).ToArray();
   var assigned=locals.Where(x=>A(x,"Endpoint")==ep).ToArray();
   var connects=remotes.Where(x=>A(x,"Endpoint")==ep).ToArray();
   var tcs=tcp.Where(x=>x.Name.Contains("ConnectTcbComplete",StringComparison.OrdinalIgnoreCase)&&Tuple(x,local,remote)&&N(x,"ProcessId")==pid&&N(x,"Status")==0&&F(x,"Tcb")!="").ToArray();
   L($"LIFE CREATE={creates.Length} BIND0={b0.Length} ASSIGNED={assigned.Length} CONNECT={connects.Length} TCP_COMPLETE={tcs.Length}");
   if(creates.Length!=1||b0.Length<1||assigned.Length<1||connects.Length<1||tcs.Length!=1)throw new IOException("incomplete/ambiguous lifetime events");
   long c=creates[0].Qpc,zb=b0.Min(x=>x.Qpc),ab=assigned.Min(x=>x.Qpc),co=connects.Min(x=>x.Qpc),tc=tcs[0].Qpc;
   string tcb=F(tcs[0],"Tcb");
   var ac=eRows.Where(x=>Name(x,"Connect")&&x.Name.EndsWith("/Connected",StringComparison.OrdinalIgnoreCase)&&Status(x)&&x.Qpc>=co).ToArray();
   var closes=eRows.Where(x=>Name(x,"Close")&&x.Qpc>co&&Status(x)).ToArray();
   long end=closes.Length>0?closes[0].Qpc:0;
   var recv=eRows.Where(x=>Name(x,"Receive")&&Status(x)&&int.TryParse(A(x,"BufferLength"),out int len)&&len>0&&x.Qpc>tc&&x.Qpc<end).ToArray();
   var deliver=tcp.Where(x=>F(x,"Tcb")==tcb&&x.Name.Contains("DeliverySatisfied",StringComparison.OrdinalIgnoreCase)&&N(x,"RequestStatus")==0&&N(x,"Length")>0&&x.Qpc>tc&&x.Qpc<end).ToArray();
   bool reused=eRows.Any(x=>Name(x,"Create")&&x.Qpc>ab&&x.Qpc<end);
   bool order=traceReady<c&&c<=zb&&zb<=ab&&ab<=co&&ab<=tc&&end>tc&&connects.All(x=>x.Qpc<end)&&assigned.All(x=>x.Qpc<end)&&b0.All(x=>x.Qpc<=ab)&&ac.Any(x=>x.Qpc>=tc-Stopwatch.Frequency/1000&&x.Qpc<end)&&!reused;
   L($"CHAIN BEFORE_CREATE={traceReady<c} ORDER={order} REUSED={reused} AFD_CONNECTED={ac.Length} AFD_RECEIVE={recv.Length} TCP_DELIVERY={deliver.Length} AFD_CLOSE={closes.Length}");
   void Emit(Afd011 x,string role){
    var a=x.Fields.FirstOrDefault(v=>v.Name=="Address");
    string addr=a?.Decoded==local?$"TUN:{port}":a?.Decoded==remote?"TARGET:443":a?.Decoded==f.Groups[3].Value+":0"?"TUN:0":"-";
    string portHex=a?.Hex is {Length:>=8} raw?raw.Substring(4,4):"-";
    L($"AFD {role} id={x.Id} v={x.Version} {x.Name} QPC_REL={x.Qpc-traceReady} ENDPOINT=E1 PID={(x.HeaderPid==pid?"P1":x.HeaderPid==4?"SYSTEM":"OTHER")} Status={A(x,"Status")} EnterExit={A(x,"EnterExit")} Address={addr} Type={a?.Type??"-"} PortNetworkHex={portHex} BufferLength={A(x,"BufferLength")}");
   }
   Emit(creates[0],"CREATE");Emit(b0[0],"BIND_REQUEST");Emit(assigned[0],"BIND_ASSIGNED");Emit(connects[0],"CONNECT");
   foreach(var x in ac.Take(4))Emit(x,"CONNECTED");
   L($"TCP id={tcs[0].Id} {tcs[0].Name} QPC_REL={tc-traceReady} TCB=T1 PAYLOAD_PID=P1 local=TUN:{port} remote=TARGET:443 Status=0");
   foreach(var x in recv.Take(12))Emit(x,"RECEIVE");
   foreach(var x in deliver.Take(12))L($"TCP id={x.Id} {x.Name} QPC_REL={x.Qpc-traceReady} TCB=T1 Length={N(x,"Length")} Status={N(x,"RequestStatus")}");
   if(closes.Length>0)Emit(closes[0],"CLOSE");
   // One positive read is proved by the real 007 Read result plus the same endpoint's
   // receive and TCP delivery; the successful app-read QPC is not supplied by 007.
   ok=identity&&packet&&pLoss&&eof&&src.EventsLost==0&&!capped&&unhandled==0&&order&&recv.Length>0&&deliver.Length>0&&!(err.Success&&err.Groups[1].Value=="10054");
  }catch(Exception e){L("LINK_UNKNOWN reason="+e.Message);}
  L("LINK="+(ok?"PROVED":"UNKNOWN"));
  File.WriteAllLines(output,lines);
  foreach(var l in lines)Console.WriteLine(l);
  return ok;
 }
}

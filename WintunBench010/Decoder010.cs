using Microsoft.Diagnostics.Tracing;
using System.Globalization;
using System.Text.Json;
using System.Text.RegularExpressions;

record Meta011(string Name,string Type,string? Raw,string? Hex,string? Decoded);
record Afd011(int Id,int Version,string Name,int HeaderPid,int HeaderTid,long Qpc,bool Undecoded,List<Meta011> Fields);
record Tcp011(int Id,string Name,int Pid,long Qpc,Dictionary<string,string> Fields);
static class Decoder010{
 const string TCP="Microsoft-Windows-TCPIP",AFD="Microsoft-Windows-Winsock-AFD";
 // Only structured address/port and socket/event identity metadata, never traffic contents,
 // credentials, paths, arbitrary string or packet buffers.
 static bool Address(string n)=>Regex.IsMatch(n,@"(?i)^(address|addr|localaddress|remoteaddress|localsockaddr|remotesockaddr|sockaddr|sourceaddress|destinationaddress|srcaddr|dstaddr|localaddr|remoteaddr|peeraddress|bindaddress|connectaddress|ipaddress|ipv4address|ipv6address|sourceaddr|destaddr|transportaddress|localendpointaddress|remoteendpointaddress|address[12])$");
 static bool Meta(string n)=>Address(n)||Regex.IsMatch(n,@"(?i)port|addr(length|family|type|size)|endpoint|handle|socket|fileobject|(^|_)pid|processid|processstartkey|threadid|(^|_)tid|tcb|connection|connid|status|error|reason|flags|operation|protocol|family|request|(^|_)id$|^type$|^length$|^size$|^numbytes$|^bufferlength$|^bytes$|^count$|^state$");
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
 public static int Run(string etl,string controlsPath,string peersPath,string providersPath,string dest){
  var c=JsonSerializer.Deserialize<Controls>(File.ReadAllText(controlsPath))!;
  var peers=JsonSerializer.Deserialize<List<Peer.PeerMark>>(File.ReadAllText(peersPath))!;
  var wanted=File.ReadAllLines(providersPath).Select(l=>l.Split('|')).Where(x=>x.Length==2).ToDictionary(x=>Guid.Parse(x[1]),x=>x[0]);
  var f=c.Flows.SingleOrDefault();
  var report=new List<string>();
  void L(string s){report.Add(s);Console.WriteLine(s);}
  var afd=new List<Afd011>();var tcp=new List<Tcp011>();var counts=new Dictionary<string,int>();var unds=new Dictionary<string,int>();bool capped=false;
  using var src=new ETWTraceEventSource(etl);
  void Capture(TraceEvent e,bool und){
    if(!wanted.TryGetValue(e.ProviderGuid,out var prov))return;
    counts[prov]=counts.GetValueOrDefault(prov)+1;
    if(und)unds[prov]=unds.GetValueOrDefault(prov)+1;
    // Keep an explicit 10ms margin around actual socket creation through close return.
    // No endpoint, PID, event ID or address filters are applied to AFD here.
    if(f==null||e.TimeStampQPC<f.Start-c.Frequency/100||e.TimeStampQPC>f.Closed+c.Frequency/100)return;
    if(afd.Count+tcp.Count>=10000){capped=true;return;}
    var fields=new List<Meta011>();var names=e.PayloadNames??Array.Empty<string>();
    for(int i=0;i<names.Length;i++)fields.Add(Field(e,i,names[i]));
    if(prov==AFD)afd.Add(new((int)e.ID,(int)e.Version,e.EventName,e.ProcessID,e.ThreadID,e.TimeStampQPC,und,fields));
    if(prov==TCP){
     var vals=new Dictionary<string,string>();
     foreach(var m in fields){var val=m.Decoded??m.Raw;if(val!=null)vals[m.Name]=val;}
     tcp.Add(new((int)e.ID,e.EventName,e.ProcessID,e.TimeStampQPC,vals));
    }
  }
  src.Dynamic.All+=e=>Capture(e,false);src.UnhandledEvents+=e=>Capture(e,true);
  bool ok=src.Process();
  var path=Path.Combine(Path.GetDirectoryName(dest)!,"afd-before-endpoint.json");
  File.WriteAllText(path,JsonSerializer.Serialize(afd.OrderBy(r=>r.Qpc),new JsonSerializerOptions{WriteIndented=true}));
  L($"DECODE_COMPLETE={ok} ETL_FINAL_EVENTS_LOST={src.EventsLost} QPC_FREQ={c.Frequency} WINDOW_CAPPED={capped}");
  foreach(var provider in wanted.Values)L($"PROVIDER {provider} events={counts.GetValueOrDefault(provider)} unhandled={unds.GetValueOrDefault(provider)}");
  L($"AFD_PREFILTER_COUNT={afd.Count} TCP_WINDOW_COUNT={tcp.Count} FILTER=QPC_ONLY NO_PID_OR_ENDPOINT_FILTER=True");
  bool success=false;
  if(f!=null){
   L($"WINDOW qpc_min={f.Start-c.Frequency/100} qpc_max={f.Closed+c.Frequency/100} CREATE=[{f.Start},{f.Created}] BIND=[{f.BindBegin},{f.BindEnd}] CONNECT=[{f.ConnectBegin},{f.Connected}] READ=[{f.ReadBegin},{f.ReadEnd}] CLOSE=[{f.End},{f.Closed}]");
   string local=$"{f.Source}:{f.LocalPort}",remote=$"{f.Remote}:{f.RemotePort}";
   L($"APP {local}->{remote} PID={f.Pid} HANDLE={f.Handle} BIND_REQUESTED_PORT={f.BindRequestedPort} ACTUAL_LOCAL_PORT={f.LocalPort} IF={f.If} SESSION={f.Session} OWNER={f.OwnerVerified} ROUTE={f.RouteAtRead} BYTES={f.Bytes} ERROR={f.Error} MATCH={f.ResponseMatch}");
   var con=tcp.Where(x=>x.Id==1033&&Tuple(x,local,remote)&&N(x,"ProcessId")==f.Pid&&N(x,"Status")==0&&x.Qpc>=f.ConnectBegin&&x.Qpc<=f.Connected).ToArray();
   var tcbs=con.Select(x=>F(x,"Tcb")).Where(x=>x!="").Distinct().ToArray();
   foreach(var x in con)L($"TCP_MATCH {x.Name} id={x.Id} QPC={x.Qpc} HEADER_PID={x.Pid} "+string.Join(" | ",x.Fields.Select(y=>y.Key+"="+y.Value)));
   foreach(var x in tcp.Where(x=>tcbs.Length==1&&F(x,"Tcb")==tcbs[0]&&x.Qpc>=f.ConnectBegin&&x.Qpc<=f.ReadEnd&&(x.Id==1156||x.Id==1158||x.Id==1602||x.Id==1074)))L($"TCP_DATA {x.Name} id={x.Id} QPC={x.Qpc} "+string.Join(" | ",x.Fields.Select(y=>y.Key+"="+y.Value)));
   L($"AFD_APP_HEADER_CANDIDATES={afd.Count(x=>x.HeaderPid==f.Pid)} (diagnostic only; must not use PID alone)");
   foreach(var a in afd.Where(x=>x.HeaderPid==f.Pid).Take(100))L($"AFD_CANDIDATE id={a.Id} v={a.Version} {a.Name} QPC={a.Qpc} PID={a.HeaderPid} TID={a.HeaderTid} "+string.Join(" | ",a.Fields.Select(x=>$"{x.Name}[{x.Type}]={x.Raw??x.Hex??"(not exported)"}{(x.Decoded!=null?" -> "+x.Decoded:"")}")));
   success=c.Flows.Count==1&&peers.Count==1&&peers[0].Action=="SEND"&&f.Bytes==1&&f.Error==0&&f.ResponseMatch&&f.OwnerVerified&&f.RouteAtRead&&f.BindRequestedPort==0&&f.LocalPort>0&&tcbs.Length==1;
  }
  L($"CONTROL_SUCCESS={success} AFD_LINK_EVALUATION=OFFLINE_REQUIRED (capture success does not prove binding)");
  File.WriteAllLines(dest,report);
  return ok&&!capped&&src.EventsLost==0&&success&&afd.Count>0?0:6;
 }
}

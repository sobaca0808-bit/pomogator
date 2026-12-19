using Microsoft.Diagnostics.Tracing;
using System.Globalization;
using System.Text.Json;
using System.Text.RegularExpressions;

record Meta016(string Name,string Type,string? Raw,string? Decoded);
record Event016(string Provider,int Id,int Version,string Name,int HeaderPid,int HeaderTid,long Qpc,bool Undecoded,List<Meta016> Fields);
static class Decoder016 {
 const string TCP="Microsoft-Windows-TCPIP",AFD="Microsoft-Windows-Winsock-AFD";
 static bool Eq(string a,string b)=>a.Equals(b,StringComparison.OrdinalIgnoreCase);
 static bool Address(string n)=>Regex.IsMatch(n,@"(?i)^(address|addr|localaddress|remoteaddress|localsockaddr|remotesockaddr|sockaddr|sourceaddress|destinationaddress|srcaddr|dstaddr|localaddr|remoteaddr|peeraddress|bindaddress|connectaddress|ipaddress|ipv4address|ipv6address|sourceaddr|destaddr|transportaddress|localendpointaddress|remoteendpointaddress|address[12])$");
 static bool Ident(string n)=>Regex.IsMatch(n,@"(?i)^(tcb|tcp(tcb|controlblock)|tcb(address|pointer|id)|endpoint|endpoint(address|pointer|id)|socket|sockethandle|handle|fileobject|connection|connid|connectionid|request|requestid|requestpointer|processstartkey|process|thread|activityid|[a-z]*id)$");
 static bool Num(string n)=>Regex.IsMatch(n,@"(?i)^(.*(length|size|bytes|count|status|error|reason|flags|port|family|protocol|type|state|seqno)|enterexit|location|operation|addressfamily|socktype|processid|pid|threadid|tid|interfaceindex|ifindex)$");
 static bool Pid(string n)=>Regex.IsMatch(n,@"(?i)^(pid|processid|process_id)$");
 static bool Tid(string n)=>Regex.IsMatch(n,@"(?i)^(tid|threadid|thread_id)$");
 static string? SockAddr(byte[] b){
  if(b.Length>=8&&b[0]==2&&b[1]==0)return $"{new IPAddress(b.AsSpan(4,4))}:{(b[2]<<8)|b[3]}";
  if(b.Length>=28&&b[0]==23&&b[1]==0)return $"[{new IPAddress(b.AsSpan(8,16))}]:{(b[2]<<8)|b[3]}";
  return null;
 }
 static string? Number(object v) {
  if(v is IntPtr ip)return unchecked((ulong)ip.ToInt64()).ToString(CultureInfo.InvariantCulture);
  if(v is UIntPtr up)return up.ToUInt64().ToString(CultureInfo.InvariantCulture);
  if(v.GetType().IsEnum){try{return Convert.ToInt64(v,CultureInfo.InvariantCulture).ToString(CultureInfo.InvariantCulture);}catch{return null;}}
  return v is byte or sbyte or short or ushort or int or uint or long or ulong or bool?Convert.ToString(v,CultureInfo.InvariantCulture):null;
 }
 static string? Canon(string? v){
  if(v==null)return null;
  if(v.StartsWith("0x",StringComparison.OrdinalIgnoreCase)&&ulong.TryParse(v.AsSpan(2),NumberStyles.HexNumber,CultureInfo.InvariantCulture,out ulong h))return h.ToString(CultureInfo.InvariantCulture);
  if(ulong.TryParse(v,NumberStyles.Integer,CultureInfo.InvariantCulture,out ulong u))return u.ToString(CultureInfo.InvariantCulture);
  if(long.TryParse(v,NumberStyles.Integer,CultureInfo.InvariantCulture,out long s))return unchecked((ulong)s).ToString(CultureInfo.InvariantCulture);
  return null;
 }
 static Meta016 Field(TraceEvent e,int i,string n){
  try{
   object? v=e.PayloadValue(i);string type=v?.GetType().FullName??"null";
   if(v==null)return new(n,type,null,null);
   // No packet/content buffers, free text, paths, secrets or arbitrary payload values.
   if(Address(n)){
    if(v is byte[] b)return new(n,type,null,SockAddr(b));
    if(v is IPAddress or IPEndPoint)return new(n,type,null,v.ToString());
    if(v is string s&&s.Length<=100&&(IPAddress.TryParse(s,out _)||IPEndPoint.TryParse(s,out _)))return new(n,type,null,s);
    return new(n,type,null,null);
   }
   if(!Ident(n)&&!Num(n)&&!Pid(n)&&!Tid(n))return new(n,type,null,null);
   if(Regex.IsMatch(n,@"(?i)password|secret|credential|payload|userdata|packet|content|path|image|command|key")&&!Eq(n,"ProcessStartKey"))return new(n,type,null,null);
   string? val=Number(v);
   if(val==null&&v is string text&&text.Length<=32&&Canon(text)!=null)val=text;
   return new(n,type,val,null);
  }catch{return new(n,"decode-error",null,null);}
 }
 static string V(Event016 e,string k)=>e.Fields.FirstOrDefault(x=>Eq(x.Name,k)) is {} f?f.Decoded??f.Raw??"":"";
 static long N(Event016 e,string k)=>long.TryParse(V(e,k),NumberStyles.Integer,CultureInfo.InvariantCulture,out var n)?n:long.MinValue;
 static string? Key(Event016 e,string k)=>Canon(V(e,k));
 static bool Tuple(Event016 e,string a,string b)=>(V(e,"LocalAddress")==a&&V(e,"RemoteAddress")==b)||(V(e,"LocalSockAddr")==a&&V(e,"RemoteSockAddr")==b);
 static bool IsAfd(Event016 e,string name)=>Eq(e.Name,name);
 static bool TcbField(string n)=>Regex.IsMatch(n,@"(?i)^(tcb|tcp(tcb|controlblock)|tcb(address|pointer|id))$");
 static bool SameTcb(Event016 e,string tcb)=>e.Fields.Any(f=>TcbField(f.Name)&&Canon(f.Raw)==tcb);
 sealed class Alias {
  readonly Dictionary<string,string> ids=new(StringComparer.Ordinal),pids=new(StringComparer.Ordinal),ips=new(StringComparer.Ordinal);
  public Alias(string source,string target){if(source!="")ips[source]="TUN";if(target!=""&&target!=source)ips[target]="TARGET";}
  static string Map(Dictionary<string,string> map,string key,string prefix){
   if(!map.TryGetValue(key,out var v)){v=prefix+(map.Count+1).ToString(CultureInfo.InvariantCulture);map[key]=v;}return v;
  }
  public string Id(string key)=>key=="0"?"0":Map(ids,key,"I");
  public string P(string key)=>key=="4"?"SYSTEM":key=="0"?"0":Map(pids,key,"P");
  public string AddressValue(string? v){
   if(v==null)return "[withheld]";
   if(IPAddress.TryParse(v,out var ip))return Map(ips,ip.ToString(),"ADDR");
   if(IPEndPoint.TryParse(v,out var ep))return Map(ips,ep.Address.ToString(),"ADDR")+":"+ep.Port;
   return "[withheld]";
  }
  public string? Public(Meta016 f){
   if(Address(f.Name))return AddressValue(f.Decoded);
   if(f.Raw==null)return null;
   if(Pid(f.Name))return Canon(f.Raw) is string p?P(p):null;
   if(Tid(f.Name)||Ident(f.Name))return Canon(f.Raw) is string i?Id(i):null;
   return Num(f.Name)?f.Raw:null;
  }
  public object Row(Event016 e,long q)=>new {provider=e.Provider,id=e.Id,version=e.Version,name=e.Name,qpc=e.Qpc,qpc_rel=e.Qpc-q,header_pid=P(e.HeaderPid.ToString()),header_tid=Id(e.HeaderTid.ToString()),undecoded=e.Undecoded,fields=e.Fields.Select(f=>new {name=f.Name,type=f.Type,value=Public(f)}).ToArray()};
 }
 public static bool Run(string etl,string report,int probePid,long traceReady,string output){
  var lines=new List<string>();void L(string s)=>lines.Add(s);
  bool ok=false;
  try{
   var flow=Regex.Matches(report,@"(?m)^FLOW (\d+) \S+ pid=(\d+) ([\d.]+):(\d+) -> ([\d.]+):443 if=(\d+) UTC=\S+");
   var route=Regex.Matches(report,@"(?m)^ROUTE_READY \S+ IF=(\d+) session=([0-9a-f]{32}) source=([\d.]+)");
   var reads=Regex.Matches(report,@"(?m)^READ ([\d.]+):(\d+) \S+ bytes=(\d+)");
   var cnt=Regex.Matches(report,@"(?m)^CONNECTING (\d+) ");
   bool tupleAvailable=flow.Count==1&&route.Count==1&&reads.Count==1&&cnt.Count==1;
   int port=tupleAvailable?int.Parse(flow[0].Groups[1].Value):0,pid=tupleAvailable?int.Parse(flow[0].Groups[2].Value):0,n=tupleAvailable?int.Parse(reads[0].Groups[3].Value):0;
   string source=tupleAvailable?flow[0].Groups[3].Value:"",target=tupleAvailable?flow[0].Groups[5].Value:"";
   string local=source+":"+port,remote=target+":443";
   bool identity=tupleAvailable&&pid==probePid&&port==int.Parse(flow[0].Groups[4].Value)&&port==int.Parse(cnt[0].Groups[1].Value)&&source==route[0].Groups[3].Value&&flow[0].Groups[6].Value==route[0].Groups[1].Value&&target=="1.1.1.1"&&reads[0].Groups[1].Value+":"+reads[0].Groups[2].Value==local&&n>0;
   bool packet=report.Contains("OBSERVATION MATCHED")&&report.Contains("REQUEST_COUNT=1 TLS_HELLO_COUNT=1 AUTHORIZED=1")&&report.Contains("WINTUN_COMPONENT verified")&&!report.Contains("WINTUN_COMPONENT UNKNOWN")&&!report.Contains("INCOMPLETE");
   bool pLoss=report.Contains("ETW перед остановкой · EventsLost=0, LogBuffersLost=0, RealTimeBuffersLost=0");
   var alias=new Alias(source,target);string p1=alias.P(probePid.ToString());
   L($"APP PROBE={p1} local=TUN:{port} remote=TARGET:443 IF={(tupleAvailable?route[0].Groups[1].Value:"UNKNOWN")} READ_BYTES={n} IDENTITY={identity} PKTMON_MATCH={packet} PKTMON_ZERO_LOSS={pLoss}");
   var err=Regex.Match(report,@"(?m)^PROBE_READ_ERROR .*?socket_code=(\d+)");
   L($"APP_TLS_VALIDATION_TEST_CERTIFICATE; HTTP200={Regex.IsMatch(report,@"(?m)^HTTP 200 ")} READ_ERROR_CODE={(err.Success?err.Groups[1].Value:"not_recorded")} SUCCESSFUL_READ_QPC=UNKNOWN (007 logs successful read UTC only)");
   var afd=new List<Event016>();var tcp=new List<Event016>();int total=0,unhandled=0,preReady=0,errors=0;bool capped=false;
   using var src=new ETWTraceEventSource(etl);
   Guid ap=Guid.Parse("E53C6823-7BB8-44BB-90DC-3F86090D48A6"),tp=Guid.Parse("2F07E2EE-15DB-40F1-90EF-9D7BA282188A");
   long limit=traceReady+120*Stopwatch.Frequency;
   void Capture(TraceEvent e,bool und){
    bool a=e.ProviderGuid==ap,t=e.ProviderGuid==tp;if(!a&&!t)return;total++;if(und)unhandled++;
    if(total>600000){capped=true;return;}
    if(e.TimeStampQPC<traceReady){preReady++;return;}if(e.TimeStampQPC>limit){capped=true;return;}
    // No event-name or TCB selection for either provider at capture.
    var fields=new List<Meta016>();var names=e.PayloadNames??Array.Empty<string>();
    for(int i=0;i<names.Length;i++){var f=Field(e,i,names[i]);fields.Add(f);if(f.Type=="decode-error")errors++;}
    var row=new Event016(a?AFD:TCP,(int)e.ID,(int)e.Version,e.EventName,e.ProcessID,e.ThreadID,e.TimeStampQPC,und,fields);
    if(a)afd.Add(row);else tcp.Add(row);
   }
   src.Dynamic.All+=e=>Capture(e,false);src.UnhandledEvents+=e=>Capture(e,true);
   bool eof=src.Process();
   L($"ETW DECODE_COMPLETE={eof} ETL_EVENTS_LOST={src.EventsLost} TOTAL={total} TCP_ALL={tcp.Count} AFD_ALL={afd.Count} PRE_READY={preReady} UNHANDLED={unhandled} FIELD_DECODE_ERROR={errors} CAP={capped} FREQ={Stopwatch.Frequency} TRACE_READY_QPC={traceReady}");
   bool Status(Event016 x)=>N(x,"Status")==0;
   var locals=afd.Where(x=>IsAfd(x,"AfdBindWithAddress/Open")&&V(x,"Address")==local&&N(x,"EnterExit")==1&&Status(x)).ToArray();
   var remotes=afd.Where(x=>IsAfd(x,"AfdConnectWithAddress/Bound")&&V(x,"Address")==remote&&N(x,"EnterExit")==0&&Status(x)).ToArray();
   var eps=locals.Select(x=>Key(x,"Endpoint")).Where(x=>x!=null&&x!="0").Intersect(remotes.Select(x=>Key(x,"Endpoint"))).Distinct().ToArray();
   L($"CANDIDATES LOCAL={locals.Length} REMOTE={remotes.Length} ENDPOINT_INTERSECTION={eps.Length}");
   string? ep=eps.Length==1?eps[0]:null;
   var rows=ep!=null?afd.Where(x=>Key(x,"Endpoint")==ep).OrderBy(x=>x.Qpc).ToArray():Array.Empty<Event016>();
   var creates=rows.Where(x=>IsAfd(x,"AfdCreate/Open")&&N(x,"ProcessId")==pid&&N(x,"AddressFamily")==2&&N(x,"SocketType")==1&&N(x,"Protocol")==6&&Status(x)).ToArray();
   var b0=rows.Where(x=>IsAfd(x,"AfdBindWithAddress/Open")&&V(x,"Address")==source+":0"&&N(x,"EnterExit")==0&&Status(x)).ToArray();
   var assigned=locals.Where(x=>Key(x,"Endpoint")==ep).ToArray();
   var connects=remotes.Where(x=>Key(x,"Endpoint")==ep).ToArray();
   var closed=rows.Where(x=>IsAfd(x,"AfdClose/Closed")&&N(x,"EnterExit")==0&&Status(x)&&(connects.Length==1&&x.Qpc>connects[0].Qpc)).ToArray();
   // Window only, not event name or TCB. Fallback to the complete bounded session on ambiguity.
   bool bounded=creates.Length==1&&closed.Length>=1&&closed[0].Qpc>creates[0].Qpc;
   long low=bounded?Math.Max(traceReady,creates[0].Qpc-Stopwatch.Frequency/4):traceReady;
   long high=bounded?Math.Min(limit,closed[0].Qpc+Stopwatch.Frequency/4):limit;
   var tcpWindow=tcp.Where(x=>x.Qpc>=low&&x.Qpc<=high).OrderBy(x=>x.Qpc).ToArray();
   var afdWindow=afd.Where(x=>x.Qpc>=low&&x.Qpc<=high).OrderBy(x=>x.Qpc).ToArray();
   string dir=Path.GetDirectoryName(output)!;
   void Save(string path,IEnumerable<Event016> events){
    using var writer=new StreamWriter(path,false,new System.Text.UTF8Encoding(false));
    foreach(var x in events)writer.WriteLine(JsonSerializer.Serialize(alias.Row(x,traceReady)));
   }
   Save(Path.Combine(dir,"SM016-tcp-before-filter.jsonl"),tcpWindow);
   Save(Path.Combine(dir,"SM016-afd-before-filter.jsonl"),afdWindow);
   L($"BEFORE_FILTER WINDOW_QPC={low}..{high} MARGIN_MS=250 AFD_LIFETIME_WINDOW={bounded} TCP_ROWS={tcpWindow.Length} AFD_ROWS={afdWindow.Length} FILTER=QPC_ONLY NO_TCP_NAME_OR_TCB_FILTER=True");
   // Analysis begins only after the time-window metadata has been saved.
   var tcs=tcpWindow.Where(x=>Eq(x.Name,"TcpConnectTcbComplete")&&Tuple(x,local,remote)&&N(x,"ProcessId")==pid&&N(x,"Status")==0&&Key(x,"Tcb") is string k&&k!="0").ToArray();
   L($"LIFE CREATE={creates.Length} BIND0={b0.Length} ASSIGNED={assigned.Length} CONNECT={connects.Length} TCP_COMPLETE={tcs.Length}");
   if(ep==null||creates.Length!=1||b0.Length!=1||assigned.Length!=1||connects.Length!=1||tcs.Length!=1||closed.Length<1)throw new IOException("incomplete/ambiguous lifetime events");
   long c=creates[0].Qpc,zb=b0[0].Qpc,ab=assigned[0].Qpc,co=connects[0].Qpc,tc=tcs[0].Qpc,end=closed[0].Qpc;string tcb=Key(tcs[0],"Tcb")!;
   string e1=alias.Id(ep),t1=alias.Id(tcb);
   var ac=rows.Where(x=>IsAfd(x,"AfdConnect/Connected")&&N(x,"EnterExit")==1&&Status(x)&&x.Qpc>=co&&x.Qpc<end).ToArray();
   var recv=rows.Where(x=>IsAfd(x,"AfdReceive/Connected")&&N(x,"EnterExit")==1&&Status(x)&&N(x,"BufferLength")==n&&n>0&&x.Qpc>=tc&&x.Qpc<end).ToArray();
   var recvStart=rows.Where(x=>IsAfd(x,"AfdReceive/Connected")&&N(x,"EnterExit")==0&&x.Qpc>=tc&&x.Qpc<end).ToArray();
   bool reused=rows.Any(x=>IsAfd(x,"AfdCreate/Open")&&x.Qpc>c&&x.Qpc<end);
   var sameTcb=tcpWindow.Where(x=>SameTcb(x,tcb)&&x.Qpc>=ab&&x.Qpc<=end).OrderBy(x=>x.Qpc).ToArray();
   bool tcbConflict=sameTcb.Any(x=>Eq(x.Name,"TcpConnectTcbComplete")&&x.Qpc!=tc);
   bool order=traceReady<c&&c<=zb&&zb<=ab&&ab<=co&&co<=tc&&end>tc&&ac.Length==1&&ac[0].Qpc>=tc-Stopwatch.Frequency/1000&&recv.Length==1&&ac[0].Qpc<=recv[0].Qpc&&recvStart.Any(x=>x.Qpc<=recv[0].Qpc)&&!reused&&!tcbConflict;
   bool integrity=identity&&packet&&pLoss&&eof&&src.EventsLost==0&&!capped&&unhandled==0&&errors==0;
   bool afdProved=integrity&&order;
   L($"CHAIN BEFORE_CREATE={traceReady<c} ORDER={order} REUSED={reused} TCB_CONFLICT={tcbConflict} AFD_CONNECT_COMPLETE={ac.Length} AFD_RECEIVE_COMPLETE={recv.Length} AFD_CLOSE_ENTRIES={closed.Length} TCB_EVENTS={sameTcb.Length} ENDPOINT={e1} TCB={t1} INTEGRITY={integrity}");
   L($"LIFETIME CREATE_QPC={c} CONNECT_QPC={tc} CLOSE_ENTRY_QPC={end}; application read QPC not available");
   void Emit(Event016 x,string role){
    string fields=string.Join(" | ",x.Fields.Where(f=>alias.Public(f)!=null).Select(f=>$"{f.Name}[{f.Type}]={alias.Public(f)}"));
    L($"{role} {x.Name} id={x.Id} v={x.Version} QPC={x.Qpc} QPC_REL={x.Qpc-traceReady} HEADER_PID={alias.P(x.HeaderPid.ToString())} {fields}");
   }
   Emit(creates[0],"AFD_CREATE");Emit(b0[0],"AFD_BIND_REQUEST");Emit(assigned[0],"AFD_BIND_ASSIGNED");Emit(connects[0],"AFD_CONNECT_ENTER");
   Emit(tcs[0],"TCP_CONNECT_COMPLETE");foreach(var x in ac)Emit(x,"AFD_CONNECT_COMPLETE");foreach(var x in recvStart.Take(12))Emit(x,"AFD_RECEIVE_ENTER");foreach(var x in recv)Emit(x,"AFD_RECEIVE_COMPLETE");Emit(closed[0],"AFD_CLOSE_ENTER");
   Save(Path.Combine(dir,"SM016-tcp-linked.jsonl"),sameTcb);
   L("TCB_EVENT_COUNTS "+string.Join("; ",sameTcb.GroupBy(x=>x.Name).OrderBy(x=>x.Key).Select(g=>$"{g.Key}={g.Count()}")));
   var processing=sameTcb.Where(x=>(Eq(x.Name,"TcpProcessFastRxBatch")||Eq(x.Name,"TcpDataTransferReceive"))&&N(x,"NumBytes")>0&&x.Qpc>=tc&&x.Qpc<end).ToArray();
   var requests=sameTcb.Where(x=>Eq(x.Name,"TcpReceiveRequest")&&Key(x,"Request") is string k&&k!="0"&&x.Qpc>=tc&&x.Qpc<end).ToArray();
   var delivery=sameTcb.Where(x=>Eq(x.Name,"TcpDeliverySatisfied")&&N(x,"RequestStatus")==0&&N(x,"Length")>0&&x.Qpc>=tc&&x.Qpc<end&&Key(x,"Request") is string k&&k!="0"&&requests.Any(r=>Key(r,"Request")==k&&r.Qpc<=x.Qpc)).ToArray();
   foreach(var x in requests.Take(24))Emit(x,"TCP_RECEIVE_REQUEST");foreach(var x in processing.Take(24))Emit(x,"TCP_RECEIVE_PROCESSING");foreach(var x in delivery.Take(24))Emit(x,"TCP_DELIVERY_SATISFIED");
   bool processProved=afdProved&&processing.Length>0,deliveryProved=afdProved&&delivery.Length>0;
   L($"AFD_APP_READ={(afdProved?"PROVED":"UNKNOWN")} TCP_RECEIVE_PROCESSING={(processProved?"PROVED":"UNKNOWN")} TCP_DELIVERY={(deliveryProved?"PROVED":"UNKNOWN")} PROCESS_EVENTS={processing.Length} DELIVERY_EVENTS={delivery.Length}");
   L("SEMANTICS: positive receive-transfer or fast-Rx batch indicates TCP receive-path processing/accounting, not socket-read completion; delivery requires positive successful satisfaction of a matching receive request; AFD completion is not app read QPC.");
   ok=afdProved&&(processProved||deliveryProved);
   if(!ok)L("LINK_UNKNOWN reason=integrity/lifetime or no positive TCP receive-path or delivery event with matching TCB");
  }catch(Exception e){L("LINK_UNKNOWN reason="+e.GetType().Name+" "+e.Message);}
  L("LINK="+(ok?"PROVED":"UNKNOWN"));
  File.WriteAllLines(output,lines);
  foreach(var l in lines)Console.WriteLine(l);
  return ok;
 }
}
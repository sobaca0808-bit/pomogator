using System.Globalization;
using System.Net;
using System.Text.Json;
using System.Text.RegularExpressions;

internal static class Offline018 {
 static int count;static void Check(string name,bool ok){if(!ok)throw new Exception("TEST_FAIL "+name);count++;Console.WriteLine("PASS "+name);}
 static byte[] Sa(string addr,int port,uint scope=0){
  var ip=IPAddress.Parse(addr);var b=new byte[ip.AddressFamily==System.Net.Sockets.AddressFamily.InterNetwork?16:28];
  b[0]=(byte)(b.Length==16?2:23);b[2]=(byte)(port>>8);b[3]=(byte)port;ip.GetAddressBytes().CopyTo(b,b.Length==16?4:8);
  if(b.Length==28)System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(24),scope);return b;
 }
 static string Input(string local="192.0.2.10:63437",string remote="198.51.100.8:443")=>string.Join("\n",new[]{
 "ARMED 2026-12-19T10:00:00.0000000Z · Probe PID=1234 · freq=10000000 · исходная сеть совпала.",
 "ROUTE_READY 2026-12-19T10:00:00.0000000Z IF=19 session=11111111111111111111111111111111 source=192.0.2.10",
 "CONNECTING 63437 2026-12-19T10:00:01.0000000Z",
 $"FLOW 63437 2026-12-19T10:00:01.0000000Z pid=1234 {local} -> {remote} if=19 UTC=2026-12-19T10:00:01.0000000Z",
 "SEND 2026-12-19T10:00:01.0000000Z done=2026-12-19T10:00:01.0000000Z bytes=383",
 $"READ {local} 2026-12-19T10:00:01.0000000Z bytes=1265",
 "REQUEST_COUNT=1 TLS_HELLO_COUNT=1 AUTHORIZED=1",
 "OBSERVATION MATCHED","WINTUN_COMPONENT verified","ETW перед остановкой · EventsLost=0, LogBuffersLost=0, RealTimeBuffersLost=0"});
 sealed class Fixture {
  public Session018 S=new(){Id="S1",Frequency=10_000_000,ReadyQpc=100000,EtwStartLower=99000,EtwStartUpper=99999,EtwStopLower=150000,EtwStopUpper=151000,PktStartLower=100100,PktStartUpper=100500,PktStopLower=130000,PktStopUpper=140000,EventsLost=0,LogBuffersLost=0,RealTimeBuffersLost=0,DecodeErrors=0,Unhandled=0,Capped=false,Eof=true,EtwStopped=true,PktStopped=true};
  public Alias018 Aliases=new(); public Probe018 P; public List<Event018> A=new(),T=new();
  public Fixture(){
   P=Core018.Parse(Input(),Aliases,1234,0,S.Id);
   Add(A,"AfdCreate/Open",101000,("Endpoint",100UL),("ProcessId",1234u),("AddressFamily",2),("SocketType",1),("Protocol",6),("Process",456UL),("Status",0),("EnterExit",0));
   Add(A,"AfdCreate/Open",101100,("Endpoint",100UL),("ProcessId",1234u),("AddressFamily",0),("SocketType",0),("Protocol",0),("Process",456UL),("Status",0),("EnterExit",1));
   Add(A,"AfdBindWithAddress/Open",102000,("Endpoint",100UL),("Address",Sa("192.0.2.10",0)),("Status",0),("EnterExit",0));
   Add(A,"AfdBindWithAddress/Open",103000,("Endpoint",100UL),("Address",Sa("192.0.2.10",63437)),("Status",0),("EnterExit",1));
   Add(A,"AfdConnectWithAddress/Bound",104000,("Endpoint",100UL),("Address",Sa("198.51.100.8",443)),("Status",0),("EnterExit",0));
   Add(T,"TcpConnectTcbComplete",105000,("Tcb",200UL),("ProcessId",1234),("LocalAddress",Sa("192.0.2.10",63437)),("RemoteAddress",Sa("198.51.100.8",443)),("Status",0));
   Add(A,"AfdConnect/Connected",105001,("Endpoint",100UL),("Status",0),("EnterExit",1));
   Add(A,"AfdReceive/Connected",108999,("Endpoint",100UL),("Status",0),("EnterExit",0),("BufferLength",8192));
   Add(T,"TcpReceiveRequest",109000,("Tcb",200UL),("Request",300UL),("NumBytes",4096UL),("Length",0UL),("RequestStatus",0));
   Add(T,"TcpDeliverySatisfied",109999,("Tcb",200UL),("Request",300UL),("NumBytes",1265UL),("Length",4096UL),("RequestStatus",0));
   Add(A,"AfdReceive/Connected",110000,("Endpoint",100UL),("Status",0),("EnterExit",1),("BufferLength",1265));
   Add(A,"AfdClose/Closed",120000,("Endpoint",100UL),("Status",0),("EnterExit",0));
  }
  public void Add(List<Event018> into,string name,long q,params (string Name,object Value)[] f){
   into.Add(new(S.Id,into==A?Decoder018.AFD:Decoder018.TCP,1,0,name,Aliases.Pid("1234"),Aliases.Id("H","777"),q,q-S.ReadyQpc,f.Select(x=>Decoder018.Sanitize(Aliases,x.Name,x.Value)).ToList()));
  }
  public Result018 Run()=>Core018.Analyze(S,P,A,T);
  public void Change(List<Event018> list,string name,string field,object value){
   int i=list.FindIndex(x=>x.Name==name);var fields=list[i].Fields.Where(x=>x.Name!=field).ToList();fields.Add(Decoder018.Sanitize(Aliases,field,value));list[i]=list[i] with{Fields=fields};
  }
 }
 static void Trial(string name,Action<Fixture> mutate,string reason,bool delivery=false){
  var f=new Fixture();mutate(f);var r=f.Run();Check(name,delivery?r.TcpDelivery=="UNKNOWN"&&(r.TcpDeliveryReason==reason||r.Reasons.Contains(reason)):r.AfdAppRead=="UNKNOWN"&&r.Reasons.Contains(reason));
 }
 public static int Run(string old14,string old16,string dir){
  Directory.CreateDirectory(dir);
  var a=new Alias018();
  var l=a.Text("192.0.2.10:63437");var r=a.Text("198.51.100.8:443");
  Check("IPv4 report/TCP/AFD both endpoints and network byte order",l==Decoder018.Sanitize(a,"LocalAddress",Sa("192.0.2.10",63437)).Address&&r==Decoder018.Sanitize(a,"Address",Sa("198.51.100.8",443)).Address&&l?.Port==63437&&r?.Port==443);
  Check("IPv6 compressed/expanded forms and both ports",a.Text("[2001:db8:0:0::1]:55555")==Decoder018.Sanitize(a,"LocalAddress",Sa("2001:db8::1",55555)).Address&&a.Text("[2001:db8::2]:8443")==Decoder018.Sanitize(a,"RemoteAddress",Sa("2001:db8::2",8443)).Address&&a.Text("[2001:db8::2]:8443")?.Port==8443);
  Check("Bind port 0 stays requested 0 (not assigned or unknown)",a.Sockaddr(Sa("192.0.2.10",0))?.Port==0&&a.Text("192.0.2.10")?.Port==null);
  Check("different same-IP ports remain distinguishable",a.Text("192.0.2.10:63438")!=l&&a.Text("192.0.2.10:63438")?.Address==l?.Address);
  Check("IPv6 scopes distinct",a.Sockaddr(Sa("fe80::1",5000,3))!=a.Sockaddr(Sa("fe80::1",5000,4)));
  Check("separate identifier namespaces and equivalent integer encodings",Decoder018.Sanitize(a,"Tcb",-2L).Value==Decoder018.Sanitize(a,"Tcb",0xfffffffffffffffeUL).Value&&Decoder018.Sanitize(a,"Tcb","0xfffffffffffffffe").Value==Decoder018.Sanitize(a,"Tcb",-2L).Value&&Decoder018.Sanitize(a,"Endpoint",-2L).Value!=Decoder018.Sanitize(a,"Tcb",-2L).Value);
  Check("truncated sockaddr rejected",a.Sockaddr(Sa("192.0.2.10",443)[..7])==null);
  var b=new Fixture();var positive=b.Run();
  Check("complete synthetic chain with correct NumBytes, not Length; read QPC not fabricated",positive.Passed&&positive.AfdBytes==1265&&positive.CreateDoneQpc==101100&&positive.AfdReadQpc==110000&&positive.AppReadQpc==null&&Core018.J(positive.TcpEvidence).Contains("\"num_bytes\":\"1265\"")&&Core018.J(positive.TcpEvidence).Contains("\"length_field\":\"4096\""));
  Trial("missing original probe report",f=>f.P=Core018.Parse(null,f.Aliases,1234,null,f.S.Id),"PROBE_REPORT_MISSING");
  Trial("missing send evidence",f=>f.P=Core018.Parse(Regex.Replace(Input(),@"(?m)^SEND .*\n",""),f.Aliases,1234,0,f.S.Id),"REQUEST_SEND_UNCONFIRMED");
  Trial("explicit no request",f=>f.P=Core018.Parse(Input().Replace("REQUEST_COUNT=1 TLS_HELLO_COUNT=1 AUTHORIZED=1","REQUEST_COUNT=0 TLS_HELLO_COUNT=0 AUTHORIZED=0"),f.Aliases,1234,0,f.S.Id),"REQUEST_NOT_SENT");
  Trial("local assigned port absent",f=>f.P.Local=f.P.Local! with{Port=null},"MISSING_LOCAL_PORT");
  Trial("remote port absent",f=>f.P.Remote=f.P.Remote! with{Port=null},"MISSING_REMOTE_PORT");
  Trial("same PID but no socket link",f=>f.A.Clear(),"SOCKET_LINK_UNPROVED");
  Trial("same PID wrong tuple",f=>f.Change(f.T,"TcpConnectTcbComplete","RemoteAddress",Sa("198.51.100.8",8443)),"SOCKET_LINK_UNPROVED");
  Trial("different session with same PID/tuple",f=>f.T[0]=f.T[0] with{Session="S2"},"SESSION_MISMATCH");
  Trial("missing actual capture end is not a guessed bound",f=>f.S.EtwStopUpper=null,"SESSION_QPC_BOUNDS_MISSING");
  Trial("receive after close",f=>{int i=f.A.FindLastIndex(x=>x.Name=="AfdReceive/Connected");f.A[i]=f.A[i] with{Qpc=130000};},"QPC_LIFETIME_MISMATCH");
  Trial("send in Connected state is not Connect completion",f=>{int i=f.A.FindIndex(x=>x.Name=="AfdConnect/Connected");f.A[i]=f.A[i] with{Name="AfdSend/Connected"};},"CONNECT_COMPLETION_UNCONFIRMED");
  Trial("ambiguous socket",f=>f.A.Add(f.A[0] with{Qpc=101001}),"AMBIGUOUS_SOCKET");
  Trial("second create entry by another owner within lifetime",f=>f.Add(f.A,"AfdCreate/Open",106000,("Endpoint",100UL),("ProcessId",5678),("AddressFamily",2),("SocketType",1),("Protocol",6),("Status",0),("EnterExit",0)),"AMBIGUOUS_SOCKET");
  Trial("two endpoints match the full tuple",f=>{
   f.Add(f.A,"AfdBindWithAddress/Open",103001,("Endpoint",101UL),("Address",Sa("192.0.2.10",63437)),("Status",0),("EnterExit",1));
   f.Add(f.A,"AfdConnectWithAddress/Bound",104001,("Endpoint",101UL),("Address",Sa("198.51.100.8",443)),("Status",0),("EnterExit",0));
  },"AMBIGUOUS_SOCKET");
  Trial("missing create completion",f=>f.A.RemoveAt(1),"CREATE_COMPLETION_UNCONFIRMED");
  Trial("duplicate create completion",f=>f.A.Add(f.A[1] with{Qpc=101200}),"AMBIGUOUS_SOCKET");
  Trial("create completion with different owner",f=>{
   var x=f.A[1];f.A[1]=x with{Fields=x.Fields.Where(y=>y.Name!="ProcessId").Append(Decoder018.Sanitize(f.Aliases,"ProcessId",5678u)).ToList()};
  },"CREATE_COMPLETION_UNCONFIRMED");
  var indication=new Fixture();indication.T.RemoveAll(x=>x.Name is "TcpReceiveRequest" or "TcpDeliverySatisfied");
  indication.Add(indication.T,"TcpProcessFastRxBatch",109900,("Tcb",200UL),("SegmentCount",1),("NumBytes",1265UL));
  indication.Add(indication.T,"TcpDeliveryIndicated",109950,("Tcb",200UL),("Request",0UL),("NumBytes",1265UL),("Length",1265UL),("RequestStatus",0));
  var ir=indication.Run();Check("processing and delivery indication separate from unproved request completion",ir.Passed&&ir.TcpIndication=="PROVED"&&ir.TcpDelivery=="UNKNOWN"&&ir.TcpDeliveryReason=="TCP_REQUEST_LINK_UNPROVED"&&ir.AppReadQpc==null);
  indication.Change(indication.T,"TcpDeliveryIndicated","Tcb",999UL);
  ir=indication.Run();Check("foreign TCB indication not counted",ir.TcpProcessing=="PROVED"&&ir.TcpIndication=="UNKNOWN"&&ir.TcpDelivery=="UNKNOWN");
  Trial("delivery belongs to other TCB despite same PID",f=>f.Change(f.T,"TcpDeliverySatisfied","Tcb",999UL),"TCP_REQUEST_LINK_UNPROVED",true);
  Trial("Length positive but NumBytes=0",f=>f.Change(f.T,"TcpDeliverySatisfied","NumBytes",0UL),"TCP_DELIVERED_BYTES_UNPROVED",true);
  Trial("Length positive but NumBytes missing",f=>{var x=f.T.Last();f.T[^1]=x with{Fields=x.Fields.Where(y=>y.Name!="NumBytes").ToList()};},"TCP_DELIVERED_BYTES_UNPROVED",true);
  Trial("missing actual read",f=>f.P.ReadBytes=null,"PROBE_READ_UNCONFIRMED");
  var round=new Fixture();round.S.EtwStartLower=9007199254740993L;round.S.EtwStartUpper=9007199254740994L;round.S.ReadyQpc=9007199254740995L;round.S.EtwStopUpper=9007199254741993L;
  // Directly exercise the working writer and independent JSON deserialization, not a second model.
  string rt=Path.Combine(dir,"synthetic");Core018.Write(rt,round.S,round.P,round.A,round.T,round.Run());
  using var pdoc=JsonDocument.Parse(File.ReadAllText(Path.Combine(rt,"PROBE-007.txt")));
  using var sdoc=JsonDocument.Parse(File.ReadAllText(Path.Combine(rt,"SESSION.json")));
  using var adoc=JsonDocument.Parse(File.ReadLines(Path.Combine(rt,"AFD.jsonl")).First());
  using var tdoc=JsonDocument.Parse(File.ReadLines(Path.Combine(rt,"TCP.jsonl")).First());
  string[] commons=new[]{pdoc,sdoc,adoc,tdoc}.Select(x=>x.RootElement.GetProperty("common").GetRawText()).ToArray();
  Check("independent JSON roundtrip: common session/address/port/process aliases; 64-bit QPC, actual capture bounds, unknown app QPC retained",commons.Distinct().Count()==1&&sdoc.RootElement.GetProperty("common").GetProperty("etw_start_lower").GetString()=="9007199254740993"&&sdoc.RootElement.GetProperty("common").GetProperty("etw_stop_upper").GetString()=="9007199254741993"&&pdoc.RootElement.GetProperty("probe").GetProperty("read_qpc").ValueKind==JsonValueKind.Null);
  round.P.Local=round.P.Local! with{Port=null};round.P.ReadBytes=null;Core018.Write(rt,round.S,round.P,round.A,round.T,round.Run());
  using var missing=JsonDocument.Parse(File.ReadAllText(Path.Combine(rt,"PROBE-007.txt")));
  Check("missing port and read remain null after JSON roundtrip",missing.RootElement.GetProperty("probe").GetProperty("local").GetProperty("port").ValueKind==JsonValueKind.Null&&missing.RootElement.GetProperty("probe").GetProperty("read_bytes").ValueKind==JsonValueKind.Null);
  if(count!=33)throw new Exception("expected exactly 33 synthetic checks");
  Console.WriteLine("SYNTHETIC_33_PASS=True");
  Legacy14(old14,Path.Combine(dir,"legacy014"));
  Legacy16(old16,Path.Combine(dir,"legacy016"));
  Console.WriteLine("ARCHIVE_REGRESSIONS_2_PASS=True");
  File.WriteAllText(Path.Combine(dir,"SM018-offline-result.txt"),"SYNTHETIC_33_PASS=True\nARCHIVE_REGRESSIONS_2_PASS=True\nNETWORK_CONTROL_EXECUTED=False\n");
  return 0;
 }
 static Ep018? ArchivedAddress(string? x,int? fam){
  if(x==null||x=="-")return null;
  var m=Regex.Match(x,@"^([A-Z]+[0-9]*)(?::(\d+))?$");
  if(!m.Success)return null;
  return new(m.Groups[1].Value,m.Groups[2].Success?int.Parse(m.Groups[2].Value):null,fam);
 }
 static Field018 M(string name,string? value,string type="legacy_summary")=>new(name,type,value);
 internal static void Legacy14(string folder,string dir){
  string text=File.ReadAllText(Path.Combine(folder,"SM014-linked.txt"));
  var app=Regex.Match(text,@"(?m)^APP PROBE=(\S+) local=(\S+) remote=(\S+) IF=(\d+) READ_BYTES=(\d+) IDENTITY=True PKTMON_MATCH=True PKTMON_ZERO_LOSS=True REQUESTS=1");
  if(!app.Success||!text.Contains("FREQ=10000000")||!text.Contains("ORDER=True REUSED=False"))throw new Exception("legacy014 archive identity");
  var s=new Session018{Id="archive014",Source="legacy014_summary",RelativeOnly=true,Frequency=10_000_000};
  var p=new Probe018{SessionId=s.Id,LegacySummary=true,Provenance="saved_summary_not_original_report",Process=app.Groups[1].Value,Local=ArchivedAddress(app.Groups[2].Value,4),Remote=ArchivedAddress(app.Groups[3].Value,4),Interface=int.Parse(app.Groups[4].Value),ReadBytes=int.Parse(app.Groups[5].Value),PktMatched=true,PktLossZero=true,WintunVerified=true};
  var a=new List<Event018>();var t=new List<Event018>();
  foreach(Match m in Regex.Matches(text,@"(?m)^AFD \S+ id=(\d+) v=(\d+) (\S+) QPC_REL=(\d+) ENDPOINT=(\S+) PID=(\S+) Status=(\S*) EnterExit=(\S*) Address=(\S+) Type=(\S+) PortNetworkHex=(\S+) BufferLength=([^\r\n]*)")){
   var fs=new List<Field018>{M("Endpoint",m.Groups[5].Value),M("Status",m.Groups[7].Value),M("EnterExit",m.Groups[8].Value),new("Address",m.Groups[10].Value,null,ArchivedAddress(m.Groups[9].Value,4)),M("BufferLength",m.Groups[12].Value)};
   a.Add(new(s.Id,Decoder018.AFD,int.Parse(m.Groups[1].Value),int.Parse(m.Groups[2].Value),m.Groups[3].Value,m.Groups[6].Value,null,null,long.Parse(m.Groups[4].Value),fs));
  }
  foreach(Match m in Regex.Matches(text,@"(?m)^TCP id=(\d+) (\S+) QPC_REL=(\d+) TCB=(\S+) PAYLOAD_PID=(\S+) local=(\S+) remote=(\S+) Status=(\d+)")){
   t.Add(new(s.Id,Decoder018.TCP,int.Parse(m.Groups[1].Value),null,m.Groups[2].Value,null,null,null,long.Parse(m.Groups[3].Value),new(){M("Tcb",m.Groups[4].Value),M("ProcessId",m.Groups[5].Value),new("LocalAddress","legacy_summary",null,ArchivedAddress(m.Groups[6].Value,4)),new("RemoteAddress","legacy_summary",null,ArchivedAddress(m.Groups[7].Value,4)),M("Status",m.Groups[8].Value)}));
  }
  p.LegacyOneRequestConfirmed=a.Count(x=>x.Name=="AfdSend/Connected"&&Core018.N(x,"EnterExit")==1&&Core018.N(x,"Status")==0&&Core018.N(x,"BufferLength")>0)==1;
  var r=Core018.Analyze(s,p,a,t);Core018.Write(dir,s,p,a,t,r);
  if(r.AfdAppRead!="PROVED_FROM_SAVED_SUMMARY"||r.AppBytes!=1265||r.AfdBytes!=1265||r.TcpDelivery!="UNKNOWN"||r.TcpIndication!="UNKNOWN"||r.AppReadQpc!=null||r.CreateQpc!=null||s.FullBounds)throw new Exception("legacy014 regression "+Core018.J(r));
  Console.WriteLine("PASS archive014 AFD_APP_READ=1265 PROVED_FROM_SAVED_SUMMARY TCP_DELIVERY=UNKNOWN ORIGINAL_REPORT_MISSING=True ABSOLUTE_QPC_UNKNOWN=True");
 }
 internal static void Legacy16(string folder,string dir){
  string text=File.ReadAllText(Path.Combine(folder,"SM016-linked.txt"));
  var q=Regex.Match(text,@"TRACE_READY_QPC=(\d+)");if(!q.Success)throw new Exception("legacy016 anchor");
  var s=new Session018{Id="archive016",Source="legacy016_metadata",Frequency=10_000_000,ReadyQpc=long.Parse(q.Groups[1].Value),EventsLost=0,LogBuffersLost=0,RealTimeBuffersLost=0,DecodeErrors=0,Unhandled=0,Capped=false,Eof=true,EtwStopped=true,PktStopped=true};
  var p=Core018.Parse(null,new Alias018(),null,null,s.Id);p.Process="P1";p.Provenance="original_report_not_archived";
  List<Event018> Read(string name){
   var list=new List<Event018>();
   foreach(var line in File.ReadLines(Path.Combine(folder,name))){
    using var j=JsonDocument.Parse(line);var e=j.RootElement;
    string? Get(JsonElement x,string n)=>x.TryGetProperty(n,out var v)&&v.ValueKind!=JsonValueKind.Null?v.GetString():null;
    long qpc=e.GetProperty("qpc").GetInt64(),rel=e.GetProperty("qpc_rel").GetInt64();
    if(qpc-rel!=s.ReadyQpc)throw new Exception("legacy016 QPC mismatch");
    var fields=e.GetProperty("fields").EnumerateArray().Select(x=>{
     string n=Get(x,"name")!,ty=Get(x,"type")!;string? v=Get(x,"value");
     var addr=Regex.IsMatch(n,@"(?i)^(address|addr|localaddress|remoteaddress|localsockaddr|remotesockaddr|sourceaddress|destinationaddress|srcaddr|dstaddr)$")?ArchivedAddress(v,null):null;
     return new Field018(n,ty,addr!=null?null:v,addr);
    }).ToList();
    list.Add(new(s.Id,Get(e,"provider")!,e.GetProperty("id").GetInt32(),e.GetProperty("version").GetInt32(),Get(e,"name")!,Get(e,"header_pid"),Get(e,"header_tid"),qpc,rel,fields));
   }
   return list;
  }
  var a=Read("SM016-afd-before-filter.jsonl");var t=Read("SM016-tcp-before-filter.jsonl");if(a.Count!=8136||t.Count!=71383)throw new Exception("legacy016 row count");
  var all=a.Concat(t);s.FirstEventQpc=all.Min(x=>x.Qpc);s.LastEventQpc=all.Max(x=>x.Qpc);
  if(all.Any(x=>x.HeaderPid=="P1"||x.Fields.Any(y=>y.Value=="P1")))throw new Exception("legacy016 unexpected P1");
  var r=Core018.Analyze(s,p,a,t);Core018.Write(dir,s,p,a,t,r);
  if(r.AfdAppRead!="UNKNOWN"||r.TcpDelivery!="UNKNOWN"||r.TcpIndication!="UNKNOWN"||r.TcpProcessing!="UNKNOWN"||r.Endpoint!=null||r.Tcb!=null||r.AppBytes!=null||!r.Reasons.Contains("PROBE_REPORT_MISSING")||!r.Reasons.Contains("SOCKET_LINK_UNPROVED"))throw new Exception("legacy016 regression "+Core018.J(r));
  Console.WriteLine("PASS archive016 rows=79519 anchor_consistent=True P1_rows=0 AFD_APP_READ=UNKNOWN TCP_DELIVERY=UNKNOWN");
 }
}
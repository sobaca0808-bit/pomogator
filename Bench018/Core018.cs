using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;

internal record Ep018(string? Address,int? Port,int? Family);
internal record Field018(string Name,string Type,string? Value,Ep018? Address=null);
internal record Event018(string Session,string Provider,int Id,int? Version,string Name,string? HeaderPid,string? HeaderTid,long? Qpc,long? QpcRel,List<Field018> Fields);
internal sealed class Session018 {
 public string Id{get;set;}=Guid.NewGuid().ToString("N"); public string Source{get;set;}="live";
 public long? Frequency{get;set;} public long? ReadyQpc{get;set;}
 public long? EtwStartLower{get;set;} public long? EtwStartUpper{get;set;} public long? EtwStopLower{get;set;} public long? EtwStopUpper{get;set;}
 public long? PktStartLower{get;set;} public long? PktStartUpper{get;set;} public long? PktStopLower{get;set;} public long? PktStopUpper{get;set;}
 public long? FirstEventQpc{get;set;} public long? LastEventQpc{get;set;}
 public int? EventsLost{get;set;} public int? LogBuffersLost{get;set;} public int? RealTimeBuffersLost{get;set;}
 public int? DecodeErrors{get;set;} public int? Unhandled{get;set;} public bool? Capped{get;set;} public bool? Eof{get;set;}
 public bool? EtwStopped{get;set;} public bool? PktStopped{get;set;}
 public bool RelativeOnly{get;set;} public List<string> Issues{get;set;}=new();
 public bool FullBounds=>Frequency>0&&ReadyQpc.HasValue&&EtwStartLower.HasValue&&EtwStartUpper.HasValue&&EtwStopLower.HasValue&&EtwStopUpper.HasValue&&PktStartLower.HasValue&&PktStartUpper.HasValue&&PktStopLower.HasValue&&PktStopUpper.HasValue&&EtwStartLower<=EtwStartUpper&&EtwStartUpper<=ReadyQpc&&ReadyQpc<=EtwStopLower&&EtwStopLower<=EtwStopUpper&&PktStartLower<=PktStartUpper&&PktStartUpper<=PktStopLower&&PktStopLower<=PktStopUpper;
 public bool Complete=>EventsLost==0&&LogBuffersLost==0&&RealTimeBuffersLost==0&&DecodeErrors==0&&Unhandled==0&&Capped==false&&Eof==true&&EtwStopped==true&&PktStopped==true;
}
internal sealed class Probe018 {
 public string? SessionId{get;set;} public bool ReportPresent{get;set;} public string Provenance{get;set;}="stock_007";
 public string? Process{get;set;} public string? RouteSession{get;set;} public int? Interface{get;set;} public string? RouteAddress{get;set;}
 public Ep018? Local{get;set;} public Ep018? Remote{get;set;} public Ep018? ReadLocal{get;set;}
 public int? ConnectingPort{get;set;} public int? AttemptCount{get;set;} public int? SendCount{get;set;} public int? Authorized{get;set;}
 public int? SendBytes{get;set;} public int? ReadBytes{get;set;} public long? ReadQpc{get;set;} public long? ReadErrorQpc{get;set;} public int? ReadErrorCode{get;set;}
 public string? ReadUtc{get;set;} public string? ArmedUtc{get;set;} public long? ReportFrequency{get;set;} public string? SendUtc{get;set;} public string? SendDoneUtc{get;set;}
 public long? RollbackQpc{get;set;} public bool? PktMatched{get;set;} public bool? PktLossZero{get;set;} public bool? WintunVerified{get;set;}
 public int? ObserverExit{get;set;} public List<string> OwnerReasons{get;set;}=new(); public List<string> Issues{get;set;}=new();
 public bool LegacySummary{get;set;} public bool LegacyOneRequestConfirmed{get;set;}
}
internal sealed class Result018 {
 public string AfdAppRead{get;set;}="UNKNOWN"; public string TcpProcessing{get;set;}="UNKNOWN"; public string TcpDelivery{get;set;}="UNKNOWN"; public string TcpIndication{get;set;}="UNKNOWN";
 public int? AfdBytes{get;set;} public int? AppBytes{get;set;} public long? AppReadQpc{get;set;} public string? Endpoint{get;set;} public string? Tcb{get;set;}
 public long? CreateDoneQpc{get;set;} public long? AfdReadQpc{get;set;} public long? AfdReadQpcRel{get;set;}
 public long? CreateQpc{get;set;} public long? ConnectQpc{get;set;} public long? CloseEntryQpc{get;set;} public long? CreateQpcRel{get;set;} public long? ConnectQpcRel{get;set;} public long? CloseEntryQpcRel{get;set;}
 public string? TcpIndicationReason{get;set;} public string? TcpDeliveryReason{get;set;} public string? TcpProcessingReason{get;set;} public List<string> Reasons{get;set;}=new(); public List<object> TcpEvidence{get;set;}=new();
 public bool Passed=>AfdAppRead=="PROVED"&&(TcpProcessing=="PROVED"||TcpDelivery=="PROVED")&&Reasons.Count==0;
}
internal sealed class Alias018 {
 readonly Dictionary<string,Dictionary<string,string>> maps=new(StringComparer.Ordinal);
 public string? Map(string kind,string? key){
  if(key==null)return null;
  if(!maps.TryGetValue(kind,out var m)){m=new(StringComparer.Ordinal);maps[kind]=m;}
  if(!m.TryGetValue(key,out var v)){v=kind+(m.Count+1).ToString(CultureInfo.InvariantCulture);m.Add(key,v);}return v;
 }
 public static string? Canon(string? v){
  if(v==null)return null;
  if(v.StartsWith("0x",StringComparison.OrdinalIgnoreCase)&&ulong.TryParse(v.AsSpan(2),NumberStyles.HexNumber,CultureInfo.InvariantCulture,out ulong h))return h.ToString(CultureInfo.InvariantCulture);
  if(ulong.TryParse(v,NumberStyles.Integer,CultureInfo.InvariantCulture,out ulong u))return u.ToString(CultureInfo.InvariantCulture);
  if(long.TryParse(v,NumberStyles.Integer,CultureInfo.InvariantCulture,out long s))return unchecked((ulong)s).ToString(CultureInfo.InvariantCulture);
  return null;
 }
 public string? Id(string kind,string? raw){var c=Canon(raw);return c==null?null:c=="0"?"0":Map(kind,c);}
 public string? Pid(string? raw)=>Canon(raw)=="4"?"SYSTEM":Id("P",raw);
 public Ep018 Ip(IPAddress ip,int? port){
  if(port is <0 or >65535)throw new FormatException("port");
  int family=ip.AddressFamily==AddressFamily.InterNetwork?4:6;
  var key=family+":"+Convert.ToHexString(ip.GetAddressBytes())+":"+(family==6?ip.ScopeId:0);
  return new(Map("A",key),port,family);
 }
 // Treat an endpoint as structured address+port, not as a string that IPAddress.TryParse may silently truncate.
 public Ep018? Text(string? text){
  if(string.IsNullOrWhiteSpace(text))return null;
  bool explicitPort=(text.StartsWith("[")&&Regex.IsMatch(text,@"\]:\d+$"))||(text.Count(x=>x==':')==1&&text.Contains('.'));
  if(explicitPort)return IPEndPoint.TryParse(text,out var ep)?Ip(ep.Address,ep.Port):null;
  return IPAddress.TryParse(text,out var ip)?Ip(ip,null):null;
 }
 public Ep018? Sockaddr(byte[] bytes){
  if(bytes.Length<2||bytes.Length>128)return null;
  int family=bytes[0]|bytes[1]<<8;
  if(family==2&&bytes.Length>=16)return Ip(new IPAddress(bytes.AsSpan(4,4)),(bytes[2]<<8)|bytes[3]);
  if(family==23&&bytes.Length>=28)return Ip(new IPAddress(bytes.AsSpan(8,16),System.Buffers.Binary.BinaryPrimitives.ReadUInt32LittleEndian(bytes.AsSpan(24,4))),(bytes[2]<<8)|bytes[3]);
  return null;
 }
}
internal static class Core018 {
 public static readonly JsonSerializerOptions Json=new(){PropertyNamingPolicy=JsonNamingPolicy.SnakeCaseLower,WriteIndented=false};
 static Core018(){Json.Converters.Add(new QpcConverter());}
 sealed class QpcConverter:JsonConverter<long>{
  public override long Read(ref Utf8JsonReader r,Type t,JsonSerializerOptions o)=>r.TokenType==JsonTokenType.String?long.Parse(r.GetString()!,CultureInfo.InvariantCulture):r.GetInt64();
  public override void Write(Utf8JsonWriter w,long v,JsonSerializerOptions o)=>w.WriteStringValue(v.ToString(CultureInfo.InvariantCulture));
 }
 public static string J(object v)=>JsonSerializer.Serialize(v,Json);
 public static bool Eq(string? a,string? b)=>string.Equals(a,b,StringComparison.OrdinalIgnoreCase);
 public static Field018? F(Event018 x,string k)=>x.Fields.FirstOrDefault(y=>Eq(y.Name,k));
 public static string? V(Event018 x,string k)=>F(x,k)?.Value;
 public static long? N(Event018 x,string k)=>long.TryParse(V(x,k),NumberStyles.Integer,CultureInfo.InvariantCulture,out var n)?n:null;
 public static Ep018? A(Event018 x,string k)=>F(x,k)?.Address;
 public static bool Valid(Ep018? e)=>e?.Address!=null&&e.Port is >0 and <=65535;
 public static bool Same(Ep018? a,Ep018? b)=>Valid(a)&&Valid(b)&&a!.Address==b!.Address&&a.Port==b.Port&&a.Family==b.Family;
 public static long? Q(Session018 s,Event018 x)=>s.RelativeOnly?x.QpcRel:x.Qpc;
 static int? Int(string? x)=>int.TryParse(x,out var n)?n:null;
 static long? Long(string? x)=>long.TryParse(x,out var n)?n:null;
 static string? Utc(string? x)=>DateTimeOffset.TryParseExact(x,"O",CultureInfo.InvariantCulture,DateTimeStyles.None,out var d)?d.ToUniversalTime().ToString("O"):null;
 public static Probe018 Parse(string? report,Alias018 alias,int? expectedPid=null,int? exit=null,string? sessionId=null){
  var p=new Probe018{SessionId=sessionId,ReportPresent=report!=null,Process=expectedPid.HasValue?alias.Pid(expectedPid.Value.ToString()):null,ObserverExit=exit};
  if(report==null){p.Issues.Add("PROBE_REPORT_MISSING");return p;}
  report=report.Replace("\r","");
  Match? One(string pattern,string key){
   var m=Regex.Matches(report,pattern,RegexOptions.Multiline);if(m.Count>1)p.Issues.Add(key+"_AMBIGUOUS");return m.Count==1?m[0]:null;
  }
  var arm=One(@"^ARMED (\S+) · Probe PID=(\d+) · freq=(\d+) ·","ARMED");
  if(arm!=null){p.ArmedUtc=Utc(arm.Groups[1].Value);p.ReportFrequency=Long(arm.Groups[3].Value);var a=alias.Pid(arm.Groups[2].Value);if(p.Process!=null&&p.Process!=a)p.Issues.Add("PROBE_PID_MISMATCH");else p.Process=a;}
  var route=One(@"^ROUTE_READY \S+ IF=(\d+) session=([0-9a-f]{32}) source=(\S+)","ROUTE");
  if(route!=null){p.Interface=Int(route.Groups[1].Value);p.RouteSession=alias.Map("W",route.Groups[2].Value);p.RouteAddress=alias.Text(route.Groups[3].Value)?.Address;}
  var flow=One(@"^FLOW (\d+) \S+ pid=(\d+) (\S+) -> (\S+) if=(\d+) UTC=\S+","FLOW");
  if(flow!=null){
   p.Local=alias.Text(flow.Groups[3].Value);p.Remote=alias.Text(flow.Groups[4].Value);
   if(p.Local?.Port!=Int(flow.Groups[1].Value))p.Issues.Add("FLOW_PORT_MISMATCH");
   var a=alias.Pid(flow.Groups[2].Value);if(p.Process!=null&&p.Process!=a)p.Issues.Add("PROBE_PID_MISMATCH");else p.Process=a;
   if(p.Interface.HasValue&&p.Interface!=Int(flow.Groups[5].Value))p.Issues.Add("ROUTE_MISMATCH");
   if(p.RouteAddress!=null&&p.Local?.Address!=p.RouteAddress)p.Issues.Add("ROUTE_MISMATCH");
  }
  var con=One(@"^CONNECTING (\d+) \S+","CONNECTING");
  if(con!=null){p.ConnectingPort=Int(con.Groups[1].Value);if(p.Local?.Port.HasValue==true&&p.Local.Port!=p.ConnectingPort)p.Issues.Add("CONNECTING_PORT_MISMATCH");}
  var cnt=One(@"^REQUEST_COUNT=(\d+) TLS_HELLO_COUNT=(\d+) AUTHORIZED=(\d+)","REQUEST_COUNT");
  if(cnt!=null){p.AttemptCount=Int(cnt.Groups[1].Value);p.SendCount=Int(cnt.Groups[2].Value);p.Authorized=Int(cnt.Groups[3].Value);}
  var sends=Regex.Matches(report,@"^SEND (\S+) done=(\S+) bytes=(\d+)",RegexOptions.Multiline);
  if(sends.Count==1){p.SendUtc=Utc(sends[0].Groups[1].Value);p.SendDoneUtc=Utc(sends[0].Groups[2].Value);p.SendBytes=Int(sends[0].Groups[3].Value);}
  else if(sends.Count>1)p.Issues.Add("SEND_AMBIGUOUS");
  if(p.SendCount.HasValue&&p.SendCount!=sends.Count)p.Issues.Add("SEND_COUNT_MISMATCH");
  var read=One(@"^READ (\S+) (\S+) bytes=(\d+)","READ");
  if(read!=null){p.ReadLocal=alias.Text(read.Groups[1].Value);p.ReadUtc=Utc(read.Groups[2].Value);p.ReadBytes=Int(read.Groups[3].Value);if(p.Local!=null&&!Same(p.Local,p.ReadLocal))p.Issues.Add("READ_TUPLE_MISMATCH");}
  // The successful read line has UTC only. No fabricated read QPC.
  var err=One(@"^PROBE_READ_ERROR session=([0-9a-f]{32}) pid=(\d+) port=(\d+) qpc=(\d+) freq=(\d+) utc_est=\S+ type=\S+ socket_code=(-?\d+)","READ_ERROR");
  if(err!=null){
   p.ReadErrorCode=Int(err.Groups[6].Value);
   if(p.Process==alias.Pid(err.Groups[2].Value)&&p.Local?.Port==Int(err.Groups[3].Value)&&p.ReportFrequency==Long(err.Groups[5].Value)&&p.RouteSession==alias.Map("W",err.Groups[1].Value))p.ReadErrorQpc=Long(err.Groups[4].Value);
   else p.Issues.Add("READ_ERROR_PROVENANCE_UNKNOWN");
  }
  var close=One(@"^TUN_ROLLBACK_PIPE_CLOSE_BEGIN [^\n]+","ROLLBACK");
  if(close!=null){
   var q=Regex.Match(close.Value,@"\bqpc=(\d+)");var f=Regex.Match(close.Value,@"\bfreq=(\d+)");var s=Regex.Match(close.Value,@"\bsession=([0-9a-f]{32})");
   if(q.Success&&f.Success&&s.Success&&p.ReportFrequency==Long(f.Groups[1].Value)&&p.RouteSession==alias.Map("W",s.Groups[1].Value))p.RollbackQpc=Long(q.Groups[1].Value);
   else p.Issues.Add("ROLLBACK_PROVENANCE_UNKNOWN");
  }
  p.OwnerReasons=Regex.Matches(report,@"^OWNER_UNKNOWN reason=([A-Z_]{1,60})",RegexOptions.Multiline).Select(m=>m.Groups[1].Value).Distinct().ToList();
  p.PktMatched=report.Contains("OBSERVATION MATCHED")?true:report.Contains("OBSERVATION UNKNOWN")?false:null;
  p.WintunVerified=report.Contains("WINTUN_COMPONENT verified")&&!report.Contains("WINTUN_COMPONENT UNKNOWN")?true:report.Contains("WINTUN_COMPONENT UNKNOWN")?false:null;
  p.PktLossZero=report.Contains("ETW перед остановкой · EventsLost=0, LogBuffersLost=0, RealTimeBuffersLost=0")?true:report.Contains("ETW перед остановкой ·")?false:null;
  if(report.Contains("INCOMPLETE"))p.Issues.Add("PKTMON_INCOMPLETE");
  return p;
 }
 public static Result018 Analyze(Session018 s,Probe018 p,IReadOnlyList<Event018> afd,IReadOnlyList<Event018> tcp){
  var r=new Result018{AppBytes=p.ReadBytes,AppReadQpc=p.ReadQpc};
  void Why(string why){if(!r.Reasons.Contains(why))r.Reasons.Add(why);}
  foreach(var i in s.Issues.Concat(p.Issues))Why(i);
  bool legacy=p.LegacySummary&&s.Source=="legacy014_summary"&&s.RelativeOnly;
  if(!p.ReportPresent)Why("PROBE_REPORT_MISSING");
  if(legacy&&p.LegacyOneRequestConfirmed){} else if(p.SendCount==0)Why("REQUEST_NOT_SENT");
  else if(p.SendCount==null||p.AttemptCount==null||p.Authorized==null||p.SendBytes==null)Why("REQUEST_SEND_UNCONFIRMED");
  else if(p.SendCount!=1||p.AttemptCount!=1||p.Authorized!=1||p.SendBytes<=0)Why("REQUEST_COUNT_NOT_ONE");
  if(p.Local?.Address==null)Why("MISSING_LOCAL_ADDRESS");if(p.Local?.Port is null or <=0 or >65535)Why("MISSING_LOCAL_PORT");
  if(p.Remote?.Address==null)Why("MISSING_REMOTE_ADDRESS");if(p.Remote?.Port is null or <=0 or >65535)Why("MISSING_REMOTE_PORT");
  if(p.ReadBytes is null or <=0)Why("PROBE_READ_UNCONFIRMED");
  if(p.Process==null)Why("PROBE_PROCESS_UNKNOWN");
  if(!s.FullBounds)Why("SESSION_QPC_BOUNDS_MISSING");
  if(!legacy&&!s.Complete)Why("TRACE_INTEGRITY_UNKNOWN");
  if(p.ReportFrequency.HasValue&&p.ReportFrequency!=s.Frequency)Why("PROBE_QPC_FREQUENCY_MISMATCH");
  if(p.PktMatched!=true||p.WintunVerified!=true||p.PktLossZero!=true)Why("PKTMON_FLOW_UNCONFIRMED");
  if(!legacy&&(p.RouteAddress==null||p.RouteSession==null||p.Interface is null or <=0||p.Local?.Address!=p.RouteAddress||p.ConnectingPort!=p.Local?.Port||!Same(p.Local,p.ReadLocal)))Why("PROBE_FLOW_ROUTE_UNCONFIRMED");
  if(p.SessionId!=s.Id||afd.Any(x=>x.Session!=s.Id)||tcp.Any(x=>x.Session!=s.Id))Why("SESSION_MISMATCH");
  bool At(Event018 x)=>x.Session==s.Id&&Q(s,x).HasValue;
  bool Status(Event018 x)=>N(x,"Status")==0;
  bool Name(Event018 x,string n)=>Eq(x.Name,n);
  bool ConnectEnter(Event018 x)=>(Name(x,"AfdConnectWithAddress/Bound")||Name(x,"AfdConnectExWithAddress/Bound"))&&N(x,"EnterExit")==0&&Status(x);
  bool ConnectDone(Event018 x)=>(Name(x,"AfdConnect/Connected")||Name(x,"AfdConnectEx/Connected"))&&N(x,"EnterExit")==1&&Status(x);
  bool WithBounds(Event018 x)=>legacy||s.EtwStartLower.HasValue&&s.EtwStopUpper.HasValue&&Q(s,x)>=s.EtwStartLower&&Q(s,x)<=s.EtwStopUpper&&(!s.ReadyQpc.HasValue||Q(s,x)>=s.ReadyQpc);
  var eligible=afd.Where(x=>At(x)&&WithBounds(x)).ToArray();
  var locals=eligible.Where(x=>Name(x,"AfdBindWithAddress/Open")&&N(x,"EnterExit")==1&&Status(x)&&Same(A(x,"Address"),p.Local)).ToArray();
  var remotes=eligible.Where(x=>ConnectEnter(x)&&Same(A(x,"Address"),p.Remote)).ToArray();
  var eps=locals.Select(x=>V(x,"Endpoint")).Where(x=>x!=null&&x!="0").Intersect(remotes.Select(x=>V(x,"Endpoint"))).Distinct().ToArray();
  if(eps.Length!=1){Why(eps.Length==0?"SOCKET_LINK_UNPROVED":"AMBIGUOUS_SOCKET");return r;}
  string ep=eps[0]!;var rows=eligible.Where(x=>V(x,"Endpoint")==ep).OrderBy(x=>Q(s,x)).ToArray();
  bool CreateEnter(Event018 x)=>Name(x,"AfdCreate/Open")&&N(x,"EnterExit")==0;
  bool CreateExit(Event018 x)=>Name(x,"AfdCreate/Open")&&N(x,"EnterExit")==1;
  var creates=rows.Where(x=>CreateEnter(x)&&Status(x)&&(legacy?x.HeaderPid==p.Process:V(x,"ProcessId")==p.Process&&N(x,"AddressFamily")== (p.Local?.Family==4?2:23)&&N(x,"SocketType")==1&&N(x,"Protocol")==6)).ToArray();
  var b0=rows.Where(x=>Name(x,"AfdBindWithAddress/Open")&&N(x,"EnterExit")==0&&Status(x)&&A(x,"Address")?.Address==p.Local?.Address&&A(x,"Address")?.Port==0).ToArray();
  var assign=locals.Where(x=>V(x,"Endpoint")==ep).ToArray();var con=remotes.Where(x=>V(x,"Endpoint")==ep).ToArray();
  var tcs=tcp.Where(x=>At(x)&&WithBounds(x)&&Name(x,"TcpConnectTcbComplete")&&Status(x)&&V(x,"ProcessId")==p.Process&&V(x,"Tcb") is string t&&t!="0"&&
     ((Same(A(x,"LocalAddress"),p.Local)&&Same(A(x,"RemoteAddress"),p.Remote))||(Same(A(x,"LocalSockAddr"),p.Local)&&Same(A(x,"RemoteSockAddr"),p.Remote)))).ToArray();
  if(creates.Length!=1||b0.Length!=1||assign.Length!=1||con.Length!=1||tcs.Length!=1){Why(new[]{creates.Length,b0.Length,assign.Length,con.Length,tcs.Length}.Any(x=>x>1)?"AMBIGUOUS_SOCKET":"SOCKET_LINK_UNPROVED");return r;}
  var c=Q(s,creates[0])!.Value;var z=Q(s,b0[0])!.Value;var b=Q(s,assign[0])!.Value;var cn=Q(s,con[0])!.Value;var tc=Q(s,tcs[0])!.Value;
  string tcb=V(tcs[0],"Tcb")!;
  var closes=rows.Where(x=>Name(x,"AfdClose/Closed")&&N(x,"EnterExit")==0&&Status(x)&&Q(s,x)>cn).ToArray();
  if(closes.Length==0){Why("SOCKET_CLOSE_BOUNDARY_MISSING");return r;}
  long end=Q(s,closes[0])!.Value;
  var done=rows.Where(x=>ConnectDone(x)&&Q(s,x)>=cn&&Q(s,x)<end).ToArray();
  if(done.Length!=1){Why("CONNECT_COMPLETION_UNCONFIRMED");return r;}
  var reads=rows.Where(x=>Name(x,"AfdReceive/Connected")&&N(x,"EnterExit")==1&&Status(x)&&N(x,"BufferLength")==p.ReadBytes&&p.ReadBytes>0&&Q(s,x)>=tc&&Q(s,x)<end).ToArray();
  var starts=rows.Where(x=>Name(x,"AfdReceive/Connected")&&N(x,"EnterExit")==0&&Q(s,x)>=tc&&Q(s,x)<end).ToArray();
  if(reads.Length!=1){Why(rows.Any(x=>Name(x,"AfdReceive/Connected")&&N(x,"EnterExit")==1&&N(x,"BufferLength")==p.ReadBytes&&(Q(s,x)<tc||Q(s,x)>=end))?"QPC_LIFETIME_MISMATCH":"AFD_READ_UNCONFIRMED");return r;}
  long rd=Q(s,reads[0])!.Value,cd=Q(s,done[0])!.Value;
  if(!legacy&&(c<s.PktStartUpper||end>s.PktStopUpper)){Why("QPC_LIFETIME_MISMATCH");return r;}
  if(!(c<=z&&z<=b&&b<=cn&&cn<=tc&&tc<=cd&&cd<=rd&&rd<end&&starts.Any(x=>Q(s,x)<=rd))){Why("QPC_LIFETIME_MISMATCH");return r;}
  // AfdCreate/Open entry and completion describe one operation. Only a second ENTRY
  // is a new allocation; a successful matching EXIT is part of the original lifetime.
  if(rows.Any(x=>CreateEnter(x)&&Q(s,x)>c&&Q(s,x)<end)||tcp.Any(x=>Name(x,"TcpConnectTcbComplete")&&V(x,"Tcb")==tcb&&Q(s,x)>=b&&Q(s,x)<end&&Q(s,x)!=tc)){Why("AMBIGUOUS_SOCKET");return r;}
  long? createDone=null;
  var exits=rows.Where(x=>CreateExit(x)&&Q(s,x)>=c&&Q(s,x)<end).ToArray();
  if(exits.Length>1){Why("AMBIGUOUS_SOCKET");return r;}
  if(rows.Any(x=>Name(x,"AfdCreate/Open")&&Q(s,x)>=c&&Q(s,x)<end&&!CreateEnter(x)&&!CreateExit(x))){Why("CREATE_PHASE_UNKNOWN");return r;}
  // The archived 014 summary did not retain the create completion; preserve its explicitly limited result.
  if(!legacy||exits.Length!=0){
   if(exits.Length!=1){Why("CREATE_COMPLETION_UNCONFIRMED");return r;}
   var x=exits[0];var entry=creates[0];createDone=Q(s,x);
   if(!Status(x)||createDone>z||(!legacy&&(V(x,"ProcessId")!=p.Process||V(x,"Process")!=V(entry,"Process")))){Why("CREATE_COMPLETION_UNCONFIRMED");return r;}
  }
  r.Endpoint=ep;r.Tcb=tcb;if(legacy){r.CreateQpcRel=c;r.ConnectQpcRel=tc;r.CloseEntryQpcRel=end;r.AfdReadQpcRel=rd;}else{r.CreateQpc=c;r.CreateDoneQpc=createDone;r.ConnectQpc=tc;r.CloseEntryQpc=end;r.AfdReadQpc=rd;}r.AfdBytes=p.ReadBytes;
  // A legacy relative-QPC summary can preserve the limited historic positive result, but never invent original report or actual bounds.
  if(legacy&&r.Reasons.All(x=>x=="PROBE_REPORT_MISSING"||x=="SESSION_QPC_BOUNDS_MISSING")){r.AfdAppRead="PROVED_FROM_SAVED_SUMMARY";Why("TCP_DELIVERY_NOT_ARCHIVED");return r;}
  if(r.Reasons.Count>0)return r;
  r.AfdAppRead="PROVED";
  var same=tcp.Where(x=>At(x)&&WithBounds(x)&&V(x,"Tcb")==tcb&&Q(s,x)>=tc&&Q(s,x)<end).ToArray();
  var process=same.Where(x=>(Name(x,"TcpDataTransferReceive")||Name(x,"TcpProcessFastRxBatch"))&&N(x,"NumBytes")>0).ToArray();
  // Indication is evidence of an upward notification, not completion of a specific receive request.
  var indications=same.Where(x=>Name(x,"TcpDeliveryIndicated")&&N(x,"RequestStatus")==0&&N(x,"NumBytes")>0).ToArray();
  var req=same.Where(x=>Name(x,"TcpReceiveRequest")&&V(x,"Request") is string id&&id!="0").ToArray();
  var deliveries=same.Where(x=>Name(x,"TcpDeliverySatisfied")&&N(x,"RequestStatus")==0&&N(x,"NumBytes")>0&&V(x,"Request") is string id&&id!="0"&&req.Any(y=>V(y,"Request")==id&&Q(s,y)<=Q(s,x))).ToArray();
  foreach(var x in process)r.TcpEvidence.Add(new{kind="RECEIVE_PROCESSING",x.Name,x.Id,x.Version,qpc=Q(s,x),tcb,num_bytes=N(x,"NumBytes")});
  foreach(var x in indications)r.TcpEvidence.Add(new{kind="DELIVERY_INDICATION",x.Name,x.Id,x.Version,qpc=Q(s,x),tcb,request=V(x,"Request"),num_bytes=N(x,"NumBytes"),length_field=N(x,"Length"),request_status=N(x,"RequestStatus")});
  foreach(var x in deliveries)r.TcpEvidence.Add(new{kind="DELIVERY_REQUEST_SATISFIED",x.Name,x.Id,x.Version,qpc=Q(s,x),tcb,request=V(x,"Request"),num_bytes=N(x,"NumBytes"),length_field=N(x,"Length"),request_status=N(x,"RequestStatus")});
  if(process.Length>0)r.TcpProcessing="PROVED";else r.TcpProcessingReason="TCP_RECEIVE_PROCESSING_EVENT_MISSING";
  if(indications.Length>0)r.TcpIndication="PROVED";else r.TcpIndicationReason="TCP_DELIVERY_INDICATION_UNPROVED";
  if(deliveries.Length>0)r.TcpDelivery="PROVED";else r.TcpDeliveryReason=same.Any(x=>Name(x,"TcpDeliverySatisfied")&&(N(x,"NumBytes") is null or <=0))?"TCP_DELIVERED_BYTES_UNPROVED":"TCP_REQUEST_LINK_UNPROVED";
  if(deliveries.Length==0&&process.Length==0)Why("TCP_RECEIVE_OR_DELIVERY_UNPROVED");
  return r;
 }
 public static void Write(string dir,Session018 s,Probe018 p,IReadOnlyList<Event018> afd,IReadOnlyList<Event018> tcp,Result018 r){
  Directory.CreateDirectory(dir);
  var common=new{session=s.Id,qpc_frequency=s.Frequency,trace_ready_qpc=s.ReadyQpc,etw_start_lower=s.EtwStartLower,etw_start_upper=s.EtwStartUpper,etw_stop_lower=s.EtwStopLower,etw_stop_upper=s.EtwStopUpper,pkt_start_lower=s.PktStartLower,pkt_start_upper=s.PktStartUpper,pkt_stop_lower=s.PktStopLower,pkt_stop_upper=s.PktStopUpper,relative_only=s.RelativeOnly,first_event_qpc=s.FirstEventQpc,last_event_qpc=s.LastEventQpc,probe_process=p.Process,probe_route_session=p.RouteSession,local=p.Local,remote=p.Remote,connecting_port=p.ConnectingPort,read_local=p.ReadLocal,endpoint=r.Endpoint,tcb=r.Tcb};
  void Atomic(string name,Action<StreamWriter> write){
   var dst=Path.Combine(dir,name);var temp=dst+".tmp";using(var w=new StreamWriter(temp,false,new UTF8Encoding(false)))write(w);File.Move(temp,dst,true);
  }
  Atomic("PROBE-007.txt",w=>w.WriteLine(J(new{common,probe=p,result=r})));
  Atomic("SESSION.json",w=>w.WriteLine(J(new{common,session=s,result=r,afd_count=afd.Count,tcp_count=tcp.Count})));
  void Rows(string name,IReadOnlyList<Event018> data)=>Atomic(name,w=>{
    w.WriteLine(J(new{kind="SESSION_HEADER",common,result=r}));
    foreach(var x in data)w.WriteLine(J(new{kind="EVENT",session=s.Id,event_data=x}));
  });
  Rows("AFD.jsonl",afd);Rows("TCP.jsonl",tcp);
 }
}
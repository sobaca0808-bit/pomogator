using Microsoft.Diagnostics.Tracing;
using System.Globalization;
using System.Net;
using System.Text.RegularExpressions;

internal static class Decoder018 {
 public const string TCP="Microsoft-Windows-TCPIP",AFD="Microsoft-Windows-Winsock-AFD";
 static bool Address(string n)=>Regex.IsMatch(n,@"(?i)^(address|addr|localaddress|remoteaddress|localsockaddr|remotesockaddr|sockaddr|sourceaddress|destinationaddress|srcaddr|dstaddr|localaddr|remoteaddr|peeraddress|bindaddress|connectaddress|ipaddress|ipv4address|ipv6address|sourceaddr|destaddr|transportaddress|localendpointaddress|remoteendpointaddress|address[12])$");
 static string? Number(object v) {
  if(v is IntPtr ip)return unchecked((ulong)ip.ToInt64()).ToString(CultureInfo.InvariantCulture);
  if(v is UIntPtr up)return up.ToUInt64().ToString(CultureInfo.InvariantCulture);
  if(v.GetType().IsEnum){try{return Convert.ToInt64(v,CultureInfo.InvariantCulture).ToString(CultureInfo.InvariantCulture);}catch{return null;}}
  return v is byte or sbyte or short or ushort or int or uint or long or ulong or bool?Convert.ToString(v,CultureInfo.InvariantCulture):null;
 }
 static string? Kind(string n){
  if(Regex.IsMatch(n,@"(?i)^(pid|processid|process_id)$"))return "P";
  if(Regex.IsMatch(n,@"(?i)^(tid|threadid|thread_id)$"))return "H";
  if(Regex.IsMatch(n,@"(?i)^(tcb|tcp(tcb|controlblock)|tcb(address|pointer|id))$"))return "T";
  if(Regex.IsMatch(n,@"(?i)^(endpoint|endpoint(address|pointer|id))$"))return "E";
  if(Regex.IsMatch(n,@"(?i)^(request|requestid|requestpointer)$"))return "R";
  if(Regex.IsMatch(n,@"(?i)^(processstartkey)$"))return "K";
  if(Regex.IsMatch(n,@"(?i)^(socket|sockethandle|handle|fileobject|connection|connid|connectionid|process|thread|activityid|[a-z]*id)$"))return "I";
  return null;
 }
 static bool Numeric(string n)=>Regex.IsMatch(n,@"(?i)^(.*(length|size|bytes|count|status|error|reason|flags|port|family|protocol|type|state|seqno)|enterexit|location|operation|addressfamily|socktype|interfaceindex|ifindex)$");
 internal static Field018 Sanitize(Alias018 alias,string name,object? v){
  try{
   string type=v?.GetType().FullName??"null";
   if(v==null)return new(name,type,null);
   if(Address(name)){
    Ep018? a=v is byte[] b?alias.Sockaddr(b):v is IPEndPoint ep?alias.Ip(ep.Address,ep.Port):v is IPAddress ip?alias.Ip(ip,null):v is string text?alias.Text(text):null;
    return new(name,type,null,a);
   }
   if(Regex.IsMatch(name,@"(?i)password|secret|credential|payload|userdata|packet|content|path|image|command|key")&&!Core018.Eq(name,"ProcessStartKey"))return new(name,type,null);
   string? val=Number(v);
   if(val==null&&v is string text2&&text2.Length<=32&&Alias018.Canon(text2)!=null)val=text2;
   string? kind=Kind(name);
   if(kind!=null)return new(name,type,kind=="P"?alias.Pid(val):alias.Id(kind,val));
   return new(name,type,Numeric(name)?val:null);
  }catch{return new(name,"decode-error",null);}
 }
 public static void ReadWorker(Session018 s,string? text){
  if(text==null)return;
  long? Q(string k)=>long.TryParse(Regex.Match(text,$@"\b{k}=(\d+)").Groups[1].Value,out var n)?n:null;
  s.EtwStartLower=Q("ETW_START_LO");s.EtwStartUpper=Q("ETW_START_HI");s.ReadyQpc=Q("ETW_READY_QPC")??s.ReadyQpc;
  s.EtwStopLower=Q("ETW_STOP_LO");s.EtwStopUpper=Q("ETW_STOP_HI");
  var loss=Regex.Matches(text,@"EventsLost=(\d+) LogBuffersLost=(\d+) RealTimeBuffersLost=(\d+)");
  if(loss.Count==2){s.EventsLost=loss.Max(x=>int.Parse(x.Groups[1].Value));s.LogBuffersLost=loss.Max(x=>int.Parse(x.Groups[2].Value));s.RealTimeBuffersLost=loss.Max(x=>int.Parse(x.Groups[3].Value));}
  s.Capped=text.Contains("CAPPED=True")?true:text.Contains("CAPPED=False")?false:null;
  s.EtwStopped=text.Contains("STOP_OK=True")?true:null;
 }
 public static Result018 Run(string? etl,string? report,int? probePid,int? observerExit,Session018 s,string dir){
  var alias=new Alias018();
  Probe018 p;
  try{p=Core018.Parse(report,alias,probePid,observerExit,s.Id);}
  catch{p=new(){SessionId=s.Id,ReportPresent=report!=null,Process=probePid.HasValue?alias.Pid(probePid.ToString()):null,ObserverExit=observerExit,Issues=new(){"PROBE_REPORT_PARSE_ERROR"}};}
  var afd=new List<Event018>();var tcp=new List<Event018>();
  if(etl!=null&&s.EtwStopped==true){
   try{
    using var src=new ETWTraceEventSource(etl);
    Guid ap=Guid.Parse("E53C6823-7BB8-44BB-90DC-3F86090D48A6"),tp=Guid.Parse("2F07E2EE-15DB-40F1-90EF-9D7BA282188A");
    int total=0,unhandled=0,errors=0;
    void Capture(TraceEvent e,bool und){
     bool a=e.ProviderGuid==ap,t=e.ProviderGuid==tp;if(!a&&!t)return;
     total++;if(und)unhandled++;
     long q=e.TimeStampQPC;
     if(total>600000){s.Capped=true;return;}
     if(s.ReadyQpc.HasValue&&q<s.ReadyQpc)return;
     if(s.ReadyQpc.HasValue&&s.Frequency>0&&q-s.ReadyQpc>120*s.Frequency){s.Capped=true;return;}
     if(s.EtwStopUpper.HasValue&&q>s.EtwStopUpper){s.Issues.Add("ETW_EVENT_OUTSIDE_STOP_BOUND");return;}
     s.FirstEventQpc=s.FirstEventQpc.HasValue?Math.Min(s.FirstEventQpc.Value,q):q;s.LastEventQpc=s.LastEventQpc.HasValue?Math.Max(s.LastEventQpc.Value,q):q;
     var fields=new List<Field018>();var names=e.PayloadNames??Array.Empty<string>();
     for(int i=0;i<names.Length;i++){
      Field018 f;try{f=Sanitize(alias,names[i],e.PayloadValue(i));}catch{f=new(names[i],"decode-error",null);}
      if(f.Type=="decode-error")errors++;fields.Add(f);
     }
     var row=new Event018(s.Id,a?AFD:TCP,(int)e.ID,(int)e.Version,e.EventName,alias.Pid(e.ProcessID.ToString()),alias.Id("H",e.ThreadID.ToString()),q,s.ReadyQpc.HasValue?q-s.ReadyQpc:null,fields);
     if(a)afd.Add(row);else tcp.Add(row);
    }
    src.Dynamic.All+=e=>Capture(e,false);src.UnhandledEvents+=e=>Capture(e,true);
    s.Eof=src.Process();s.Unhandled=unhandled;s.DecodeErrors=errors;s.EventsLost=s.EventsLost.HasValue?Math.Max(s.EventsLost.Value,(int)src.EventsLost):null;
   }catch{s.Issues.Add("ETW_DECODE_FAILED");s.Eof=false;}
  }else s.Issues.Add("ETW_INPUT_UNAVAILABLE_OR_NOT_STOPPED");
  Result018 r;try{r=Core018.Analyze(s,p,afd,tcp);}catch{r=new(){AppBytes=p.ReadBytes,AppReadQpc=p.ReadQpc,Reasons=new(){"CORRELATION_EXCEPTION"}};}
  Core018.Write(dir,s,p,afd,tcp,r);Console.WriteLine($"018 {r.AfdAppRead} {r.TcpProcessing} {r.TcpDelivery} reasons={string.Join(",",r.Reasons)}");
  return r;
 }
}
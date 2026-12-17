using System.Collections.Concurrent;
using System.Diagnostics.Eventing.Reader;
using System.Globalization;
using System.IO.Pipes;
using System.Xml.Linq;

// CI only: Windows built-in ETW and IP Helper notifications; no client instrumentation,
// packet payloads, debugger, filter or route mutation.
internal sealed class NativeRollback:IDisposable {
 const string FileProvider="Microsoft-Windows-Kernel-File";
 const string ProcProvider="Microsoft-Windows-Kernel-Process";
 const string TcpProvider="Microsoft-Windows-TCPIP";
 const string WfpProvider="Microsoft-Windows-WFP";
 const string AfdProvider="Microsoft-Windows-Winsock-AFD";
 readonly string tag="SM005-"+Guid.NewGuid().ToString("N")[..8];
 readonly string dir,etl,report;
 readonly ConcurrentQueue<(DateTime At,int Type,uint Index,ulong Luid)> routes=new();
 readonly RouteCallback callback;
 IntPtr notify;
 bool started,stopped;
 Session? loss;
 DateTime begin;
 [UnmanagedFunctionPointer(CallingConvention.Winapi)] delegate void RouteCallback(IntPtr context,IntPtr row,int type);
 [DllImport("iphlpapi.dll")] static extern uint NotifyRouteChange2(ushort family,RouteCallback callback,IntPtr context,[MarshalAs(UnmanagedType.U1)]bool initial,out IntPtr handle);
 [DllImport("iphlpapi.dll")] static extern uint CancelMibChangeNotify2(IntPtr handle);
 [DllImport("iphlpapi.dll")] static extern uint ConvertInterfaceIndexToLuid(uint index,out ulong luid);
 public uint Index; public ulong Luid;
 static string Run(params string[] args)=>Capture.Run("logman",15000,args);
 public NativeRollback(string mode){
  if(Environment.GetEnvironmentVariable("GITHUB_ACTIONS")!="true")throw new IOException("CI only");
  dir=Path.Combine(Path.GetTempPath(),tag);Directory.CreateDirectory(dir);
  etl=Path.Combine(dir,"rollback.etl");report=Path.GetFullPath("evidence/rollback-"+mode+".txt");
  callback=(_,r,t)=>{if(r!=IntPtr.Zero&&routes.Count<10000)routes.Enqueue((DateTime.UtcNow,t,(uint)Marshal.ReadInt32(r,8),(ulong)Marshal.ReadInt64(r,0)));};
 }
 void Log(string value){File.AppendAllText(report,value+Environment.NewLine,new UTF8Encoding(false));Console.WriteLine(value);}
 public void SetIndex(uint n){Index=n; if(ConvertInterfaceIndexToLuid(n,out var luid)==0)Luid=luid;}
 public void Start(){
  var supported=new List<string>();
  foreach(string p in new[]{FileProvider,ProcProvider,TcpProvider,WfpProvider,AfdProvider,"Microsoft-Windows-Console"}){
   try{Run("query","providers",p);supported.Add(p);Log("PROVIDER available "+p);}catch{Log("PROVIDER unavailable "+p);}
  }
  if(!supported.Contains(FileProvider)||!supported.Contains(ProcProvider)||!supported.Contains(TcpProvider))throw new IOException("required ETW provider unavailable");
  var pf=Path.Combine(dir,"providers.txt");
  File.WriteAllLines(pf,supported.Select(p=>p+" 0xFFFFFFFFFFFFFFFF 5"),Encoding.ASCII);
  begin=DateTime.UtcNow;
  Run("create","trace",tag,"-pf",pf,"-o",etl,"-f","bin","-max","512","-bs","64","-nb","32","128","-ets");
  started=true;
  if(!Session.All().Any(s=>s.Name.Equals(tag,StringComparison.OrdinalIgnoreCase)))throw new IOException("ETW session not present");
  uint status=NotifyRouteChange2(2,callback,IntPtr.Zero,false,out notify);
  Log($"CAPTURE_READY {DateTime.UtcNow:O} route_subscription_status={status}");
  // Known request-control interval: check if the native provider exposes a close
  // on a named pipe at all. Never confuse this with the VPN's network teardown.
  using var server=new NamedPipeServerStream("PomogatorTun-BenchMarker",PipeDirection.InOut,1,PipeTransmissionMode.Byte,PipeOptions.Asynchronous);
  using var client=new NamedPipeClientStream(".","PomogatorTun-BenchMarker",PipeDirection.InOut,PipeOptions.Asynchronous);
  var accept=server.WaitForConnectionAsync();client.Connect(2000);accept.GetAwaiter().GetResult();
  Log($"CONTROL_REQUEST_CLOSE_BEGIN {DateTime.UtcNow:O} pid={Environment.ProcessId}");
  server.Dispose();
  Log($"CONTROL_REQUEST_CLOSE_END {DateTime.UtcNow:O}");
  Thread.Sleep(150);
 }
 public void Stop(){
  if(stopped)return;
  if(notify!=IntPtr.Zero){uint r=CancelMibChangeNotify2(notify);notify=IntPtr.Zero;Log("ROUTE_CANCEL status="+r);}
  if(started){
   loss=Session.All().SingleOrDefault(s=>s.Name.Equals(tag,StringComparison.OrdinalIgnoreCase));
   if(loss!=null)Run("stop",tag,"-ets");
   if(Session.All().Any(s=>s.Name.Equals(tag,StringComparison.OrdinalIgnoreCase)))throw new IOException("own trace still present");
   started=false;
   Log("ETW_STOP "+(loss?.Summary??"loss unknown"));
  }
  stopped=true;
 }
 record E(DateTime At,int Id,string P,string Task,string Op,int Pid,Dictionary<string,ulong> N,bool Pipe,bool Control,bool StockImage,bool EngineImage);
 static ulong? Num(string v){
  if(v.StartsWith("0x",StringComparison.OrdinalIgnoreCase)){if(ulong.TryParse(v.AsSpan(2),NumberStyles.HexNumber,CultureInfo.InvariantCulture,out ulong n))return n;}
  else if(ulong.TryParse(v,NumberStyles.Integer,CultureInfo.InvariantCulture,out ulong n))return n;
  return null;
 }
 static ulong Value(E e,params string[] keys){foreach(var k in keys)if(e.N.TryGetValue(k,out ulong v))return v;return 0;}
 static string Safe(Func<string?> f){try{return f()??"";}catch{return "";}}
 static string Label(E e)=>$"{e.P} id={e.Id} task={e.Task} opcode={e.Op}";
 public void Analyze(int gui,int probe,string field){
  Stop();
  try{
   string file=File.Exists(etl)?etl:Directory.GetFiles(dir,"*.etl").Single();
   long bytes=new FileInfo(file).Length;
   var process=new List<E>();var files=new List<E>();var network=new List<E>();var counts=new Dictionary<string,int>();
   var timer=Stopwatch.StartNew();int total=0,bad=0;bool eof=false,limited=false;
   using(var reader=new EventLogReader(new EventLogQuery(file,PathType.FilePath))){
    while(true){
     if(total>=1200000||timer.Elapsed.TotalSeconds>=115){limited=true;break;}
     using var ev=reader.ReadEvent();if(ev==null){eof=true;break;}total++;
     string p=ev.ProviderName??"";
     counts[p]=counts.GetValueOrDefault(p)+1;
     if(p!=ProcProvider&&p!=FileProvider&&p!=TcpProvider&&p!=WfpProvider&&p!=AfdProvider&&p!="Microsoft-Windows-Console")continue;
     try{
      DateTime at=ev.TimeCreated?.ToUniversalTime()??DateTime.MinValue;if(at<begin)continue;
      int pid=ev.ProcessId??0;
      // The create/name events allow a later Cleanup/Close to be associated
      // with the same file object. No names or path strings are written out.
      if(p==FileProvider&&ev.Id is not (10 or 11 or 12 or 13 or 14 or 30 or 31 or 32 or 33 or 34 or 35)&&pid!=gui&&pid!=Environment.ProcessId)continue;
      var data=XElement.Parse(ev.ToXml()).Descendants().Where(x=>x.Name.LocalName=="Data"&&x.Attribute("Name")!=null).ToArray();
      var n=new Dictionary<string,ulong>(StringComparer.OrdinalIgnoreCase);
      bool pipe=false,control=false,stock=false,engine=false;
      foreach(var d in data){
       string k=d.Attribute("Name")!.Value;string v=d.Value;
       if(Num(v) is ulong number)n[k]=number;
       if(p==FileProvider&&v.Contains("PomogatorTun-",StringComparison.OrdinalIgnoreCase)){pipe=true;control|=v.Contains("BenchMarker",StringComparison.OrdinalIgnoreCase);}
       if(p==ProcProvider&&k.Contains("Image",StringComparison.OrdinalIgnoreCase)){
        stock|=v.EndsWith("PomogatorVpn.exe",StringComparison.OrdinalIgnoreCase);engine|=v.EndsWith("xray-tun.exe",StringComparison.OrdinalIgnoreCase);
       }
      }
      var e=new E(at,ev.Id,p,Safe(()=>ev.TaskDisplayName),Safe(()=>ev.OpcodeDisplayName),pid,n,pipe,control,stock,engine);
      if(p==ProcProvider)process.Add(e);else if(p==FileProvider)files.Add(e);else network.Add(e);
     }catch{bad++;}
    }
   }
   Log($"READ total={total} EOF={eof} bad={bad} limited={limited} bytes={bytes} provider_counts="+string.Join(";",counts.Select(kv=>kv.Key+"="+kv.Value)));
   bool reliable=eof&&!limited&&bad==0&&bytes<500L*1024*1024&&loss is {Events:0,FileLost:0,LiveLost:0};
   Log("ETW_RELIABLE="+reliable);
   var owners=new HashSet<int>{gui};var helpers=new HashSet<int>();var engines=new HashSet<int>();
   foreach(var e in process.OrderBy(x=>x.At)){
    int id=(int)Value(e,"ProcessID","ProcessId");int parent=(int)Value(e,"ParentProcessID","ParentId");
    if(e.Id==1&&e.StockImage&&parent==gui){helpers.Add(id);owners.Add(id);Log($"HELPER_START {e.At:O} pid={id} parent={parent}");}
    if(e.Id==1&&e.EngineImage&&helpers.Contains(parent)){engines.Add(id);owners.Add(id);Log($"ENGINE_START {e.At:O} pid={id} parent={parent}");}
   }
   foreach(var e in process.Where(e=>e.Id==2&&owners.Contains((int)Value(e,"ProcessID","ProcessId"))).OrderBy(e=>e.At))
    Log($"PROCESS_STOP {e.At:O} pid={Value(e,"ProcessID","ProcessId")} (completion, not first action)");
   var keys=new Dictionary<ulong,bool>();
   foreach(var e in files.Where(e=>e.Pipe)){
    foreach(string fieldName in new[]{"FileObject","FileKey","FileObjectPointer","FileNameKey"}){
     ulong key=Value(e,fieldName);if(key!=0)keys[key]=e.Control;
    }
   }
   int countPipe=0;
   foreach(var e in files.OrderBy(e=>e.At)){
    bool match=e.Pipe, control=e.Control;
    foreach(string fieldName in new[]{"FileObject","FileKey","FileObjectPointer","FileNameKey"}){
     if(keys.TryGetValue(Value(e,fieldName),out bool c)){match=true;control|=c;}
    }
    if(!match||(!control&&!owners.Contains(e.Pid))||countPipe>=120)continue;
    countPipe++;Log($"PIPE_EVENT {e.At:O} control={control} pid={e.Pid} {Label(e)}");
   }
   Log($"PIPE_EVENTS count={countPipe} matched_objects={keys.Count}");
   Log($"TARGET_IF index={Index} luid_known={Luid!=0}");
   // These callbacks are observations received by the observer, not the timestamp
   // of the network subsystem's first teardown instruction.
   foreach(var r in routes.Where(r=>r.Index==Index&&r.Type==2).OrderBy(r=>r.At).Take(30))
    Log($"ROUTE_DELETE_NOTIFICATION {r.At:O} if={r.Index} (callback delivery)");
   int nnet=0;var kinds=new Dictionary<string,int>();
   foreach(var e in network.OrderBy(e=>e.At)){
    string label=Label(e);bool ifMatch=Index>0&&e.N.Any(kv=>(kv.Key.Contains("InterfaceIndex",StringComparison.OrdinalIgnoreCase)||kv.Key.Equals("IfIndex",StringComparison.OrdinalIgnoreCase))&&kv.Value==Index);
    if(Luid!=0)ifMatch|=e.N.Any(kv=>kv.Key.Contains("Luid",StringComparison.OrdinalIgnoreCase)&&kv.Value==Luid);
    bool owner=owners.Contains(e.Pid)||e.Pid==probe||owners.Contains((int)Value(e,"ProcessID","PID","ProcessId"));
    if(!ifMatch&&!owner)continue;
    kinds[label]=kinds.GetValueOrDefault(label)+1;
    bool interesting=ifMatch||Regex.IsMatch(label,@"(?i)delete|remove|close|disconnect|stop|abort|shutdown|reset|filter|cleanup");
    if(interesting&&nnet++<120)Log($"NATIVE_EVENT {e.At:O} pid={e.Pid} if_match={ifMatch} owner_match={owner} {label}");
   }
   Log("TARGET_EVENT_KINDS "+string.Join(";",kinds.OrderByDescending(x=>x.Value).Take(60).Select(kv=>kv.Key+"="+kv.Value)));
   foreach(var l in field.Split('\n').Where(l=>Regex.IsMatch(l,@"^(ROUTE_READY|IF_ABSENT|READ_ERROR|READ |ERROR |CONNECTED |RESTORE |STOP_OK)")))Log("OBSERVER "+l.Trim());
   Log("LIMIT: ETW and notification time can identify a documented operation or observation; they do not prove earlier uninstrumented engine cleanup never occurred.");
  }finally{try{Directory.Delete(dir,true);}catch{Log("TEMP_CLEANUP_UNCONFIRMED");}}
 }
 public void Dispose(){try{Stop();}finally{if(Directory.Exists(dir))try{Directory.Delete(dir,true);}catch{}}}
}
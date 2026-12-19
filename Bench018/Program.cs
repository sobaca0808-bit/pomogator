using System.Windows.Automation;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Win32;
using System.Net.Http;
using System.Text.Json;
using System.Globalization;
class Program {
 [DllImport("iphlpapi.dll")] static extern uint GetBestInterface(uint dst,out uint idx);
 public static int Route(uint addr=0x01010101)=>GetBestInterface(addr,out var idx)==0?(int)idx:0;
 public static int BaseIndex;
 [DllImport("user32.dll")] static extern IntPtr GetLastActivePopup(IntPtr hwnd);
 [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr hwnd,out uint pid);
 [DllImport("user32.dll")] static extern IntPtr GetDlgItem(IntPtr hwnd,int id);
 [DllImport("user32.dll",CharSet=CharSet.Unicode)] static extern IntPtr SendMessage(IntPtr hwnd,int msg,IntPtr w,StringBuilder text);
 [DllImport("user32.dll")] static extern bool PostMessage(IntPtr hwnd,int msg,IntPtr w,IntPtr l);
 static void Consent(IntPtr parent,int pid){
   IntPtr dialog=IntPtr.Zero;
   Wait(()=>{dialog=GetLastActivePopup(parent);return dialog!=IntPtr.Zero&&dialog!=parent&&GetDlgItem(dialog,6)!=IntPtr.Zero;},"no active popup",14000);
   GetWindowThreadProcessId(dialog,out var actual);
   if(actual!=pid)throw new Exception("popup PID");
   var box=AutomationElement.FromHandle(dialog);
   var kids=box.FindAll(TreeScope.Descendants,Condition.TrueCondition).Cast<AutomationElement>().ToArray();
   var txt=new StringBuilder(2048);
   SendMessage(GetDlgItem(dialog,65535),13,(IntPtr)2048,txt);
   if(!kids.Any(c=>c.Current.Name.Contains("Запустить TUN"))&&!txt.ToString().Contains("Запустить TUN"))throw new Exception("not TUN");
   if(!PostMessage(GetDlgItem(dialog,6),245,IntPtr.Zero,IntPtr.Zero))throw new Exception("confirmation failed");
   Console.WriteLine("UI TUN consent "+DateTime.UtcNow.ToString("O"));
 }
 static AutomationElement ui=null!;
 static AutomationElement? Id(string id)=>ui.FindFirst(TreeScope.Descendants,new PropertyCondition(AutomationElement.AutomationIdProperty,id));
 static void Click(AutomationElement a)=>((InvokePattern)a.GetCurrentPattern(InvokePattern.Pattern)).Invoke();
 static void Wait(Func<bool> cond,string stage,int limit=10000){
  var timer=Stopwatch.StartNew();
  while(!cond()){if(timer.ElapsedMilliseconds>limit)throw new Exception(stage);Thread.Sleep(75);}
 }
 static string Snapshot(){
  var ifaces=NetworkInterface.GetAllNetworkInterfaces().Where(n=>n.OperationalStatus==OperationalStatus.Up)
    .Select(n=>n.Id+"="+string.Join(",",n.GetIPProperties().DnsAddresses)).Order();
  return string.Join(";",ifaces)+string.Join(",",new[]{0x01010101u,0x08080808u,0x09090909u,0x227100cbU}.Select(Route));
 }
 static string SettingsSnapshot(){
  // CI only: compare complete IPv4 route identities, DNS, interface forwarding and proxy values.
  const string ps="$ErrorActionPreference='Stop'; Get-NetRoute -AddressFamily IPv4 | Sort-Object DestinationPrefix,InterfaceIndex,NextHop,RouteMetric | Select-Object DestinationPrefix,InterfaceIndex,NextHop,RouteMetric,Protocol,PolicyStore | ConvertTo-Json -Compress; Get-DnsClientServerAddress | Sort-Object InterfaceIndex,AddressFamily | Select-Object InterfaceIndex,AddressFamily,ServerAddresses | ConvertTo-Json -Compress; Get-NetIPInterface -AddressFamily IPv4 | Sort-Object InterfaceIndex | Select-Object InterfaceIndex,Forwarding,Dhcp | ConvertTo-Json -Compress";
  var info=new ProcessStartInfo(Path.Combine(Environment.SystemDirectory,@"WindowsPowerShell\v1.0\powershell.exe")){UseShellExecute=false,CreateNoWindow=true,RedirectStandardOutput=true,RedirectStandardError=true};
  foreach(var a in new[]{"-NoProfile","-NonInteractive","-Command",ps})info.ArgumentList.Add(a);
  using var p=Process.Start(info)!;var output=p.StandardOutput.ReadToEndAsync();var err=p.StandardError.ReadToEndAsync();
  if(!p.WaitForExit(30000)){p.Kill();throw new TimeoutException("read-only snapshot");}
  if(p.ExitCode!=0||err.Result.Length>0)throw new IOException("read-only snapshot");
  using var reg=Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Internet Settings");
  string proxy=string.Join("|",new[]{"ProxyEnable","ProxyServer","ProxyOverride","AutoConfigURL","AutoDetect"}.Select(k=>reg?.GetValue(k)?.ToString()??"<missing>"));
  return output.Result+"|"+proxy;
 }
 static NetworkInterface? Tun()=>NetworkInterface.GetAllNetworkInterfaces().SingleOrDefault(n=>n.Name.StartsWith("PmtVpn-"));

 static void Log(string value){
  Console.WriteLine(value);
  File.AppendAllText("evidence/SM018-protocol.txt",value+Environment.NewLine,new UTF8Encoding(false));
 }
 static string Journal()=>((ValuePattern)Id("LogBox")!.GetCurrentPattern(ValuePattern.Pattern)).Current.Value;
 static async Task<int> DirectHttps(string stage){
  if(Tun()!=null||Route()!=BaseIndex)throw new IOException("not baseline");
  using var h=new HttpClientHandler{UseProxy=false,AllowAutoRedirect=false,UseCookies=false};
  using var c=new HttpClient(h){Timeout=TimeSpan.FromSeconds(15)};
  c.DefaultRequestHeaders.Accept.ParseAdd("application/dns-json");
  using var r=await c.GetAsync("https://cloudflare-dns.com/dns-query?name=example.com&type=A");
  using var json=JsonDocument.Parse(await r.Content.ReadAsByteArrayAsync());
  int code=(int)r.StatusCode;
  if(code!=200||json.RootElement.GetProperty("Status").GetInt32()!=0||json.RootElement.GetProperty("Answer").GetArrayLength()<1||Route()!=BaseIndex)
    throw new IOException("direct HTTPS");
  Log($"DIRECT_HTTPS {stage} HTTP={code} route_baseline=True DNS_JSON=True");
  return code;
 }

 static string Pktmon(params string[] args){
  var info=new ProcessStartInfo(Path.Combine(Environment.SystemDirectory,"pktmon.exe")){UseShellExecute=false,CreateNoWindow=true,RedirectStandardOutput=true,RedirectStandardError=true};
  foreach(var a in args)info.ArgumentList.Add(a);
  using var p=Process.Start(info)!;
  var output=p.StandardOutput.ReadToEndAsync();var err=p.StandardError.ReadToEndAsync();
  if(!p.WaitForExit(8000)){p.Kill();throw new TimeoutException("pktmon");}
  if(p.ExitCode!=0||err.Result.Length>0)throw new IOException("pktmon");
  return output.Result.Trim();
 }
 internal static async Task WaitAsync(Func<bool> cond,string stage,int ms){
  var timer=Stopwatch.StartNew();
  while(!cond()){if(timer.ElapsedMilliseconds>ms)throw new IOException(stage);await Task.Delay(75);}
 }
 static string Traces007=>Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"SintezMery-007","Traces");
 static TraceState? Pkt007(){
  var prefix=Traces007+Path.DirectorySeparatorChar;
  var a=Trace014.All().Where(x=>x.File.StartsWith(prefix,StringComparison.OrdinalIgnoreCase)&&Path.GetFileName(x.File)=="p.etl").ToArray();
  return a.Length==1?a[0]:null;
 }
 static bool Alive(int pid){try{using var p=Process.GetProcessById(pid);return !p.HasExited;}catch{return false;}}
 static async Task<int> Main(string[] args){
  Console.OutputEncoding=Encoding.UTF8;ThreadPool.SetMinThreads(16,16);
  if(args.Length==5&&args[0]=="--offline-test-020")return Offline020.Run(args[1],args[2],args[3],args[4]);
  if(args.Length==4&&args[0]=="--offline-test")return Offline018.Run(args[1],args[2],args[3]);
  if(Environment.GetEnvironmentVariable("GITHUB_ACTIONS")!="true")return 3;
  if(args.Length>0){
   if(args[0]=="worker"&&args.Length==3)return await Trace014.Worker(args[1],args[2]);
   if(args[0]=="guard"&&args.Length==5)return Trace014.Guard(args[1],args[2],int.Parse(args[3]),long.Parse(args[4]));
   if(!(args.Length==1&&args[0]=="--stand"&&Environment.GetEnvironmentVariable("SM018_STAND_APPROVED")=="YES"))return 3;
  } else return 3;
  Directory.CreateDirectory("evidence");ThreadPool.SetMinThreads(16,16);
  var session=new Session018{Frequency=Stopwatch.Frequency};
  Decoder018.Run(null,null,null,null,session,"evidence/session");session.Issues.Clear();
  if(Tun()!=null||Directory.Exists(Peer.root)||Process.GetProcessesByName("PomogatorVpn").Length!=0)return 3;
  string root=Path.Combine(Environment.GetEnvironmentVariable("RUNNER_TEMP")!,"SM018-"+Guid.NewGuid().ToString("N"));Directory.CreateDirectory(root);
  BaseIndex=Route();if(BaseIndex==0||!Stopwatch.IsHighResolution)throw new Exception("QPC or route not available");
  string audit=Trace014.Native("auditpol","/get","/category:*");
  string initial=Snapshot(),settings=SettingsSnapshot(),filters=Pktmon("filter","list"),status=Pktmon("status");
  Xray? peer=null;bool success=false,safe=false;
  try{
   peer=await Peer.Start();
   success=await Cycle(root,"success",session);
   safe=true;
  }catch(Exception e){Log("BENCH_STOP reason="+e.GetType().Name+" "+e.Message);}
  finally{
   peer?.Dispose();Peer.Clean();
   bool restored=Tun()==null&&initial==Snapshot()&&settings==SettingsSnapshot()&&filters==Pktmon("filter","list")&&status==Pktmon("status");
   bool auditSame=Trace014.Native("auditpol","/get","/category:*")==audit;
   if(Tun()==null&&!File.Exists(Path.Combine(Peer.root,"tun-recovery.dpapi"))&&Directory.Exists(Peer.root))Directory.Delete(Peer.root,true);
   var active=Trace014.All().Count(x=>x.File.StartsWith(root+Path.DirectorySeparatorChar,StringComparison.OrdinalIgnoreCase));
   bool rawClean=!Directory.GetFiles(root,"*.etl",SearchOption.AllDirectories).Any();
   Log($"FINAL ONE_CONTROL=True SUCCESS={success} SAFE={safe} RESTORED={restored} AUDIT_UNCHANGED={auditSame} OWN_SESSIONS_LEFT={active} RAW_ETL_ABSENT={rawClean}");
   safe=safe&&restored&&auditSame&&active==0&&rawClean;
  }
  return success&&safe?0:6;
 }
 static async Task<bool> Cycle(string root,string label,Session018 session){
  bool positive=label=="success",fault=label=="crash";
  string before=Snapshot(),settings=SettingsSnapshot(),filters=Pktmon("filter","list"),status=Pktmon("status");
  Process? gui=null,observer=null;Recorder? rec=null;Task? collect=null;
  var armed=new TaskCompletionSource<(int Pid,DateTime Utc,long Seen)>(TaskCreationOptions.RunContinuationsAsynchronously);
  var ready=new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
  var stopped=new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
  var prompt=new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
  string resultDir=Path.GetFullPath("field-tested/RESULTS");Directory.CreateDirectory(resultDir);
  var oldFiles=Directory.GetFiles(resultDir,"TUN-007-*.txt").ToHashSet(StringComparer.OrdinalIgnoreCase);
  string? foreignName=null,foreignDir=null;bool foreignStarted=false,clicked=false,normalStop=false;
  int probePid=0;string? report=null;int? observerExit=null;bool wrote=false;long pktStopSeen=0;bool observation=false,stopOk=false,foreignOk=!fault,pktAliveAfterCrash=!fault;
  try{
   if(fault){
    foreignName="SintezMery-014-control-"+Guid.NewGuid().ToString("N")[..10];foreignDir=Path.Combine(root,"foreign");Directory.CreateDirectory(foreignDir);
    Trace014.Start(foreignDir,foreignName,true);foreignStarted=true;
    Log("FOREIGN_CONTROL_STARTED=True");
   }
   gui=Process.Start(new ProcessStartInfo(Path.GetFullPath("field-tested/VPN/PomogatorVpn.exe")){UseShellExecute=false,WorkingDirectory=Path.GetFullPath("field-tested/VPN")})!;
   Wait(()=>{gui.Refresh();return gui.MainWindowHandle!=IntPtr.Zero;},"no WPF window",20000);
   ui=AutomationElement.FromHandle(gui.MainWindowHandle);
   Wait(()=>Id("Connect")?.Current.IsEnabled==true,"no connect control");
   var gear=ui.FindAll(TreeScope.Descendants,new PropertyCondition(AutomationElement.ControlTypeProperty,ControlType.Button)).Cast<AutomationElement>().First(x=>x.Current.Name.Contains("Настройки"));
   Click(gear);Wait(()=>Id("TunMode")!=null,"radio");
   var radio=(SelectionItemPattern)Id("TunMode")!.GetCurrentPattern(SelectionItemPattern.Pattern);
   radio.Select();Wait(()=>radio.Current.IsSelected,"selection");
   ((ExpandCollapsePattern)Id("DiagnosticsPanel")!.GetCurrentPattern(ExpandCollapsePattern.Pattern)).Expand();
   Wait(()=>Id("LogBox")!=null,"journal");
   rec=new Recorder(root,label);await rec.Arm();session.ReadyQpc=rec.ReadyQpc;session.PktStartLower=Trace014.Q();
   observer=Process.Start(new ProcessStartInfo(Path.GetFullPath("field-tested/Observer007.exe")){UseShellExecute=false,WorkingDirectory=Path.GetFullPath("field-tested"),RedirectStandardInput=true,RedirectStandardOutput=true,StandardOutputEncoding=Encoding.UTF8})!;
   var ob=observer;collect=Task.Run(async()=>{
    while(await ob.StandardOutput.ReadLineAsync() is string line){
     var m=Regex.Match(line,@"^ARMED (\S+) · Probe PID=(\d+) · freq=(\d+) ·");
     if(m.Success&&long.Parse(m.Groups[3].Value)==Stopwatch.Frequency&&DateTime.TryParseExact(m.Groups[1].Value,"O",CultureInfo.InvariantCulture,DateTimeStyles.RoundtripKind,out var utc))
       armed.TrySetResult((int.Parse(m.Groups[2].Value),utc,Trace014.Q()));
     if(line.StartsWith("ГОТОВО ·"))ready.TrySetResult(true);
     if(line.StartsWith("STOP_OK")){Interlocked.CompareExchange(ref pktStopSeen,Trace014.Q(),0);stopped.TrySetResult(true);}
     if(line.StartsWith("Если VPN ещё подключён"))prompt.TrySetResult(true);
    }
    ready.TrySetResult(false);stopped.TrySetResult(false);
   });
   var a=await armed.Task.WaitAsync(TimeSpan.FromSeconds(30));probePid=a.Pid;session.PktStartUpper=a.Seen;
   if(!await ready.Task.WaitAsync(TimeSpan.FromSeconds(3)))throw new IOException("007 not ready");
   var p=Pkt007();long gate=Trace014.Q();if(p!=null)session.PktStopLower=gate;double age=(gate-a.Seen)*1000.0/Stopwatch.Frequency,utcAge=(DateTime.UtcNow-a.Utc).TotalMilliseconds;
   bool gates=rec.Active&&rec.ReadyQpc<a.Seen&&age>=0&&age<5000&&utcAge>=0&&utcAge<5000&&p!=null&&p.Zero&&!ob.HasExited&&Alive(probePid)&&Tun()==null&&before==Snapshot()&&Id("Connect")?.Current.IsEnabled==true;
   Log($"CASE {label} BOTH_READY={gates} ETW_BEFORE_007={rec.ReadyQpc<a.Seen} READY_AGE_MS={age:F3} UTC_AGE_MS={utcAge:F3} PKTMON_ACTIVE={p!=null} FREQ={Stopwatch.Frequency}");
   if(!gates)throw new IOException("both-ready gate");
   if(positive){
    // Repeat the essential gate immediately before the only Connect invocation.
    if(!rec.Active||Pkt007()==null||ob.HasExited||!Alive(probePid)||Tun()!=null||(DateTime.UtcNow-a.Utc).TotalSeconds>=5||Trace014.Q()-a.Seen>5*Stopwatch.Frequency)throw new IOException("connect gate expired");
    var consent=Task.Run(()=>Consent(gui.MainWindowHandle,gui.Id));
    clicked=true;Click(Id("Connect")!);await consent;
    // Do not alter the client's automatic rollback. If it asks for a normal disconnect, honor once.
    var first=await Task.WhenAny(stopped.Task,prompt.Task,ob.WaitForExitAsync(),Task.Delay(105000));
    if(first==prompt.Task&&prompt.Task.Result&&Tun()!=null&&Id("Connect")?.Current.IsEnabled==true){Click(Id("Connect")!);normalStop=true;}
    if(!await stopped.Task.WaitAsync(TimeSpan.FromSeconds(25)))throw new IOException("007 stop unconfirmed");
    stopOk=await rec.Stop();
   }else{
    if(fault){
     stopOk=await rec.Crash();
     foreignOk=foreignDir!=null&&foreignName!=null&&Trace014.Active(foreignDir,foreignName);
     var after=Pkt007();pktAliveAfterCrash=after!=null&&p!=null&&after.Name==p.Name&&after.File==p.File&&!ob.HasExited;
     Log($"CRASH GUARD_STOP_OK={stopOk} FOREIGN_SURVIVED={foreignOk} PKTMON_SURVIVED={pktAliveAfterCrash}");
    }
    if(!ob.HasExited){ob.StandardInput.WriteLine("cancel");ob.StandardInput.Flush();}
    if(!fault)stopOk=await rec.Stop();
   }
   await ob.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(30));await collect.WaitAsync(TimeSpan.FromSeconds(5));
   var newReports=Directory.GetFiles(resultDir,"TUN-007-*.txt").Where(x=>!oldFiles.Contains(x)).ToArray();
   if(newReports.Length==1)report=File.ReadAllText(newReports[0]);else session.Issues.Add(newReports.Length==0?"PROBE_REPORT_MISSING":"PROBE_REPORT_AMBIGUOUS");
   observerExit=ob.ExitCode;session.PktStopUpper=Interlocked.Read(ref pktStopSeen)>0?Interlocked.Read(ref pktStopSeen):null;
   bool stop007=report!=null&&report.Contains("STOP_OK")&&report.Contains("RAW_REMOVED")&&!report.Contains("UNCONFIRMED")&&Pkt007()==null&&!Alive(probePid);
   bool network=Tun()==null&&before==Snapshot()&&settings==SettingsSnapshot()&&filters==Pktmon("filter","list")&&status==Pktmon("status");
   Log($"CASE {label} CONNECT_INVOKED={clicked} STOP_007={stop007} STOP_014={stopOk} NETWORK_RESTORED={network} OBSERVER_EXIT={ob.ExitCode} NORMAL_DISCONNECT={normalStop}");
   Log("ETW "+(fault?rec.GuardReport:rec.WorkerReport).Replace("\r","").Replace("\n"," | "));
   session.PktStopped=stop007;Decoder018.ReadWorker(session,rec.WorkerReport);if(!stopOk)session.Issues.Add("ETW_STOP_OR_INTEGRITY_UNCONFIRMED");if(!network)session.Issues.Add("NETWORK_RESTORATION_UNCONFIRMED");
   if(positive){
    observation=Decoder018.Run(session.EtwStopped==true&&Trace014.Query(rec.Name).Rc==4201?Trace014.FilePath(rec.Dir):null,report,probePid>0?probePid:null,observerExit,session,"evidence/session").Passed;wrote=true;
    if(!stop007||!stopOk||!network||!foreignOk||!pktAliveAfterCrash)throw new IOException("safety checks failed");
    await DirectHttps("after");
   }else{
    observation=ob.ExitCode==6&&report!=null&&report.Contains("ОТМЕНА")&&!clicked&&!report.Contains("IF_FIRST")&&!report.Contains("FLOW ");
    Log($"CASE {label} NO_CONNECT={observation}");
   }
   rec.RemoveRaw();Log($"CASE {label} OWN_ETL_REMOVED={!File.Exists(Trace014.FilePath(rec.Dir))} RESULT={(observation?"PASS":"UNKNOWN")}");
   if(foreignStarted){
    string sr=Trace014.StopOwn(foreignDir!,foreignName!);foreignStarted=false;
    File.Delete(Trace014.FilePath(foreignDir!));Log("FOREIGN_STOPPED_SEPARATELY="+sr.Contains("STOP_OK=True"));
   }
   if(!gui.CloseMainWindow()||!gui.WaitForExit(10000))throw new IOException("GUI close");
   return observation;
  }finally{
   if(observer is {HasExited:false}){
    try{observer.StandardInput.WriteLine("cancel");observer.StandardInput.Flush();observer.WaitForExit(20000);}catch{}
   }
   if(!wrote){
    try{
     string[] files=Directory.GetFiles(resultDir,"TUN-007-*.txt").Where(x=>!oldFiles.Contains(x)).ToArray();if(report==null&&files.Length==1)report=File.ReadAllText(files[0]);
     if(observer is {HasExited:true})observerExit=observer.ExitCode;
     session.PktStopUpper=Interlocked.Read(ref pktStopSeen)>0?Interlocked.Read(ref pktStopSeen):null;
     if(rec!=null&&rec.Active){try{stopOk=await rec.Stop();}catch{}}
     if(rec!=null)Decoder018.ReadWorker(session,rec.WorkerReport);
     session.Issues.Add("CONTROL_INCOMPLETE");Decoder018.Run(session.EtwStopped==true&&rec!=null&&Trace014.Query(rec.Name).Rc==4201?Trace014.FilePath(rec.Dir):null,report,probePid>0?probePid:null,observerExit,session,"evidence/session");wrote=true;
    }catch{Log("REDACTED_REPORT_WRITE_UNCONFIRMED");}
   }
   if(rec!=null){rec.Dispose();Log("CLEANUP_ETW "+rec.WorkerReport.Replace("\r","").Replace("\n"," | ")+" GUARD "+rec.GuardReport.Replace("\r","").Replace("\n"," | "));}
   if(foreignStarted&&foreignDir!=null&&foreignName!=null&&Trace014.Active(foreignDir,foreignName)){
    try{Trace014.StopOwn(foreignDir,foreignName);File.Delete(Trace014.FilePath(foreignDir));}catch{}
   }
   if(gui is {HasExited:false}){
    try{if(Tun()!=null&&Id("Connect")?.Current.IsEnabled==true)Click(Id("Connect")!);Wait(()=>Tun()==null,"normal disconnect",35000);gui.CloseMainWindow();gui.WaitForExit(10000);}catch{Log("CLIENT_STOP_UNKNOWN");}
   }
   foreach(var f in Directory.GetFiles(resultDir,"TUN-007-*.txt").Where(x=>!oldFiles.Contains(x)))File.Delete(f);
   observer?.Dispose();gui?.Dispose();
  }
 }
}

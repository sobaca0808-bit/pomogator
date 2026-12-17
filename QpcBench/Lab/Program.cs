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
  File.AppendAllText("evidence/qpc.txt",value+Environment.NewLine,new UTF8Encoding(false));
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
 record Stamp(string Session,int Pid,long Qpc,long Frequency);
 static Stamp Parse(string line){
  string F(string key)=>Regex.Match(line,$@"\b{key}=([^\s]+)").Groups[1].Value;
  return new Stamp(Guid.ParseExact(F("session"),"N").ToString("N"),int.Parse(F("pid"),CultureInfo.InvariantCulture),long.Parse(F("qpc"),CultureInfo.InvariantCulture),long.Parse(F("freq"),CultureInfo.InvariantCulture));
 }
 static string Order(long d,long f){
  if(f<=0)throw new IOException("invalid frequency");
  // Cross-thread QPC ±1 tick is ambiguous per Microsoft. Adopt an additional
  // conservative 1 ms decision guard for this experiment, not a scheduler bound.
  long guard=Math.Max(1L,(long)Math.Ceiling(f/1000.0));
  return Math.Abs(d)<=guard?"UNKNOWN":d>0?"READ_ERROR_BEFORE_PIPE_CLOSE":"PIPE_CLOSE_BEFORE_READ_ERROR";
 }
 static async Task<int> Main(){
  Console.OutputEncoding=Encoding.UTF8;
  if(Environment.GetEnvironmentVariable("GITHUB_ACTIONS")!="true"||Tun()!=null)return 3;
  Directory.CreateDirectory("evidence");
  ThreadPool.SetMinThreads(16,16);
  BaseIndex=Route();
  if(BaseIndex==0||!Stopwatch.IsHighResolution)throw new Exception("QPC or route not available");
  if(Order(1,10000000)!="UNKNOWN"||Order(10000,10000000)!="UNKNOWN"||
     Order(10001,10000000)!="READ_ERROR_BEFORE_PIPE_CLOSE"||Order(-10001,10000000)!="PIPE_CLOSE_BEFORE_READ_ERROR")throw new Exception("order rule");
  Log($"ORDER_RULE passed freq={Stopwatch.Frequency} ambiguous_ticks={Math.Max(1L,(long)Math.Ceiling(Stopwatch.Frequency/1000.0))}");
  using var peer=await Peer.Start();
  await DirectHttps("before_all");
  await Cycle("stock",false,"stall");
  await Cycle("kit",true,"stall");
  await Cycle("kit",true,"normal");
  Log("ALL_CASES_PASS");
  return 0;
 }

 static async Task Cycle(string dir,bool diagnostic,string mode){
  string label=(diagnostic?"diagnostic":"stock")+"_"+mode;
  string before=Snapshot(),settings=SettingsSnapshot();
  Peer.Stall=mode=="stall";Peer.Deny=false;
  using var gui=Process.Start(new ProcessStartInfo(Path.GetFullPath(dir+"/PomogatorVpn.exe")){UseShellExecute=false,WorkingDirectory=Path.GetFullPath(dir)})!;
  Log($"BEGIN {label} gui={gui.Id}");
  Wait(()=>{gui.Refresh();return gui.MainWindowHandle!=IntPtr.Zero;},"no WPF window",20000);
  ui=AutomationElement.FromHandle(gui.MainWindowHandle);
  Wait(()=>Id("Connect")?.Current.IsEnabled==true,"no connect control");
  var gear=ui.FindAll(TreeScope.Descendants,new PropertyCondition(AutomationElement.ControlTypeProperty,ControlType.Button)).Cast<AutomationElement>().First(x=>x.Current.Name.Contains("Настройки"));
  Click(gear);Wait(()=>Id("TunMode")!=null,"radio");
  var radio=(SelectionItemPattern)Id("TunMode")!.GetCurrentPattern(SelectionItemPattern.Pattern);
  radio.Select();Wait(()=>radio.Current.IsSelected,"selection");
  ((ExpandCollapsePattern)Id("DiagnosticsPanel")!.GetCurrentPattern(ExpandCollapsePattern.Pattern)).Expand();
  Wait(()=>Id("LogBox")!=null,"journal");
  using var probe=Process.Start(new ProcessStartInfo(Path.GetFullPath("probe/QpcProbe.exe")){UseShellExecute=false,RedirectStandardInput=true,RedirectStandardOutput=true,StandardOutputEncoding=Encoding.UTF8})!;
  if(await probe.StandardOutput.ReadLineAsync().WaitAsync(TimeSpan.FromSeconds(15))!="ARMED")throw new Exception("probe not armed");
  var output=probe.StandardOutput.ReadToEndAsync();
  var consent=Task.Run(()=>Consent(gui.MainWindowHandle,gui.Id));
  Click(Id("Connect")!);await consent;
  NetworkInterface? nic=null;int idx=0;
  Wait(()=>{
    var n=Tun();if(n==null||n.OperationalStatus!=OperationalStatus.Up)return false;
    int i=n.GetIPProperties().GetIPv4Properties()?.Index??0;
    if(i==0||i==BaseIndex||Route()!=i||!n.GetIPProperties().UnicastAddresses.Any(u=>u.Address.ToString()=="198.18.240.1"))return false;
    nic=n;idx=i;return true;
  },"TUN route not ready",60000);
  string session=Guid.Parse(nic!.Id).ToString("N");
  Log($"TUN_READY {label} session={session} IF={idx} probe={probe.Id}");
  probe.StandardInput.WriteLine($"{nic.Id} {idx} {gui.Id} {mode}");probe.StandardInput.Flush();
  await probe.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(75));
  string lines=await output.WaitAsync(TimeSpan.FromSeconds(5));
  foreach(var l in lines.Split('\n').Select(x=>x.TrimEnd()).Where(l=>Regex.IsMatch(l,@"^(OWNER |CONNECTING |CONNECTED |READ |PROBE_READ_ERROR |ERROR |VALIDATION )")))Log("PROBE "+l);
  // No UI disconnect. Even if the probe failed for unrelated reasons, wait
  // for automatic rollback before evaluating the probe and uploading evidence.
  Wait(()=>Tun()==null&&Route()==BaseIndex&&!File.Exists(Path.Combine(Peer.root,"tun-recovery.dpapi"))&&Id("Connect")?.Current.IsEnabled==true,"automatic rollback",95000);
  string journal=Journal();
  if(!lines.Contains($"OWNER pid={gui.Id} ")||!lines.Contains("CONNECTED ")||probe.ExitCode!=2){Log($"PROBE_SETUP_FAILURE {label} exit={probe.ExitCode}");throw new Exception("independent probe did not connect and fail");}
  string[] close=journal.Split('\n').Where(x=>x.Contains("TUN_ROLLBACK_PIPE_CLOSE_BEGIN ")).ToArray();
  string[] read=lines.Split('\n').Where(x=>x.StartsWith("PROBE_READ_ERROR ")).ToArray();
  Log($"AUTO_ROLLBACK {label} marker_count={close.Length} read_error_count={read.Length}");
  if(!journal.Contains("TUN: интерфейс и собственные маршруты удалены. Исходные маршруты и DNS подтверждены.")||
    !journal.Contains("HTTPS через Wintun")||journal.Contains("штатная остановка по запросу пользователя"))
    throw new Exception("auto rollback not confirmed by client");
  if(mode=="stall"&&(read.Length!=1||!read[0].Contains("type=SocketException")||!read[0].Contains("socket_code=10060")))throw new Exception("read timeout not observed");
  if(diagnostic){
    if(close.Length!=1||!close[0].Contains("close_returned=True"))throw new Exception("marker missing or close failed");
    string mark=close[0][close[0].IndexOf("TUN_ROLLBACK_PIPE_CLOSE_BEGIN",StringComparison.Ordinal)..].Trim();
    Log("CLIENT "+mark);
    var a=Parse(mark);
    if(a.Session!=session||a.Pid!=gui.Id||a.Frequency!=Stopwatch.Frequency||a.Qpc<=0)throw new Exception("client provenance");
    if(read.Length==1){
      var b=Parse(read[0]);
      if(b.Session!=a.Session||b.Pid!=probe.Id||b.Frequency!=a.Frequency||b.Qpc<=0)throw new Exception("probe provenance");
      long delta=a.Qpc-b.Qpc;
      Log(FormattableString.Invariant($"QPC_COMPARE {label} delta_ticks={delta} freq={a.Frequency} delta_ms={delta*1000.0/a.Frequency:F6} order={Order(delta,a.Frequency)}"));
    }else if(read.Length==0)Log($"QPC_COMPARE {label} UNKNOWN reason=NO_READ_EXCEPTION");
    else throw new Exception("duplicate probe marker");
  }else if(close.Length!=0)throw new Exception("stock unexpectedly instrumented");
  if(before!=Snapshot()||settings!=SettingsSnapshot()||Tun()!=null)throw new Exception("network restoration");
  await DirectHttps(label+"_after");
  Log($"PASS {label} network_snapshot=True auto_rollback=True");
  if(!gui.CloseMainWindow()||!gui.WaitForExit(10000))throw new Exception("GUI close");
 }
}

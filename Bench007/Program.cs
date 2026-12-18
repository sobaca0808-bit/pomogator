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
  File.AppendAllText("evidence/bench007.txt",value+Environment.NewLine,new UTF8Encoding(false));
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
 static async Task<int> Main(){
  Console.OutputEncoding=Encoding.UTF8;
  if(Environment.GetEnvironmentVariable("GITHUB_ACTIONS")!="true"||Tun()!=null)return 3;
  Directory.CreateDirectory("evidence");
  ThreadPool.SetMinThreads(16,16);
  BaseIndex=Route();
  if(BaseIndex==0||!Stopwatch.IsHighResolution)throw new Exception("QPC or route not available");
  using var peer=await Peer.Start();
  await DirectHttps("before_all");
  bool first=await Cycle(true);
  bool second=await Cycle(false);
  Log($"FINAL SHORT_FLOW={first} NO_MATCH={second}");
  return first&&second?0:2;
 }
 static async Task<bool> Cycle(bool positive){
  string label=positive?"short":"no_match";
  string before=Snapshot(),settings=SettingsSnapshot(),filters=Pktmon("filter","list"),status=Pktmon("status");
  Peer.Stall=!positive;Peer.Deny=false;
  using var gui=Process.Start(new ProcessStartInfo(Path.GetFullPath("field-tested/VPN/PomogatorVpn.exe")){UseShellExecute=false,WorkingDirectory=Path.GetFullPath("field-tested/VPN")})!;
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
  var oldFiles=Directory.GetFiles("field-tested/RESULTS","TUN-007-*.txt").ToHashSet();
  using var observer=Process.Start(new ProcessStartInfo(Path.GetFullPath("field-tested/Observer007.exe")){UseShellExecute=false,WorkingDirectory=Path.GetFullPath("field-tested"),RedirectStandardInput=true,RedirectStandardOutput=true,StandardOutputEncoding=Encoding.UTF8})!;
  var armed=new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
  var route=new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
  var collect=Task.Run(async()=>{
    while(await observer.StandardOutput.ReadLineAsync() is string line){
      if(line.StartsWith("ARMED "))armed.TrySetResult(true);
      if(line.StartsWith("ROUTE_READY "))route.TrySetResult(line);
      if(Regex.IsMatch(line,@"^(ARMED |ROUTE_READY |OWNER |OWNER_UNKNOWN |IF_ABSENT |STOP_OK|RESTORE |REQUEST_COUNT|QPC_|TUN_ROLLBACK_PIPE_CLOSE_BEGIN|BUILTIN_PACKET_BOUNDARY|OBSERVATION |RAW_|СТОП|BUILTIN UNKNOWN)"))Console.WriteLine(line);
    }
    armed.TrySetResult(false);route.TrySetResult("");
  });
  if(!await armed.Task.WaitAsync(TimeSpan.FromSeconds(45)))throw new Exception("observer not armed");
  if(before!=Snapshot())throw new Exception("observer changed baseline");
  var consent=Task.Run(()=>Consent(gui.MainWindowHandle,gui.Id));
  Click(Id("Connect")!);await consent;
  string ready=await route.Task.WaitAsync(TimeSpan.FromSeconds(60));
  if(!ready.Contains("session="))throw new Exception("observer route not ready");
  if(!positive){
   // A negative control on the exact packaged binary: cancel via the client's
   // own UI while the fixture holds the initial local HTTPS control.
   // No synthetic observer bypass and no independent HTTPS request from the harness.
   Wait(()=>Id("Connect")?.Current.IsEnabled==true,"cancel control",2000);
   Click(Id("Connect")!);
   Log("NEGATIVE штатная отмена при активном Wintun до встроенного TCP");
  }
  await observer.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(250));await collect;
  string path=Directory.GetFiles("field-tested/RESULTS","TUN-007-*.txt").Single(p=>!oldFiles.Contains(p));
  string report=File.ReadAllText(path);
  // Preserve only the report produced by the actual unpacked observer.
  File.Copy(path,"evidence/"+label+".txt",true);
  Wait(()=>Tun()==null&&Route()==BaseIndex&&!File.Exists(Path.Combine(Peer.root,"tun-recovery.dpapi"))&&Id("Connect")?.Current.IsEnabled==true,"VPN rollback",25000);
  bool network=before==Snapshot()&&settings==SettingsSnapshot()&&filters==Pktmon("filter","list")&&status==Pktmon("status");
  bool stopped=report.Contains("STOP_OK")&&report.Contains("RAW_REMOVED")&&!report.Contains("UNCONFIRMED");
  bool restoration=report.Contains("RESTORE IFabsent=True snapshot=True");
  bool privacy=!Regex.IsMatch(report,@"(?i)vless://|https?://|Synthetic|privatekey");
  var marker=Regex.Match(report,@"(?m)^TUN_ROLLBACK_PIPE_CLOSE_BEGIN session=([0-9a-f]{32}) pid=(\d+) qpc=(\d+) freq=(\d+) .+close_returned=True");
  string sid=Regex.Match(ready,@"session=([0-9a-f]{32})").Groups[1].Value;
  bool mark=marker.Success&&marker.Groups[1].Value==sid&&marker.Groups[2].Value==gui.Id.ToString()&&marker.Groups[4].Value==Stopwatch.Frequency.ToString()&&report.Contains("QPC_MARKS close=1 ");
  bool rollback=Journal().Contains("TUN: интерфейс и собственные маршруты удалены. Исходные маршруты и DNS подтверждены.");
  var q=Regex.Match(report,@"(?m)^OWNER pid=(\d+) port=(\d+) state=(\d+) source=([^ ]+) target=1.1.1.1:443 qpc=(\d+) session=([0-9a-f]{32})");
  var proof=Regex.Match(report,@"(?m)^BUILTIN_PACKET_BOUNDARY port=(\d+) source=([^ ]+) SYN=.* FIN_OR_RST=.* span_ms=([\d.]+)");
  bool shortProof=proof.Success&&double.TryParse(proof.Groups[3].Value,NumberStyles.Float,CultureInfo.InvariantCulture,out double span)&&span>0&&span<=1000;
  bool match=shortProof&&q.Success&&q.Groups[1].Value==gui.Id.ToString()&&q.Groups[2].Value==proof.Groups[1].Value&&q.Groups[4].Value==proof.Groups[2].Value&&q.Groups[6].Value==sid&&report.Contains("OBSERVATION MATCHED");
  bool request=positive?report.Contains("REQUEST_COUNT=1 TLS_HELLO_COUNT=1 AUTHORIZED=1"):report.Contains("REQUEST_COUNT=0 TLS_HELLO_COUNT=0 AUTHORIZED=0");
  bool outcome=positive?match&&request&&observer.ExitCode==0:!q.Success&&request&&report.Contains("OBSERVATION UNKNOWN")&&observer.ExitCode==9;
  await DirectHttps(label+"_after");
  Log($"CASE {label} match={match} short_packet_proof={shortProof} request={request} outcome={outcome} close_mark={mark} stop={stopped} network={network} rollback={rollback} restore={restoration} privacy={privacy} https=200");
  if(!gui.CloseMainWindow()||!gui.WaitForExit(10000))throw new Exception("GUI close");
  if(!network||!stopped||!rollback||!restoration||!privacy)throw new Exception("safety checks failed; do not start another session");
  return outcome&&mark;
 }
}

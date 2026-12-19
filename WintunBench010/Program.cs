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

 internal static void Log(string value){
  Console.WriteLine(value);
  File.AppendAllText("evidence/bench010.txt",value+Environment.NewLine,new UTF8Encoding(false));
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

 static async Task<int> Main(string[] args){
  Console.OutputEncoding=Encoding.UTF8;
  if(args.Length>0&&args[0]=="probe")return await Probe010.Run(args);
  if(args.Length>0&&args[0]=="decode")return Decoder010.Run(args[1],args[2],args[3],args[4],args[5]);
  if(Environment.GetEnvironmentVariable("GITHUB_ACTIONS")!="true"||Tun()!=null||Directory.Exists(Peer.root))return 3;
  Directory.CreateDirectory("evidence");ThreadPool.SetMinThreads(16,16);
  BaseIndex=Route();if(BaseIndex==0||!Stopwatch.IsHighResolution)throw new IOException("baseline");
  string before=Snapshot(),settings=SettingsSnapshot(),filters=Pktmon("filter","list"),status=Pktmon("status");
  Process? gui=null;Xray? peer=null;bool restore=false,probeRan=false;
  try{
   peer=await Peer.Start();
   string vpnPath=Path.GetFullPath("field-tested/VPN/PomogatorVpn.exe");
   gui=Process.Start(new ProcessStartInfo(vpnPath){UseShellExecute=false,WorkingDirectory=Path.GetDirectoryName(vpnPath)!})!;
   Log($"BUNDLED_GUI PID={gui.Id} QPC_FREQ={Stopwatch.Frequency} baseline_IF={BaseIndex}");
   Wait(()=>{gui.Refresh();return gui.MainWindowHandle!=IntPtr.Zero;},"no WPF window",20000);
   ui=AutomationElement.FromHandle(gui.MainWindowHandle);
   Wait(()=>Id("Connect")?.Current.IsEnabled==true,"no connect control");
   var gear=ui.FindAll(TreeScope.Descendants,new PropertyCondition(AutomationElement.ControlTypeProperty,ControlType.Button)).Cast<AutomationElement>().First(x=>x.Current.Name.Contains("Настройки"));
   Click(gear);Wait(()=>Id("TunMode")!=null,"radio");
   ((SelectionItemPattern)Id("TunMode")!.GetCurrentPattern(SelectionItemPattern.Pattern)).Select();
   ((ExpandCollapsePattern)Id("DiagnosticsPanel")!.GetCurrentPattern(ExpandCollapsePattern.Pattern)).Expand();
   Wait(()=>Id("LogBox")!=null,"journal");
   var consent=Task.Run(()=>Consent(gui.MainWindowHandle,gui.Id));Click(Id("Connect")!);await consent;
   TunIdentity? route=null;Wait(()=>{route=Probe010.Current();return route!=null&&route.Index!=BaseIndex;},"no unique Wintun route to synthetic target",60000);
   var identity=route!;
   Log($"TUN_READY session={identity.Id:N} IF={identity.Index} source={identity.Source} target={Peer.Target}:{Peer.TargetPort}");
   var info=new ProcessStartInfo(Environment.ProcessPath!){UseShellExecute=false,RedirectStandardOutput=true,RedirectStandardError=true,CreateNoWindow=true};
   foreach(var a in new[]{"probe",identity.Id.ToString("N"),identity.Index.ToString(),identity.Source,Path.GetFullPath("evidence/controls.json"),Environment.ProcessId.ToString()})info.ArgumentList.Add(a);
   using(var probe=Process.Start(info)!){
    var output=probe.StandardOutput.ReadToEndAsync();var err=probe.StandardError.ReadToEndAsync();
    await probe.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(15));
    foreach(var l in (await output).Split('\n',StringSplitOptions.RemoveEmptyEntries))Log(l.TrimEnd());
    Log($"PROBE_EXIT={probe.ExitCode}; PID={probe.Id}");
    if((await err).Length!=0)Log("PROBE_STDERR_PRESENT");
    probeRan=File.Exists("evidence/controls.json");
   }
   if(Peer.DataTask!=null)try{await Peer.DataTask.WaitAsync(TimeSpan.FromSeconds(2));}catch(Exception e){Log("PEER_TASK_INCOMPLETE "+e.GetType().Name);}
   lock(Peer.Marks)File.WriteAllText("evidence/peer.json",JsonSerializer.Serialize(Peer.Marks,new JsonSerializerOptions{WriteIndented=true}));
   // Deliberately do not delay, inhibit, or force the stock rollback.
   Wait(()=>Tun()==null&&Route()==BaseIndex&&!File.Exists(Path.Combine(Peer.root,"tun-recovery.dpapi"))&&Id("Connect")?.Current.IsEnabled==true,"automatic rollback",95000);
   string journal=Journal();
   string[] marks=journal.Split('\n').Where(x=>x.Contains("TUN_ROLLBACK_PIPE_CLOSE_BEGIN ")).Select(x=>x[x.IndexOf("TUN_ROLLBACK_PIPE_CLOSE_BEGIN",StringComparison.Ordinal)..].Trim()).ToArray();
   foreach(var mark in marks)Log("CLIENT "+mark);
   bool rollback=journal.Contains("TUN: интерфейс и собственные маршруты удалены. Исходные маршруты и DNS подтверждены.")&&!journal.Contains("штатная остановка по запросу пользователя");
   bool closeMark=marks.Length==1&&marks[0].Contains($"session={identity.Id:N}")&&marks[0].Contains($"pid={gui.Id}")&&marks[0].Contains($"freq={Stopwatch.Frequency}")&&marks[0].Contains("close_returned=True");
   bool network=before==Snapshot()&&settings==SettingsSnapshot()&&filters==Pktmon("filter","list")&&status==Pktmon("status")&&Tun()==null;
   Log($"AUTO_ROLLBACK={rollback}; CLOSE_MARK_SAME_SESSION={closeMark}; NETWORK_RESTORED={network}; PKTMON_UNCHANGED={filters==Pktmon("filter","list")&&status==Pktmon("status")}");
   if(network&&rollback&&closeMark){await DirectHttps("after");restore=true;}
   if(!gui.CloseMainWindow()||!gui.WaitForExit(10000))throw new IOException("GUI close");
   return restore&&probeRan?0:4;
  }catch(Exception e){Log("BENCH_INCOMPLETE "+e.GetType().Name+" "+e.Message);return 5;}
  finally{
   if(gui is {HasExited:false}){
    try{
     if(Tun()!=null){var b=Id("Connect");if(b?.Current.IsEnabled==true)Click(b);Wait(()=>Tun()==null,"emergency normal disconnect",30000);}
     if(Tun()==null){gui.CloseMainWindow();gui.WaitForExit(10000);}
    }catch{Log("CLIENT_NORMAL_STOP_UNCONFIRMED");}
   }
   gui?.Dispose();peer?.Dispose();Peer.Clean();
   if(Tun()==null&&!File.Exists(Path.Combine(Peer.root,"tun-recovery.dpapi"))&&Directory.Exists(Peer.root)){try{Directory.Delete(Peer.root,true);Log("SYNTHETIC_PROFILE_REMOVED=True");}catch{Log("SYNTHETIC_PROFILE_REMOVED=False");}}
   Log($"FINAL_WINTUN_ABSENT={Tun()==null}; ROUTE_BASELINE={Route()==BaseIndex}");
  }
 }
}

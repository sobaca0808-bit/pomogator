using System.Windows.Automation;
using System.Text;
using System.Text.RegularExpressions;
using AckReadOffline;
using Microsoft.Win32;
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
 static async Task<int> Main(){
  Console.OutputEncoding=Encoding.UTF8;
  if(Environment.GetEnvironmentVariable("GITHUB_ACTIONS")!="true"||Tun()!=null)return 3;
  ThreadPool.SetMinThreads(16,16);
  BaseIndex=Route();
  using var peer=await Peer.Start();
  using var gui=Process.Start(new ProcessStartInfo(Path.GetFullPath("kit/PomogatorVpn.exe")){UseShellExecute=false,WorkingDirectory=Path.GetFullPath("kit")})!;
  Console.WriteLine($"Stock PomogatorVpn.exe PID={gui.Id}");
  Wait(()=>{gui.Refresh();return gui.MainWindowHandle!=IntPtr.Zero;},"no WPF window",20000);
  ui=AutomationElement.FromHandle(gui.MainWindowHandle);
  Wait(()=>Id("Connect")?.Current.IsEnabled==true,"no connect control");
  var gear=ui.FindAll(TreeScope.Descendants,new PropertyCondition(AutomationElement.ControlTypeProperty,ControlType.Button)).Cast<AutomationElement>().First(x=>x.Current.Name.Contains("Настройки"));
  Click(gear);Wait(()=>Id("TunMode")!=null,"radio");
  var radio=(SelectionItemPattern)Id("TunMode")!.GetCurrentPattern(SelectionItemPattern.Pattern);
  radio.Select();Wait(()=>radio.Current.IsSelected,"selection");
  ((ExpandCollapsePattern)Id("DiagnosticsPanel")!.GetCurrentPattern(ExpandCollapsePattern.Pattern)).Expand();
  Wait(()=>Id("LogBox")!=null,"journal");
  // Native trace experiment only. Prior 004 build/negative suite remains untouched.
  bool pass=true;
  foreach(string n in new[]{"normal","denied"}){
   if(!radio.Current.IsSelected||Tun()!=null||Route()!=BaseIndex)throw new Exception("not clean");
   if(!await Cycle(gui,n))pass=false;
  }
  gui.CloseMainWindow();
  return pass?0:2;
 }

 static async Task<bool> Cycle(Process gui,string mode){
  string before=Snapshot();
  string settings=SettingsSnapshot();
  var filters=Capture.Pm("filter","list");
  Peer.Deny=mode=="denied";
  using var native=new NativeRollback(mode);
  var file=Path.GetFullPath("package/Observer.exe");
  using var job=Process.Start(new ProcessStartInfo(file){UseShellExecute=false,RedirectStandardInput=true,RedirectStandardOutput=true,StandardOutputEncoding=Encoding.UTF8})!;
  var armed=new TaskCompletionSource<int>(TaskCreationOptions.RunContinuationsAsynchronously);
  var collect=Task.Run(async()=>{
    while(await job.StandardOutput.ReadLineAsync() is string line){
      if(line.StartsWith("ARMED ")){armed.TrySetResult(int.Parse(Regex.Match(line,@"Probe PID=(\d+)").Groups[1].Value));}
      if(line.StartsWith("ROUTE_READY ")&&uint.TryParse(Regex.Match(line,@"IF=(\d+)").Groups[1].Value,out var ix))native.SetIndex(ix);
      if(!Regex.IsMatch(line,@"^\d\d:"))Console.WriteLine(line);
    }
    armed.TrySetResult(-1);
  });
  int probe=await armed.Task.WaitAsync(TimeSpan.FromSeconds(35));if(probe<0)throw new IOException("not armed");
  if(before!=Snapshot())throw new Exception("observer changed baseline");
  native.Start();
  if(mode=="cancel")job.StandardInput.WriteLine("cancel");
  else if(mode!="absent"){
    if(mode=="dead"){
       using var child=Process.GetProcessById(probe);
       if(child.MainModule!.FileName!=file)throw new Exception();
       child.Kill();child.WaitForExit();
    }
    var consent=Task.Run(()=>Consent(gui.MainWindowHandle,gui.Id));
    Click(Id("Connect")!);await consent;
  }
  await job.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(155));await collect;
  string report=File.ReadAllText(Directory.GetFiles("package/RESULTS","TUN-*.txt").OrderBy(File.GetLastWriteTimeUtc).Last());
  native.Analyze(gui.Id,probe,report);
  if(before!=Snapshot()||settings!=SettingsSnapshot()||filters!=Capture.Pm("filter","list")||Tun()!=null||File.Exists(Path.Combine(Peer.root,"tun-recovery.dpapi"))||!report.Contains("STOP_OK"))throw new Exception("cleanup");
  if(Regex.IsMatch(report,@"(?i)vless://|https?://|Synthetic|privatekey|[a-z]:\|[0-9a-f]{8}-[0-9a-f]{4}-"))throw new Exception("privacy");
  File.Copy(Directory.GetFiles("package/RESULTS","TUN-*.txt").OrderBy(File.GetLastWriteTimeUtc).Last(),"evidence/"+mode+".txt");
  bool ok=mode switch{
    "cancel"=>job.ExitCode==6&&!report.Contains("FLOW "),
    "absent"=>job.ExitCode==8&&report.Contains("NO_TUN"),
    "normal"=>report.Contains("BUILTIN RemoteCertificate")&&report.Contains("TLS AuthenticationException")&&report.Contains("TLS_PAIR overlap_ms=")&&Regex.Matches(report,"покрытие да").Count==2&&Regex.Matches(report,"WINTUN_COMPONENT verified").Count==2,
    "denied"=>Peer.Drops>=2&&report.Contains("ERROR ")&&!report.Contains("VERIFIED route"),
    "dead"=>report.Contains("PROBE_UNAVAILABLE")&&!report.Contains("FLOW "),
    _=>false};
  if(mode!="cancel"&&mode!="absent")ok &= report.Contains("RESTORE IFabsent=True snapshot=True");
  Console.WriteLine($"TEST {mode} ok={ok} exit={job.ExitCode} network=True IPv4RoutesDnsForwardingProxy=True filters=True drops={Peer.Drops}");
  return ok;
 }
}

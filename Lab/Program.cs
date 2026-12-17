using System.Windows.Automation;
using System.Text;
using System.Text.RegularExpressions;
using AckReadOffline;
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
  for(int n=1;n<=(Environment.GetEnvironmentVariable("SERIES")=="compare"?4:5);n++){
   if(!radio.Current.IsSelected||Tun()!=null||Route()!=BaseIndex)throw new Exception("not clean");
   if(!await Cycle(gui,n))return 2;
  }
  gui.CloseMainWindow();
  return 0;
 }
 static string Journal()=>((ValuePattern)Id("LogBox")!.GetCurrentPattern(ValuePattern.Pattern)).Current.Value;
 static async Task<bool> Cycle(Process gui,int n){
  string before=Snapshot();
  Console.WriteLine($"BEGIN {n} UTC={DateTime.UtcNow:O}");
  var old=Journal();Console.WriteLine("UI ready");
  string mode=Environment.GetEnvironmentVariable("SERIES")=="compare"?new[]{"cold","early","cold","early"}[n-1]:"gated";
  Console.WriteLine($"SPAWN {mode} {DateTime.UtcNow:O}");
  using var ext=Process.Start(new ProcessStartInfo(Path.GetFullPath("utility/Probe.exe")){Arguments=mode,UseShellExecute=false,RedirectStandardInput=true,RedirectStandardOutput=true})!;
  Console.WriteLine($"PROCESS {ext.StartTime.ToUniversalTime():O}");
  if(await ext.StandardOutput.ReadLineAsync()!="ARMED")throw new Exception("not armed");
  var output=ext.StandardOutput.ReadToEndAsync();
  var watch=Pomogator.Vpn.Capture.Begin("1.1.1.1",443);
  var begin=DateTime.UtcNow;
  int index=0;
  bool gone=false;
  using(watch){
   Console.WriteLine($"ARMED UTC={begin:O} Probe.exe PID={ext.Id}");
   var hwnd=gui.MainWindowHandle;
   var confirm=Task.Run(()=>Consent(hwnd,gui.Id));
   try{Click(Id("Connect")!);await confirm;}catch{ext.StandardInput.Close();throw;}
   var timer=Stopwatch.StartNew();
   var last=DateTime.UtcNow;
   while(timer.Elapsed.TotalSeconds<85){
    int i=Route();var at=DateTime.UtcNow;
    if(index==0&&i>0&&i!=BaseIndex){
      var nic=Tun();
      if(nic!=null&&nic.OperationalStatus==OperationalStatus.Up&&nic.GetIPProperties().GetIPv4Properties()?.Index==i&&nic.GetIPProperties().UnicastAddresses.Any(u=>u.Address.ToString()=="198.18.240.1")&&Route()==i){
        index=i;
        Console.WriteLine($"READY if={i} previous={last:O} route={at:O} verified={DateTime.UtcNow:O}");
        Console.WriteLine($"SIGNAL {DateTime.UtcNow:O}");
        ext.StandardInput.WriteLine($"{nic.Id} {i} {gui.Id}");ext.StandardInput.Flush();
      }
    }
    if(index>0&&i!=index){
     Console.WriteLine($"ROUTE_END previous={last:O} observed={at:O} index={i}");
     Wait(()=>Tun()==null,"adapter remains",15000);
     Console.WriteLine($"INTERFACE_ABSENT {DateTime.UtcNow:O}");
     gone=true;break;
    }
    if(index==0&&timer.Elapsed.TotalSeconds>5&&timer.ElapsedMilliseconds%1000<25&&Id("Connect")!.Current.Name.Contains("Повторить"))break;
    last=at;
    await Task.Delay(10);
   }
   ext.StandardInput.Close();
   await ext.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(15));
  }
  var end=DateTime.UtcNow;var outText=await output;
  Console.WriteLine(outText);
  await Task.Delay(1600);
  var journal=Journal();
  if(journal.StartsWith(old))journal=journal[old.Length..];
  foreach(string l in journal.Split('\n').Where(x=>Regex.IsMatch(x,"Поток 1[.]1[.]1[.]1:443|через Wintun без|закреплённая цель|Исходные маршруты|До TUN · HTTPS|TUN: параметры|удалены",RegexOptions.IgnoreCase)))Console.WriteLine("UI summary "+l.Trim().Replace("\r",""));
  var b=Regex.Matches(journal,@"Поток 1\.1\.1\.1:443 · порт (\d+)").LastOrDefault();
  var a=Regex.Match(outText,@"FLOW (\d+) ");
  var clean=before==Snapshot()&&Tun()==null&&!File.Exists(Path.Combine(Peer.root,"tun-recovery.dpapi"));
  Console.WriteLine($"CLEAN {n} baseline={clean} gone={gone} GUI={gui.Id} exitProbe={ext.ExitCode}");
  if(!clean||!gone||b==null){
   Console.WriteLine("Stages "+string.Join(",",new[]{"До TUN","TCP сервера","Xray","локальным HTTP","VLESS до установки","не удалось","WinSock","не ответил","завершился","Проверка HTTPS","отказ","IPv4","помощник","VLESS:"}.Where(w=>journal.Contains(w))));
   Console.WriteLine("No pair. Error class: "+string.Join(",",new[]{"До TUN","VLESS","TCP сервера","нет доступа","нет связи","не подтверждён","не запущен","интерфейс","VLESS до установки","другой VPN","маршрут","системный прокси","TUN не запущен","помощник"}.Where(w=>journal.Contains(w))));
   return false;
  }
  var ports=a.Success?new[]{int.Parse(b.Groups[1].Value),int.Parse(a.Groups[1].Value)}:new[]{int.Parse(b.Groups[1].Value)};
  if(ports.Min()==0 || (a.Success && ((mode!="early"&&!outText.Contains($"OWNER pid={gui.Id} port={ports[0]} ")) || ports[0]==ports[1])))return false;
  foreach(int port in ports){
   var e=new TcpEvidence(false,new Spec("sync",begin,port,index,Inner:"198.18.240.1",Until:end));e.FileRead(watch.P);
   Console.WriteLine($"TUPLE pid={(port==ports[0]?gui.Id:ext.Id)} 198.18.240.1:{port} -> 1.1.1.1:443 if={index}");
   Console.WriteLine(e.Describe());
   var rows=e.samples.OrderBy(x=>x.Time).DistinctBy(x=>(x.Back,x.Flags,x.Seq,x.Ack,x.Len)).Take(70);
   foreach(var x in rows)Console.WriteLine($"TCP {x.Time:O} {(x.Back?"IN":"OUT")} flags={x.Flags:X2} seq={x.Seq} ack={x.Ack} len={x.Len} tls={x.Kind}");
  }
  Console.WriteLine((a.Success?"END ":"MISSING ")+n);return true;
 }
}

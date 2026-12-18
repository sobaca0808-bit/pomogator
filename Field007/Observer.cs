global using Capture=Pomogator.Vpn.Capture;
global using System.IO;
global using System.Net.NetworkInformation;
global using System.Diagnostics;
global using System.Runtime.InteropServices;
global using Pomogator.Vpn;
global using System.Text;
global using System.Text.RegularExpressions;
using System.Security.Cryptography;
using System.Net;
using System.Globalization;
using System.Security.Principal;
using System.Windows.Automation;
using AckReadOffline;
class Observer {
 [DllImport("iphlpapi.dll")] static extern uint GetBestInterface(uint dst,out uint idx);
 static int Route(uint addr=0x01010101)=>GetBestInterface(addr,out var idx)==0?(int)idx:0;
 static NetworkInterface? Tun()=>NetworkInterface.GetAllNetworkInterfaces().SingleOrDefault(n=>n.Name.StartsWith("PmtVpn-",StringComparison.Ordinal));
 static string Snapshot(){
  var ifaces=NetworkInterface.GetAllNetworkInterfaces().Where(n=>n.OperationalStatus==OperationalStatus.Up)
    .Select(n=>n.Id+"="+string.Join(",",n.GetIPProperties().DnsAddresses)).Order();
  return string.Join(";",ifaces)+"|"+string.Join(",",new[]{0x01010101u,0x08080808u,0x09090909u,0x227100cbU}.Select(Route));
 }
 static string id=Guid.NewGuid().ToString("N");
 static string results=Path.Combine(AppContext.BaseDirectory,"RESULTS");
 static string report=Path.Combine(results,"TUN-007-"+id[..10]+".txt");
 internal static void Log(string s){File.AppendAllText(report,s+Environment.NewLine,new UTF8Encoding(true));Console.WriteLine(s);}
 static volatile bool cancel;
 static void Check(){if(cancel||(!Console.IsInputRedirected&&Console.KeyAvailable&&Console.ReadKey(true).Key==ConsoleKey.Escape))throw new OperationCanceledException();}
 static string Hash(string path){using var f=File.OpenRead(path);return Convert.ToHexString(SHA256.HashData(f)).ToLowerInvariant();}
 static string Journal(Process p){
  p.Refresh();var root=AutomationElement.FromHandle(p.MainWindowHandle);
  AutomationElement Node(string name)=>root.FindFirst(TreeScope.Descendants,new PropertyCondition(AutomationElement.AutomationIdProperty,name))??throw new IOException();
  if(!((SelectionItemPattern)Node("TunMode").GetCurrentPattern(SelectionItemPattern.Pattern)).Current.IsSelected)throw new IOException();
  return ((ValuePattern)Node("LogBox").GetCurrentPattern(ValuePattern.Pattern)).Current.Value;
 }
 static Process Child(string args)=>Process.Start(new ProcessStartInfo(Environment.ProcessPath!,args){UseShellExecute=false,CreateNoWindow=true,RedirectStandardInput=true,RedirectStandardOutput=true})!;
 static int Guard(string[] args){
  if(args.Length!=4||!Guid.TryParseExact(args[1],"N",out var token))return 1;
  var c=new Capture(token.ToString("N"));
  using var parent=Process.GetProcessById(int.Parse(args[2]));
  using var child=Process.GetProcessById(int.Parse(args[3]));
  if(!string.Equals(parent.MainModule!.FileName,Environment.ProcessPath,StringComparison.OrdinalIgnoreCase)||!string.Equals(child.MainModule!.FileName,Environment.ProcessPath,StringComparison.OrdinalIgnoreCase))return 2;
  Console.WriteLine("OK");
  bool ended=parent.WaitForExit(230000);
  if(!File.Exists(Path.Combine(c.Dir,"closed"))){
   try{if(!child.HasExited)child.Kill();}catch{}
   Thread.Sleep(500);
   try{
    c.pDone=false;c.fDone=!File.Exists(Path.Combine(c.Dir,"baseline.txt"));c.Dispose();
    c.PurgeRaw();
    File.WriteAllText(Path.Combine(c.Dir,"guard.local"),"checked");
   }catch{File.WriteAllText(Path.Combine(c.Dir,"guard.local"),"unconfirmed");}
  }
  else if(ended||parent.WaitForExit(240000)){try{c.PurgeRaw();}catch{}}
  return 0;
 }
 internal static bool Admin()=>new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator);
 static async Task<int> Main(string[] args){
  Console.OutputEncoding=Encoding.UTF8;
  if(args.Length>0){
   if(args[0]=="probe"&&Console.IsInputRedirected)return await Probe.Run();
   if(args[0]=="guard"&&Console.IsInputRedirected)return Guard(args);
   return 1;
  }
  if(!OperatingSystem.IsWindowsVersionAtLeast(10)||!Environment.Is64BitOperatingSystem||!Environment.Is64BitProcess||!Admin()){
   Console.WriteLine("СТОП · Требуется Windows x64 и запуск START.cmd от имени администратора. Захват не начат.");return 3;
  }
  using var mutex=new Mutex(true,@"Global\SintezMery-TUN-Observer007",out var first);
  if(!first){Console.WriteLine("СТОП · Наблюдатель уже открыт.");return 4;}
  try{Directory.CreateDirectory(results);Log("TUN Observer 007 · UTC "+DateTime.UtcNow.ToString("O")+" · "+id[..10]);}catch{Console.WriteLine("СТОП · Нет доступа к RESULTS. Распакуйте в локальную папку.");return 5;}
  Console.CancelKeyPress+=(_,e)=>{e.Cancel=true;cancel=true;};
  if(Console.IsInputRedirected)_=Task.Run(()=>{if(Console.ReadLine()=="cancel")cancel=true;});
  try{return await Watch();}
  catch(OperationCanceledException){Log("ОТМЕНА · Подключением управляет только клиент. Проверьте его состояние.");return 6;}
  catch(Exception e){Log($"СТОП · {stage} · {e.GetType().Name}. Не повторяйте запуск.");return 7;}
  finally{Console.WriteLine("RESULTS / "+Path.GetFileName(report));}
 }
 static string stage="Проверка";

 static void VerifyKit(Process p){
  string baseDir=AppContext.BaseDirectory;
  string vpn=Path.GetFullPath(Path.Combine(baseDir,"VPN"));
  string expected=Path.Combine(vpn,"PomogatorVpn.exe");
  if(!string.Equals(Path.GetFullPath(p.MainModule!.FileName),expected,StringComparison.OrdinalIgnoreCase))throw new IOException("wrong VPN path");
  var lines=File.ReadAllLines(Path.Combine(baseDir,"client-hashes.txt"));
  var names=new[]{"PomogatorVpn.exe","PomogatorVpn.dll","Core.dll","xray-tun.exe","wintun.dll","xray.exe"};
  if(lines.Length!=names.Length)throw new IOException("invalid manifest");
  foreach(string n in names){
   var match=lines.Where(l=>l.EndsWith("  "+n,StringComparison.Ordinal)).ToArray();
   if(match.Length!=1||match[0].Length!=66+n.Length||Hash(Path.Combine(vpn,n))!=match[0][..64])throw new IOException("kit hash mismatch");
  }
 }
 static bool Ready(Process p){
  p.Refresh();
  if(p.HasExited||p.MainWindowHandle==IntPtr.Zero)return false;
  try{
   var root=AutomationElement.FromHandle(p.MainWindowHandle);
   var mode=root.FindFirst(TreeScope.Descendants,new PropertyCondition(AutomationElement.AutomationIdProperty,"TunMode"));
   var log=root.FindFirst(TreeScope.Descendants,new PropertyCondition(AutomationElement.AutomationIdProperty,"LogBox"));
   return mode!=null&&log!=null&&((SelectionItemPattern)mode.GetCurrentPattern(SelectionItemPattern.Pattern)).Current.IsSelected;
  }catch{return false;}
 }
 static async Task<int> Watch(){
  stage="Нужен один открытый диагностический ПОМОГАТОР VPN из папки VPN";
  using var p=Process.GetProcessesByName("PomogatorVpn").Single();
  stage="Проверка состава диагностического комплекта";
  VerifyKit(p);
  Log("Выберите режим TUN и раскройте журнал. Не нажимайте Подключить до сообщения ГОТОВО.");
  var wait=Stopwatch.StartNew();
  while(!Ready(p)){
   Check();if(p.HasExited||wait.Elapsed.TotalSeconds>120)throw new IOException("VPN UI not ready");
   await Task.Delay(150);
  }
  var old=Journal(p);
  stage="Уже есть PmtVpn или нет исходного маршрута";
  int initial=Route();
  if(Tun()!=null||initial==0)throw new IOException();
  var before=Snapshot();
  Log($"PomogatorVpn.exe PID={p.Id} · source commit {File.ReadAllText(Path.Combine(AppContext.BaseDirectory,"commit.txt")).Trim()} · исходный IF={initial} · RAS PPPoE={RasProxyScope.Active()}");
  stage="Не удалось подготовить независимую проверку";
  using var probe=Child("probe");
  if(await probe.StandardOutput.ReadLineAsync().WaitAsync(TimeSpan.FromSeconds(15))!="ARMED")throw new IOException();
  var output=probe.StandardOutput.ReadToEndAsync();
  var c=new Capture(id);Directory.CreateDirectory(c.Dir);
  using var guard=Child($"guard {id} {Environment.ProcessId} {probe.Id}");
  if(await guard.StandardOutput.ReadLineAsync().WaitAsync(TimeSpan.FromSeconds(15))!="OK")throw new IOException();
  var start=DateTime.UtcNow;var until=start;
  bool appeared=false,gone=false,sent=false,blocked=false,prompt=false;
  Guid? seenId=null;TunRoute? route=null;Owned? owner=null;
  Task<HashSet<uint>>? mapping=null;
  OwnerWatch? sampler=null;
  try{
   try{
    stage="Свободный PktMon и ETW";
    c.StartP("1.1.1.1",443);
    start=DateTime.UtcNow;long armedQpc=Stopwatch.GetTimestamp();
    sampler=new OwnerWatch(p.Id);
    if(Tun()!=null||Route()!=initial||p.HasExited||Snapshot()!=before||sampler.Faulted)throw new IOException();
    Log($"ARMED {start:O} · Probe PID={probe.Id} · freq={Stopwatch.Frequency} · исходная сеть совпала.");
    Log("ГОТОВО · Один раз нажмите Подключить в режиме TUN. Подтвердите штатный запрос. Esc отменяет только наблюдение.");
    stage="Наблюдение Wintun и владельца TCP";
    var timer=Stopwatch.StartNew();
    while(timer.Elapsed.TotalSeconds<110){
     Check();
     if(guard.HasExited||p.HasExited)throw new IOException();
     if(sampler.Faulted&&!blocked){blocked=true;Log("OWNER_UNKNOWN reason=TCP_TABLE_UNAVAILABLE");}
     var n=Tun();var now=DateTime.UtcNow;
     if(n==null){
      if(appeared){gone=true;Log($"IF_ABSENT {now:O}");break;}
      if(timer.Elapsed.TotalSeconds>55)break;
     }else{
      Guid ev=Guid.Parse(n.Id);
      if(!appeared){appeared=true;seenId=ev;Log($"IF_FIRST {now:O} session={ev:N}");}
      if(ev!=seenId)throw new IOException("adapter changed");
      var candidate=RouteGate.Current();
      if(candidate!=null&&candidate.Index!=initial){
       if(route==null){
        route=candidate;
        Log($"ROUTE_READY {DateTime.UtcNow:O} IF={route.Index} session={route.Id:N} source={route.Source}");
        int index=route.Index;mapping=Task.Run(()=>Components.Read(index));
       }
       if(route!=candidate){blocked=true;Log("OWNER_UNKNOWN reason=ROUTE_CHANGED");}
       if(!sent&&!blocked){
        var hits=sampler.Candidates(route.Source,armedQpc);
        if(hits.Length>1){blocked=true;Log("OWNER_UNKNOWN reason=AMBIGUOUS_TUPLE");}
        else if(hits.Length==1){
         owner=hits[0];RouteGate.Verify(route);
         Log($"OWNER pid={p.Id} port={owner.Port} state={owner.State} source={owner.Source} target=1.1.1.1:443 qpc={owner.Qpc} session={route.Id:N} seen={owner.Utc:O}");
         if(probe.HasExited){blocked=true;Log("OWNER_UNKNOWN reason=PROBE_UNAVAILABLE");}
         else{
          sent=true; // exactly one authorization; no retry
          probe.StandardInput.WriteLine($"{route.Id} {route.Index} {p.Id} {route.Source} {owner.Port} {owner.Qpc}");
          probe.StandardInput.Flush();
         }
        }
       }
      }
     }
     if(appeared&&!prompt&&timer.Elapsed.TotalSeconds>65){prompt=true;Log("Если VPN ещё подключён, отключите его штатной кнопкой один раз. Не повторяйте подключение.");}
     await Task.Delay(10);
    }
    until=DateTime.UtcNow;
    if(!sent)Log("OWNER_UNKNOWN reason=NO_CONFIRMED_MATCH");
   }finally{
    try{sampler?.Dispose();}catch{Log("OWNER_SAMPLER_STOP_UNCONFIRMED");}
    try{if(!probe.HasExited){probe.StandardInput.Close();if(!probe.WaitForExit(1000))probe.Kill();}}catch{}
    try{c.Dispose();File.WriteAllText(Path.Combine(c.Dir,"closed"),"1");Log("STOP_OK · Собственная запись остановлена и собственного фильтра не осталось.");}
    catch{Log("СТОП · Остановка записи или удаление фильтра не подтверждены. Не повторяйте запуск.");throw;}
   }
   await Task.Delay(2400);
   bool restored=gone&&Tun()==null&&Snapshot()==before;
   Log($"RESTORE IFabsent={gone} snapshot={restored}");
   var lines=await output.WaitAsync(TimeSpan.FromSeconds(5));
   Log($"Probe PID={probe.Id} exit={probe.ExitCode}");Log(lines);
   int attempts=Regex.Matches(lines,@"^CONNECTING ",RegexOptions.Multiline).Count;
   int sendCount=Regex.Matches(lines,@"^SEND ",RegexOptions.Multiline).Count;
   Log($"REQUEST_COUNT={attempts} TLS_HELLO_COUNT={sendCount} AUTHORIZED={(sent?1:0)}");
   if(attempts>1||sendCount>1||!sent&&(attempts!=0||sendCount!=0))throw new IOException("request count invalid");
   string journal="";
   var readyJournal=Stopwatch.StartNew();
   do{
    try{var current=Journal(p);if(current.StartsWith(old,StringComparison.Ordinal))journal=current[old.Length..];}catch{}
    if(journal.Contains("TUN_ROLLBACK_PIPE_CLOSE_BEGIN ")||!gone)break;
    await Task.Delay(150);
   }while(readyJournal.Elapsed.TotalSeconds<16);
   if(route!=null)QpcReport.Compare(p.Id,probe.Id,route,lines,journal);
   else Log("QPC_COMPARE UNKNOWN reason=NO_ROUTE");
   HashSet<uint> components=new();
   if(mapping!=null)try{components=await mapping.WaitAsync(TimeSpan.FromSeconds(7));}catch{}
   bool proof=false;
   if(route!=null){
    bool matched=Evidence007.Analyze(p.Id,probe.Id,owner,route,lines,journal,c,start,until,components);
    proof=matched&&sent&&attempts==1&&sendCount==1;
   }
   Log(proof?"OBSERVATION MATCHED":"OBSERVATION UNKNOWN");
   return restored&&proof?0:9;
  }finally{try{c.PurgeRaw();Log("RAW_REMOVED · временные кадры удалены.");}catch{Log("RAW_CLEANUP_UNCONFIRMED · не передавайте временную запись.");}}
 }
}

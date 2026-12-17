global using Capture=Pomogator.Vpn.Capture;
global using System.IO;
global using System.Net.NetworkInformation;
global using System.Diagnostics;
global using System.Runtime.InteropServices;
global using Pomogator.Vpn;
global using System.Text;
global using System.Text.RegularExpressions;
using System.Security.Cryptography;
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
 static string report=Path.Combine(results,"TUN-004-"+id[..10]+".txt");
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
  bool ended=parent.WaitForExit(165000);
  if(!File.Exists(Path.Combine(c.Dir,"closed"))){
   try{if(!child.HasExited)child.Kill();}catch{}
   Thread.Sleep(500);
   try{
    c.pDone=false;c.fDone=!File.Exists(Path.Combine(c.Dir,"baseline.txt"));c.Dispose();
    c.PurgeRaw();
    File.WriteAllText(Path.Combine(c.Dir,"guard.local"),"checked");
   }catch{File.WriteAllText(Path.Combine(c.Dir,"guard.local"),"unconfirmed");}
  }
  else if(ended||parent.WaitForExit(210000)){try{c.PurgeRaw();}catch{}}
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
  using var mutex=new Mutex(true,@"Global\SintezMery-TUN-Observer004",out var first);
  if(!first){Console.WriteLine("СТОП · Наблюдатель уже открыт.");return 4;}
  try{Directory.CreateDirectory(results);Log("TUN Observer 004 · UTC "+DateTime.UtcNow.ToString("O")+" · "+id[..10]);}catch{Console.WriteLine("СТОП · Нет доступа к RESULTS. Распакуйте в локальную папку.");return 5;}
  Console.CancelKeyPress+=(_,e)=>{e.Cancel=true;cancel=true;};
  if(Console.IsInputRedirected)_=Task.Run(()=>{if(Console.ReadLine()=="cancel")cancel=true;});
  try{return await Watch();}
  catch(OperationCanceledException){Log("ОТМЕНА · Подключением управляет только клиент. Проверьте его состояние.");return 6;}
  catch(Exception e){Log($"СТОП · {stage} · {e.GetType().Name}. Не повторяйте запуск.");return 7;}
  finally{Console.WriteLine("RESULTS / "+Path.GetFileName(report));}
 }
 static string stage="Проверка";
 static async Task<int> Watch(){
  stage="Нужен один открытый ПОМОГАТОР VPN 0.4.8";
  using var p=Process.GetProcessesByName("PomogatorVpn").Single();
  stage="Не подтверждена диагностическая 0.4.8 (4af6016)";
  var exe=p.MainModule!.FileName;
  if(Hash(exe)!="8f9cc13cdba2c128c28389db7b3f5e26a30cefba33b37b824f0e41ab4457d4a1"||
    Hash(Path.Combine(Path.GetDirectoryName(exe)!,"PomogatorVpn.dll"))!="cb201970732b3e1aac4c8931333c1d24a31de4bc0b379fe43159a3a5b3ca79d4"||
    Hash(Path.Combine(Path.GetDirectoryName(exe)!,"Core.dll"))!="36bec2338fb526bacd82accc9089efb8b88e8d70216b1497826e0734cfddb252")throw new IOException();
  stage="Выберите VPN-туннель TUN и раскройте журнал до старта";
  var old=Journal(p);
  stage="Уже есть PmtVpn или нет исходного маршрута";
  int initial=Route();
  if(Tun()!=null||initial==0)throw new IOException();
  var before=Snapshot();
  Log($"PomogatorVpn.exe PID={p.Id} · 4af6016 · исходный IF={initial} · RAS PPPoE={RasProxyScope.Active()}");
  foreach(var n in NetworkInterface.GetAllNetworkInterfaces().Where(n=>n.OperationalStatus==OperationalStatus.Up&&n.Supports(NetworkInterfaceComponent.IPv4)))Log($"IF={n.GetIPProperties().GetIPv4Properties()?.Index} {n.NetworkInterfaceType} Up");
  stage="Не удалось подготовить независимую проверку";
  using var probe=Child("probe");
  if(await probe.StandardOutput.ReadLineAsync().WaitAsync(TimeSpan.FromSeconds(15))!="ARMED")throw new IOException();
  var output=probe.StandardOutput.ReadToEndAsync();
  var c=new Capture(id);Directory.CreateDirectory(c.Dir);
  using var guard=Child($"guard {id} {Environment.ProcessId} {probe.Id}");
  if(await guard.StandardOutput.ReadLineAsync().WaitAsync(TimeSpan.FromSeconds(15))!="OK")throw new IOException();
  var start=DateTime.UtcNow;var until=start;
  int index=0;bool appeared=false,gone=false,prompt=false;string? guid=null;
  Task<HashSet<uint>>? mapping=null;
  try{
   stage="Проверьте доступность PktMon, ETW и отсутствие чужих записей и фильтров";
   c.StartP("1.1.1.1",443);
   start=DateTime.UtcNow;
   if(Tun()!=null||Route()!=initial||p.HasExited||Snapshot()!=before)throw new IOException();
   Log($"ARMED {start:O} · Probe PID={probe.Id} · Снимок сети до подключения совпал.");
   Log("ГОТОВО · Один раз нажмите Подключить в режиме TUN. Подтвердите штатный запрос. Esc здесь отменяет только наблюдение.");
   stage="Наблюдение Wintun";
   var timer=Stopwatch.StartNew();
   while(timer.Elapsed.TotalSeconds<110){
    Check();
    if(guard.HasExited||p.HasExited)throw new IOException();
    var n=Tun();var now=DateTime.UtcNow;
    if(n==null){
     if(appeared){gone=true;Log($"IF_ABSENT {now:O}");break;}
     if(timer.Elapsed.TotalSeconds>55)break;
    }else{
     if(!appeared){appeared=true;guid=n.Id;Log($"IF_FIRST {now:O}");}
     if(n.Id!=guid)throw new IOException();
     int route=Route();
     if(index==0&&route!=0&&route!=initial&&n.OperationalStatus==OperationalStatus.Up&&n.Supports(NetworkInterfaceComponent.IPv4)
       &&n.GetIPProperties().GetIPv4Properties()?.Index==route&&n.GetIPProperties().UnicastAddresses.Any(u=>u.Address.ToString()=="198.18.240.1")&&Route()==route){
       if(NetworkInterface.GetAllNetworkInterfaces().Count(a=>a.GetIPProperties().UnicastAddresses.Any(u=>u.Address.ToString()=="198.18.240.1"))!=1)throw new IOException();
       index=route;
       Log($"ROUTE_READY {DateTime.UtcNow:O} IF={index}");
       if(probe.HasExited)Log("PROBE_UNAVAILABLE · Запрос не отправлен.");else {probe.StandardInput.WriteLine($"{n.Id} {index} {p.Id}");probe.StandardInput.Flush();}
       int observedIndex=index;
       mapping=Task.Run(()=>Components.Read(observedIndex));
     }
     if(index!=0&&probe.HasExited&&!prompt&&timer.Elapsed.TotalSeconds>65){prompt=true;Log("Если VPN подключён, отключите его штатной кнопкой один раз.");}
    }
    await Task.Delay(appeared?80:60);
   }
   until=DateTime.UtcNow;
  }finally{
   try{if(!probe.HasExited){probe.StandardInput.Close();if(!probe.WaitForExit(350))probe.Kill();}}catch{}
   try{c.Dispose();File.WriteAllText(Path.Combine(c.Dir,"closed"),"1");Log("STOP_OK · Собственная запись остановлена или не начата, собственного фильтра не осталось.");}
   catch{Log("СТОП · Остановка PktMon или снятие своего фильтра не подтверждены. Не запускайте повторно. Проверьте guard.local.");throw;}
  }
  try{
  if(!appeared){Log("NO_TUN · Wintun не появился. Внешний HTTPS не отправлен.");return 8;}
  await Task.Delay(2200);
  Log($"RESTORE IFabsent={gone} snapshot={Snapshot()==before} · активные IF, DNS и выбор четырёх маршрутов");
  var lines=await output.WaitAsync(TimeSpan.FromSeconds(5));
  Log($"Probe PID={probe.Id} exit={probe.ExitCode}");Log(lines);
  string journal="";
  try{var current=Journal(p);if(current.StartsWith(old,StringComparison.Ordinal))journal=current[old.Length..];}catch{}
  stage="Обработка локальной записи";
  HashSet<uint> components=new();
  if(mapping!=null)try{components=await mapping.WaitAsync(TimeSpan.FromSeconds(7));}catch{}
  int result=Evidence.Analyze(p.Id,probe.Id,lines,journal,index,c,start,until,components);
  return gone&&Snapshot()==before?result:9;
  }finally{try{c.PurgeRaw();Log("RAW_REMOVED · временные кадры удалены.");}catch{Log("RAW_CLEANUP_UNCONFIRMED · не передавайте временную запись.");}}
 }
}

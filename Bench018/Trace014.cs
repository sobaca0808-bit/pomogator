using System.Text;
using System.Text.RegularExpressions;
using System.Globalization;
internal record TraceState(uint Rc,uint Clock,uint Events,uint FileLost,uint LiveLost,string Name,string File) {
 public bool Zero=>Events==0&&FileLost==0&&LiveLost==0;
 public string Counts=>$"EventsLost={Events} LogBuffersLost={FileLost} RealTimeBuffersLost={LiveLost}";
}
internal static class Trace014{
 public const string Tcp="Microsoft-Windows-TCPIP",Afd="Microsoft-Windows-Winsock-AFD";
 public static long Q()=>Stopwatch.GetTimestamp();
 [DllImport("advapi32.dll",CharSet=CharSet.Unicode)] static extern uint ControlTraceW(ulong handle,string name,IntPtr properties,uint code);
 [DllImport("advapi32.dll",CharSet=CharSet.Unicode)] static extern uint QueryAllTracesW([In,Out] IntPtr[] entries,uint count,out uint used);
 static IntPtr Allocate(){
   var p=Marshal.AllocHGlobal(16384);Marshal.Copy(new byte[16384],0,p,16384);
   Marshal.WriteInt32(p,0,16384);Marshal.WriteInt32(p,112,8192);Marshal.WriteInt32(p,116,128);return p;
 }
 static TraceState State(IntPtr p,uint rc){
   string S(int ofs){int i=Marshal.ReadInt32(p,ofs);return i>=120&&i<16382?Marshal.PtrToStringUni(p+i,Math.Min(4096,(16384-i)/2))!.Split('\0')[0]:"";}
   return new(rc,(uint)Marshal.ReadInt32(p,40),(uint)Marshal.ReadInt32(p,88),(uint)Marshal.ReadInt32(p,96),(uint)Marshal.ReadInt32(p,100),S(116),S(112));
 }
 public static TraceState Query(string name,uint code=0){
   var p=Allocate();try{return State(p,ControlTraceW(0,name,p,code));}finally{Marshal.FreeHGlobal(p);}
 }
 public static List<TraceState> All(){
   var ps=new IntPtr[128];
   try{for(int i=0;i<ps.Length;i++)ps[i]=Allocate();
    uint rc=QueryAllTracesW(ps,(uint)ps.Length,out uint used);
    if(rc!=0||used>ps.Length)throw new IOException("QueryAllTraces");
    return ps.Take((int)used).Select(x=>State(x,0)).ToList();
   }finally{foreach(var p in ps)if(p!=IntPtr.Zero)Marshal.FreeHGlobal(p);}
 }
 public static string Native(string exe,params string[] args){
  var si=new ProcessStartInfo(Path.Combine(Environment.SystemDirectory,exe+".exe")){UseShellExecute=false,CreateNoWindow=true,RedirectStandardOutput=true,RedirectStandardError=true};
  foreach(var a in args)si.ArgumentList.Add(a);
  using var p=Process.Start(si)!;var o=p.StandardOutput.ReadToEndAsync();var e=p.StandardError.ReadToEndAsync();
  if(!p.WaitForExit(30000)){p.Kill();p.WaitForExit(3000);throw new TimeoutException(exe+" "+string.Join(" ",args.Take(2).Select(a=>a.StartsWith("SintezMery-")?"[own]":a)));}
  if(p.ExitCode!=0)throw new IOException(exe+" exit "+p.ExitCode);
  return o.Result;
 }
 public static string FilePath(string dir)=>Path.Combine(dir,"own.etl");
 public static bool Matches(TraceState s,string name,string path)=>s.Rc==0&&s.Name.Equals(name,StringComparison.OrdinalIgnoreCase)&&s.File.Equals(path,StringComparison.OrdinalIgnoreCase);
 public static void Start(string dir,string name,bool control=false){
  if(Query(name).Rc!=4201||File.Exists(FilePath(dir)))throw new IOException("session/path occupied");
  var pf=Path.Combine(dir,"providers.txt");
  File.WriteAllLines(pf,(control?new[]{Tcp}:new[]{Tcp,Afd}).Select(p=>$"\"{p}\" 0xffffffffffffffff 0x5"),Encoding.ASCII);
  // Provider GUIDs validated in 011; logman must confirm both enabled providers after creation.
  var guids=(control?new[]{"{2F07E2EE-15DB-40F1-90EF-9D7BA282188A}"}:new[]{"{2F07E2EE-15DB-40F1-90EF-9D7BA282188A}","{E53C6823-7BB8-44BB-90DC-3F86090D48A6}"}).Select(g=>g+" 0xffffffffffffffff 0x5").ToArray();
  File.WriteAllLines(pf,guids,Encoding.ASCII);
  Native("logman","create","trace",name,"-pf",pf,"-o",FilePath(dir),"-ct","perf","-nb","64","256","-bs","64","-f","bin","-ets");
  var s=Query(name);if(!Matches(s,name,FilePath(dir))||s.Clock!=1||!s.Zero)throw new IOException($"trace identity/clock/loss rc={s.Rc} name={s.Name==name} file={s.File==FilePath(dir)} clock={s.Clock} {s.Counts}");
  var info=Native("logman","query",name,"-ets");
  if(!info.Contains(Tcp,StringComparison.OrdinalIgnoreCase)||!control&&!info.Contains(Afd,StringComparison.OrdinalIgnoreCase))throw new IOException("provider ready unconfirmed");
 }
 public static bool Active(string dir,string name)=>Matches(Query(name),name,FilePath(dir))&&Query(name).Clock==1;
 public static string StopOwn(string dir,string name){
  var s=Query(name);if(!Matches(s,name,FilePath(dir)))throw new IOException("own trace identity absent or changed");
  long stopLo=Q();var after=Query(name,1);if(after.Rc!=0||Query(name).Rc!=4201)throw new IOException("own stop not confirmed");long stopHi=Q();
  return $"PRE {s.Counts}\nFINAL {after.Counts}\nSTOP_OK=True ZERO={s.Zero&&after.Zero} ETW_STOP_LO={stopLo} ETW_STOP_HI={stopHi}";
 }
 public static async Task<int> Worker(string dir,string name){
  if(Console.ReadLine()!="start")return 3;
  string result="";bool valid=false;bool capped=false;
  try{
   long startLo=Q();result=$"ETW_START_LO={startLo}";Start(dir,name);valid=true;long ready=Q();result+=$" ETW_START_HI={ready} ETW_READY_QPC={ready}";
   File.WriteAllText(Path.Combine(dir,"ready.txt"),$"{ready} {Stopwatch.Frequency}");
   var input=Task.Run(()=>Console.ReadLine());var until=Stopwatch.StartNew();
   while(!input.IsCompleted&&until.Elapsed.TotalSeconds<120){
    await Task.Delay(150);
    if(!Active(dir,name)){capped=true;break;}
    if(File.Exists(FilePath(dir))&&new FileInfo(FilePath(dir)).Length>=125L*1024*1024){capped=true;break;}
   }
   if(!input.IsCompleted||input.Result!="stop")capped=true;
  }catch(Exception e){result+="\nWORKER_ERROR="+e.GetType().Name+" "+e.Message;capped=true;}
  finally{
   try{if(Active(dir,name))result+="\n"+StopOwn(dir,name);else result+="\nSTOP_ABSENT="+(Query(name).Rc==4201);}
   catch{result+="\nSTOP_UNCONFIRMED";}
   File.WriteAllText(Path.Combine(dir,"worker-result.txt"),result+$"\nCAPPED={capped} READY={valid}\n");
  }
  return valid&&!capped&&result.Contains("STOP_OK=True ZERO=True")?0:4;
 }
 public static int Guard(string dir,string name,int pid,long started){
  using var worker=Process.GetProcessById(pid);
  if(worker.StartTime.ToUniversalTime().Ticks!=started||!string.Equals(worker.MainModule!.FileName,Environment.ProcessPath,StringComparison.OrdinalIgnoreCase)||Query(name).Rc!=4201)return 3;
  File.WriteAllText(Path.Combine(dir,"guard-ready"),"1");
  if(!worker.WaitForExit(135000)){// watchdog only its known worker
   worker.Kill();worker.WaitForExit(5000);
  }
  bool ownStopped=false;string result="";
  try{
   var s=Query(name);
   if(Matches(s,name,FilePath(dir))){result=StopOwn(dir,name);ownStopped=true;}
   else if(s.Rc!=4201)throw new IOException("unrecognized trace");
   bool crashed=!File.Exists(Path.Combine(dir,"worker-result.txt"));
   if(crashed&&File.Exists(FilePath(dir)))File.Delete(FilePath(dir));
   result+=$"\nGUARD_EXIT=True GUARD_STOPPED_OWN={ownStopped} CRASH={crashed} TRACE_ABSENT={Query(name).Rc==4201} CRASH_RAW_REMOVED={crashed&&!File.Exists(FilePath(dir))}";
   File.WriteAllText(Path.Combine(dir,"guard-result.txt"),result);return 0;
  }catch(Exception e){File.WriteAllText(Path.Combine(dir,"guard-result.txt"),"GUARD_UNKNOWN "+e.GetType().Name);return 4;}
 }
}
internal sealed class Recorder:IDisposable{
 public string Dir{get;} public string Name{get;} public Process Worker{get;} public Process Guard{get;}
 public long ReadyQpc{get;private set;}
 public Recorder(string root,string label){
  Dir=Path.Combine(root,label);Directory.CreateDirectory(Dir);Name="SintezMery-018-"+label+"-"+Guid.NewGuid().ToString("N")[..10];
  if(Trace014.Query(Name).Rc!=4201)throw new IOException("name collision");
  Worker=Launch("worker",Dir,Name);
  Guard=Launch("guard",Dir,Name,Worker.Id.ToString(),Worker.StartTime.ToUniversalTime().Ticks.ToString());
 }
 static Process Launch(params string[] args){
  var si=new ProcessStartInfo(Environment.ProcessPath!){UseShellExecute=false,CreateNoWindow=true,RedirectStandardInput=true};
  foreach(var a in args)si.ArgumentList.Add(a);
  return Process.Start(si)!;
 }
 public async Task Arm(){
  await Program.WaitAsync(()=>File.Exists(Path.Combine(Dir,"guard-ready"))&&!Guard.HasExited,"own guard",8000);
  Worker.StandardInput.WriteLine("start");Worker.StandardInput.Flush();
  await Program.WaitAsync(()=>File.Exists(Path.Combine(Dir,"ready.txt"))||Worker.HasExited,"ETW ready",70000);
  if(Worker.HasExited)throw new IOException("ETW worker terminated: "+WorkerReport.Replace("\r","").Replace("\n"," | "));
  var a=File.ReadAllText(Path.Combine(Dir,"ready.txt")).Split(' ');
  ReadyQpc=long.Parse(a[0],CultureInfo.InvariantCulture);
  if(long.Parse(a[1])!=Stopwatch.Frequency||!Active)throw new IOException("ready provenance");
 }
 public bool Active=>!Worker.HasExited&&!Guard.HasExited&&Trace014.Active(Dir,Name);
 public string WorkerReport=>File.Exists(Path.Combine(Dir,"worker-result.txt"))?File.ReadAllText(Path.Combine(Dir,"worker-result.txt")):"WORKER_RESULT_MISSING";
 public string GuardReport=>File.Exists(Path.Combine(Dir,"guard-result.txt"))?File.ReadAllText(Path.Combine(Dir,"guard-result.txt")):"GUARD_RESULT_MISSING";
 public async Task<bool> Stop(){
  if(!Worker.HasExited){Worker.StandardInput.WriteLine("stop");Worker.StandardInput.Flush();}
  await Worker.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(15));await Guard.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(15));
  return Worker.ExitCode==0&&Guard.ExitCode==0&&Trace014.Query(Name).Rc==4201&&WorkerReport.Contains("STOP_OK=True ZERO=True")&&WorkerReport.Contains("CAPPED=False");
 }
 public async Task<bool> Crash(){
  if(!Active)throw new IOException("crash gate");
  Worker.Kill();await Worker.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(8));await Guard.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(15));
  return Guard.ExitCode==0&&Trace014.Query(Name).Rc==4201&&GuardReport.Contains("GUARD_STOPPED_OWN=True CRASH=True TRACE_ABSENT=True CRASH_RAW_REMOVED=True")&&GuardReport.Contains("STOP_OK=True ZERO=True");
 }
 public void RemoveRaw(){if(Trace014.Query(Name).Rc!=4201)throw new IOException("raw retained, session active");if(File.Exists(Trace014.FilePath(Dir)))File.Delete(Trace014.FilePath(Dir));}
 public void Dispose(){
  try{if(!Worker.HasExited){Worker.StandardInput.WriteLine("stop");Worker.StandardInput.Flush();if(!Worker.WaitForExit(15000)){Worker.Kill();Worker.WaitForExit(5000);}}if(!Guard.HasExited)Guard.WaitForExit(15000);if(Trace014.Query(Name).Rc==4201)RemoveRaw();}catch{}
  Worker.Dispose();Guard.Dispose();
 }
}

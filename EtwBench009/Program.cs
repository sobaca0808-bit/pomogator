using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Globalization;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Diagnostics.Tracing;
record Flow(string Label,int Pid,int PeerPid,int LocalPort,int RemotePort,long Handle,long Start,long Connected,long ReadBegin,long ReadEnd,long End,int Bytes,int Error);
record Controls(long Frequency,int PeerPid,long Begin,long End,List<Flow> Flows,List<string> PeerMarkers);
record Row(string Provider,int Id,string Name,string Task,string Opcode,int Pid,long Qpc,Dictionary<string,string> Fields,string[] Schema,bool Undecoded);
class Program {
 static long Q()=>Stopwatch.GetTimestamp();
 static Task<int> Main(string[] a)=>a[0] switch {"server"=>Server(),"run"=>Run(a[1]),"decode"=>Task.FromResult(Decode(a[1],a[2],a[3],a[4])),_=>Task.FromResult(2)};
 static async Task<int> Server(){
  using var listen=new Socket(AddressFamily.InterNetwork,SocketType.Stream,ProtocolType.Tcp);
  listen.Bind(new IPEndPoint(IPAddress.Loopback,0));listen.Listen(4);
  Console.WriteLine($"READY {((IPEndPoint)listen.LocalEndPoint!).Port} pid={Environment.ProcessId} qpc={Q()}");
  for(int n=0;n<2;n++){
   using var s=await listen.AcceptAsync().WaitAsync(TimeSpan.FromSeconds(8));
   s.ReceiveTimeout=4000;
   var b=new byte[1]; if(s.Receive(b)!=1)return 3;
   var ep=(IPEndPoint)s.RemoteEndPoint!;
   Console.WriteLine($"PEER_ACCEPT port={ep.Port} case={(char)b[0]} qpc={Q()}");
   await Task.Delay(180);
   if(b[0]=='S'){
    long before=Q();int sent=s.Send(new byte[]{0x43});long after=Q();
    Console.WriteLine($"PEER_SEND port={ep.Port} len={sent} qpc_begin={before} qpc_end={after}");
    await Task.Delay(100);s.Shutdown(SocketShutdown.Both);
   }else if(b[0]=='R'){
    s.LingerState=new LingerOption(true,0);
    long before=Q();s.Close();long after=Q();
    Console.WriteLine($"PEER_ABORT port={ep.Port} linger=0 qpc_begin={before} qpc_end={after}");
   }else return 4;
  }
  return 0;
 }
 static async Task<int> Run(string path){
  long begin=Q();
  using var server=Process.Start(new ProcessStartInfo(Environment.ProcessPath!,"server"){UseShellExecute=false,RedirectStandardOutput=true,RedirectStandardError=true,CreateNoWindow=true})!;
  var ready=await server.StandardOutput.ReadLineAsync().WaitAsync(TimeSpan.FromSeconds(10))??throw new IOException();
  if(!ready.StartsWith("READY "))throw new IOException("peer");
  int rp=int.Parse(ready.Split(' ')[1]);var markers=new List<string>{ready};
  var output=server.StandardOutput.ReadToEndAsync();
  List<Flow> flows=new();
  foreach(var label in new[]{"success","peer_reset"}){
   long start=Q();using var s=new Socket(AddressFamily.InterNetwork,SocketType.Stream,ProtocolType.Tcp){ReceiveTimeout=4000,SendTimeout=4000,NoDelay=true};
   s.Bind(new IPEndPoint(IPAddress.Loopback,0));int lp=((IPEndPoint)s.LocalEndPoint!).Port;long h=s.Handle.ToInt64();
   s.Connect(IPAddress.Loopback,rp);long conn=Q();
   if(s.Send(new byte[]{(byte)(label=="success"?'S':'R')})!=1)throw new IOException("control send");
   var buf=new byte[1];int bytes=0,err=0;long readBegin=Q(),readEnd;
   try{bytes=s.Receive(buf);readEnd=Q();if(label=="success"&&(bytes!=1||buf[0]!=0x43))throw new IOException("bad fixture");}
   catch(SocketException e){readEnd=Q();err=e.NativeErrorCode;}
   // Keep the successful endpoint alive briefly so the peer's orderly FIN is distinct from measured read.
   await Task.Delay(180);
   s.Close();long end=Q();
   flows.Add(new(label,Environment.ProcessId,server.Id,lp,rp,h,start,conn,readBegin,readEnd,end,bytes,err));
   Console.WriteLine($"CONTROL {label} client_pid={Environment.ProcessId} peer_pid={server.Id} 127.0.0.1:{lp}->127.0.0.1:{rp} handle={h} connect_qpc={conn} read_begin={readBegin} read_end={readEnd} bytes={bytes} socket_error={err}");
   await Task.Delay(250);
  }
  await server.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(10));
  markers.AddRange((await output).Split(new[]{'\r','\n'},StringSplitOptions.RemoveEmptyEntries));
  foreach(var l in markers)Console.WriteLine(l);
  long endAll=Q();File.WriteAllText(path,JsonSerializer.Serialize(new Controls(Stopwatch.Frequency,server.Id,begin,endAll,flows,markers),new JsonSerializerOptions{WriteIndented=true}));
  Console.WriteLine($"QPC_FREQ={Stopwatch.Frequency} PEER_EXIT={server.ExitCode}");
  return flows[0].Bytes==1&&flows[0].Error==0&&flows[1].Error==10054&&server.ExitCode==0?0:5;
 }

 static bool Interesting(string n)=>Regex.IsMatch(n,@"(?i)addr|port|(^|_)pid|process|endpoint|socket|tcb|connection|connid|flow|status|error|reason|length|size|bytes|state|flags|seq|ack|direction|layer|filter|activity|(^|_)id$|result|operation|protocol|counter|count|length|receive|send|family|code");
 static string SafeValue(TraceEvent e,int i,string name){
  try{
   object? v=e.PayloadValue(i);
   if(v==null)return "null";
   if(v is byte[] b){
    // Decode only the structured endpoint field, never packet/user payload.
    if(Regex.IsMatch(name,"(?i)addr|endpoint")&&b.Length>=8&&b[0]==2&&b[1]==0){
     int port=(b[2]<<8)|b[3];var ip=new IPAddress(b.AsSpan(4,4));return $"{ip}:{port}";
    }
    if(Regex.IsMatch(name,"(?i)addr|endpoint")&&b.Length==4)return new IPAddress(b).ToString();
    return $"<binary:{b.Length}>";
   }
   if(v is Array ar)return $"<array:{ar.Length}>";
   string s=Convert.ToString(v,CultureInfo.InvariantCulture)??"";
   if(s.Length>200)return "<long>";
   // Only numeric/address/identifier/status fields from the controlled flow. Never export app paths or data.
   if(Regex.IsMatch(name,@"(?i)path|name|image|command|payload|buffer|data(?!length|size)|data$")&&!Regex.IsMatch(name,"(?i)length|size|bytes"))return "<redacted>";
   return s.Replace("\r"," ").Replace("\n"," ");
  }catch{return "<decode-error>";}
 }
 static bool HasPort(Row e,int p){
  string n=p.ToString(CultureInfo.InvariantCulture);
  foreach(var kv in e.Fields){
   if(!Regex.IsMatch(kv.Key,"(?i)addr|port|endpoint"))continue;
   if(kv.Value==n&&Regex.IsMatch(kv.Key,"(?i)port"))return true;
   if(Regex.IsMatch(kv.Value,@"(?<!\d):"+n+@"(?!\d)"))return true;
  }
  return false;
 }
 static bool Tuple(Row r,Flow f)=>HasPort(r,f.LocalPort)&&HasPort(r,f.RemotePort);
 static bool PidMatch(Row r,Flow f)=>r.Pid==f.Pid||r.Pid==f.PeerPid||r.Fields.Any(kv=>Regex.IsMatch(kv.Key,@"(?i)(^pid$|process.?id|owningpid)")&&(kv.Value==f.Pid.ToString()||kv.Value==f.PeerPid.ToString()));
 static bool IdField(string name)=>Regex.IsMatch(name,@"(?i)tcb|endpoint|socket|connid|connectionid|flowid|connection$|conn$");
 static string[] IDs(Row r)=>r.Fields.Where(kv=>IdField(kv.Key)&&Regex.IsMatch(kv.Value,@"^(0x[0-9a-fA-F]+|[0-9]{3,})$")&&kv.Value!="0").Select(kv=>kv.Key.ToLowerInvariant()+"="+kv.Value).ToArray();
 static int Decode(string etl,string controlPath,string providersPath,string dest){
  var c=JsonSerializer.Deserialize<Controls>(File.ReadAllText(controlPath))!;
  var wanted=File.ReadAllLines(providersPath).Select(l=>l.Split('|')).Where(x=>x.Length==2).ToDictionary(x=>Guid.Parse(x[1]),x=>x[0]);
  var rows=new List<Row>();var uniq=new HashSet<string>();
  using var source=new ETWTraceEventSource(etl);
  void Capture(TraceEvent e,bool und){
    if(!wanted.TryGetValue(e.ProviderGuid,out var prov))return;
    if(rows.Count>=300000)throw new IOException("ETW event cap reached; incomplete");
    // All rows retain header/schema; export values only for controlled windows later.
    var names=e.PayloadNames??Array.Empty<string>();var vals=new Dictionary<string,string>();
    for(int i=0;i<names.Length;i++)if(Interesting(names[i]))vals[names[i]]=SafeValue(e,i,names[i]);
    var row=new Row(prov,(int)e.ID,e.EventName,e.TaskName,e.OpcodeName,e.ProcessID,e.TimeStampQPC,vals,names,und);
    // Dynamic/Unhandled callbacks may both occur. Avoid counting repeated decoding of identical event.
    var key=$"{row.Provider}|{row.Id}|{row.Pid}|{row.Qpc}|{row.Undecoded}|{string.Join(";",row.Fields.Select(x=>x.Key+"="+x.Value))}";
    if(uniq.Add(key))rows.Add(row);
  }
  source.Dynamic.All+=e=>Capture(e,false);
  source.UnhandledEvents+=e=>Capture(e,true);
  bool ok=source.Process();
  var report=new List<string>();
  void L(string s){report.Add(s);Console.WriteLine(s);}
  L($"DECODE_COMPLETE={ok} ETL_FINAL_EVENTS_LOST={source.EventsLost} ROWS={rows.Count} QPC_FREQ={c.Frequency}");
  foreach(var provider in wanted.Values){
   var pr=rows.Where(r=>r.Provider==provider).ToList();
   L($"PROVIDER {provider} events={pr.Count} unhandled={pr.Count(x=>x.Undecoded)} in_control_window={pr.Count(x=>x.Qpc>=c.Begin&&x.Qpc<=c.End)}");
   foreach(var g in pr.GroupBy(x=>new{x.Id,x.Name,x.Task,x.Opcode,x.Undecoded}).OrderBy(x=>x.Key.Id).Take(100)){
    L($"SCHEMA {provider} id={g.Key.Id} name={g.Key.Name} task={g.Key.Task} opcode={g.Key.Opcode} count={g.Count()} unhandled={g.Key.Undecoded} fields={string.Join(",",g.First().Schema)}");
   }
  }
  foreach(var f in c.Flows){
   L($"FLOW {f.Label} pid={f.Pid} peer={f.PeerPid} local={f.LocalPort} remote={f.RemotePort} QPC=[{f.Start},{f.End}] read_end={f.ReadEnd}");
   var window=rows.Where(r=>r.Qpc>=f.Start-c.Frequency/100&&r.Qpc<=f.End+c.Frequency/20).ToList();
   var seeds=window.Where(r=>Tuple(r,f)).ToList();
   var linkedIds=seeds.SelectMany(IDs).ToHashSet();
   foreach(var r in window.OrderBy(x=>x.Qpc)){
    bool tuple=Tuple(r,f);bool linked=IDs(r).Any(linkedIds.Contains);bool pid=PidMatch(r,f);
    if(!tuple&&!linked&&!pid)continue;
    var fields=string.Join(" | ",r.Fields.Select(x=>x.Key+"="+x.Value));
    double rel=(r.Qpc-f.ReadEnd)*1000.0/c.Frequency;
    L($"EVENT {f.Label} {r.Provider} id={r.Id} {r.Name} task={r.Task} opcode={r.Opcode} pid={r.Pid} qpc={r.Qpc} relative_read_ms={rel:F4} relation={(tuple?"TUPLE":linked?"ID_FROM_TUPLE":"PID_WINDOW_ONLY")} unhandled={r.Undecoded} | {fields}");
   }
   foreach(var provider in wanted.Values){
    var w=window.Where(x=>x.Provider==provider).ToList();
    L($"FLOW_SUMMARY {f.Label} {provider} in_window={w.Count} tuple={w.Count(x=>Tuple(x,f))} id_linked={w.Count(x=>!Tuple(x,f)&&IDs(x).Any(linkedIds.Contains))} pid_window={w.Count(x=>PidMatch(x,f))}");
   }
  }
  File.WriteAllLines(dest,report);
  return ok?0:5;
 }
}
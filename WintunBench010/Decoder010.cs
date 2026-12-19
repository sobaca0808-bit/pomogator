using Microsoft.Diagnostics.Tracing;
using System.Globalization;
using System.Text.Json;
using System.Text.RegularExpressions;
record Row010(string Provider,int Id,string Name,int Pid,long Qpc,Dictionary<string,string> Fields,bool Undecoded);
static class Decoder010{
 static bool Interesting(string n)=>Regex.IsMatch(n,@"(?i)addr|port|(^|_)pid|process|endpoint|socket|tcb|connection|connid|flow|status|error|reason|length|size|bytes|state|flags|seq|ack|direction|layer|filter|activity|(^|_)id$|result|operation|protocol|counter|count|length|receive|send|family|code|rcv|snd|enter|exit|delivery|request|seqno|thflags|num|segment");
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

 static string F(Row010 r,string key)=>r.Fields.TryGetValue(key,out var v)?v:"";
 static long N(Row010 r,string key)=>long.TryParse(F(r,key),out long n)?n:long.MinValue;
 static bool Is(Row010 r,string p,int id)=>r.Provider==p&&r.Id==id;
 const string TCP="Microsoft-Windows-TCPIP",AFD="Microsoft-Windows-Winsock-AFD";
 static bool Tuple(Row010 r,string a,string b)=>F(r,"LocalAddress")==a&&F(r,"RemoteAddress")==b||F(r,"LocalSockAddr")==a&&F(r,"RemoteSockAddr")==b;
 static string StatusHex(Row010 r,string field)=>N(r,field)==long.MinValue?"UNKNOWN":"0x"+unchecked((uint)N(r,field)).ToString("X8");
 public static int Run(string etl,string controlsPath,string peersPath,string providersPath,string dest){
  var c=JsonSerializer.Deserialize<Controls>(File.ReadAllText(controlsPath))!;
  var peers=JsonSerializer.Deserialize<List<Peer.PeerMark>>(File.ReadAllText(peersPath))!;
  var wanted=File.ReadAllLines(providersPath).Select(l=>l.Split('|')).Where(x=>x.Length==2).ToDictionary(x=>Guid.Parse(x[1]),x=>x[0]);
  var rows=new List<Row010>();
  using var src=new ETWTraceEventSource(etl);
  void Capture(TraceEvent e,bool und){
    if(!wanted.TryGetValue(e.ProviderGuid,out var prov))return;if(rows.Count>=500000)throw new IOException("event cap; incomplete");
    var names=e.PayloadNames??Array.Empty<string>();var vals=new Dictionary<string,string>();
    for(int i=0;i<names.Length;i++)if(Interesting(names[i]))vals[names[i]]=SafeValue(e,i,names[i]);
    rows.Add(new(prov,(int)e.ID,e.EventName,e.ProcessID,e.TimeStampQPC,vals,und));
  }
  src.Dynamic.All+=e=>Capture(e,false);src.UnhandledEvents+=e=>Capture(e,true);
  bool ok=src.Process();var report=new List<string>();
  void L(string s){report.Add(s);Console.WriteLine(s);}
  L($"DECODE_COMPLETE={ok} ETL_FINAL_EVENTS_LOST={src.EventsLost} ROWS={rows.Count} QPC_FREQ={c.Frequency}");
  foreach(var provider in wanted.Values)L($"PROVIDER {provider} events={rows.Count(x=>x.Provider==provider)} unhandled={rows.Count(x=>x.Provider==provider&&x.Undecoded)}");
  bool successProof=false,resetProof=false;
  foreach(var f in c.Flows){
   string local=$"{f.Source}:{f.LocalPort}",remote=$"{f.Remote}:{f.RemotePort}";
   var w=rows.Where(r=>r.Qpc>=f.Start-c.Frequency/100&&r.Qpc<=f.End+c.Frequency/10).ToArray();
   var tcbs=w.Where(x=>Is(x,TCP,1033)&&Tuple(x,local,remote)&&N(x,"ProcessId")==f.Pid&&N(x,"Status")==0).Select(x=>F(x,"Tcb")).Where(x=>x!="").Distinct().ToArray();
   var binds=w.Where(x=>Is(x,AFD,1030)&&x.Pid==f.Pid&&F(x,"Address")==local&&N(x,"Status")==0).Select(x=>F(x,"Endpoint")).Distinct().ToArray();
   var eps=binds.Where(ep=>w.Any(x=>Is(x,AFD,1018)&&x.Pid==f.Pid&&F(x,"Address")==remote&&F(x,"Endpoint")==ep&&N(x,"Status")==0)).ToArray();
   var peer=peers.SingleOrDefault(p=>p.Label==f.Label);
   string tcb=tcbs.Length==1?tcbs[0]:"",endpoint=eps.Length==1?eps[0]:"";
   bool linked=tcb!=""&&endpoint!=""&&f.OwnerVerified&&f.RouteAtRead;
   L($"MATCH {f.Label} INTERNAL {local}->{remote} PID={f.Pid} session={f.Session} IF={f.If} TCB={tcb} AFD_ENDPOINT={endpoint} TCB_count={tcbs.Length} Endpoint_count={eps.Length} OWNER={f.OwnerVerified} ROUTE={f.RouteAtRead} LINKED={linked}");
   L($"APP {f.Label} read_begin={f.ReadBegin} read_end={f.ReadEnd} bytes={f.Bytes} error={f.Error} response={f.ResponseMatch}");
   if(peer!=null)L($"PEER {f.Label} {peer.Local}->{peer.Remote} peer_pid={peer.Pid} action={peer.Action} QPC=[{peer.ActionBegin},{peer.ActionEnd}] (SEPARATE relay tuple)");
   var related=w.Where(r=>(tcb!=""&&r.Provider==TCP&&F(r,"Tcb")==tcb)||(endpoint!=""&&r.Provider==AFD&&F(r,"Endpoint")==endpoint)||r.Provider==TCP&&Tuple(r,local,remote)).OrderBy(r=>r.Qpc).ToArray();
   void Emit(Row010 r,string tag){
    L($"EVENT {f.Label} {tag} {r.Provider} id={r.Id} {r.Name} header_pid={r.Pid} qpc={r.Qpc} relative_read_ms={(r.Qpc-f.ReadEnd)*1000.0/c.Frequency:F4} | {string.Join(" | ",r.Fields.Select(x=>x.Key+"="+x.Value))}");
   }
   foreach(var r in related.Where(r=>r.Provider==TCP&&new[]{1002,1031,1033,1038,1039,1040,1051,1074,1156,1157,1158,1171,1176,1184,1214,1330,1479,1601,1602,1603}.Contains(r.Id)||r.Provider==AFD&&new[]{1000,1001,1002,1004,1017,1018,1030,1032,3003,3006}.Contains(r.Id)))Emit(r,"INTERNAL");
   if(peer!=null){
    foreach(var r in rows.Where(r=>r.Provider==TCP&&Tuple(r,peer.Local,peer.Remote)&&r.Qpc>=peer.ActionBegin-c.Frequency/20&&r.Qpc<=peer.ActionEnd+c.Frequency/10&&new[]{1039,1040,1479,1214,1038}.Contains(r.Id)))Emit(r,"RELAY_NOT_INTERNAL");
   }
   var beforeRead=related.Where(r=>r.Qpc>=f.ReadBegin&&r.Qpc<=f.ReadEnd).ToArray();
   var afterPeer=peer==null?Array.Empty<Row010>():beforeRead.Where(r=>r.Qpc>=peer.ActionBegin).ToArray();
   var deliver=afterPeer.Where(r=>r.Provider==TCP&&r.Id is 1157 or 1158&&N(r,"Length")>0&&N(r,"RequestStatus")==0).ToArray();
   var data=afterPeer.Where(r=>r.Provider==TCP&&(r.Id==1602&&N(r,"NumBytes")>0||r.Id==1074&&N(r,"NumBytes")>0)).ToArray();
   var readOk=afterPeer.Where(r=>Is(r,AFD,1004)&&N(r,"BufferLength")>0&&N(r,"Status")==0).ToArray();
   var rst=beforeRead.Where(r=>Is(r,TCP,1184)&&Tuple(r,local,remote)).ToArray();
   var abort=beforeRead.Where(r=>Is(r,AFD,1032)).ToArray();
   var readReset=beforeRead.Where(r=>Is(r,AFD,1004)&&StatusHex(r,"Status")=="0xC000020D").ToArray();
   var fin=beforeRead.Where(r=>Is(r,TCP,1176)||Is(r,TCP,1601)&&N(r,"ThFlags")>=0&&(N(r,"ThFlags")&1)!=0).ToArray();
   var peerRST=peer==null?Array.Empty<Row010>():rows.Where(r=>Is(r,TCP,1479)&&Tuple(r,peer.Local,peer.Remote)&&r.Qpc>=peer.ActionBegin-c.Frequency/100&&r.Qpc<=peer.ActionEnd+c.Frequency/20).ToArray();
   // An exact TCB/AFD identity and positive completion in both layers is required.
   if(f.Label=="success")successProof=linked&&f.ResponseMatch&&f.Bytes==1&&peer?.Action=="SEND"&&deliver.Length>0&&data.Length>0&&readOk.Length>0;
   if(f.Label=="peer_reset")resetProof=linked&&f.Error==10054&&peer?.Action=="LINGER0_CLOSE"&&peerRST.Length>0&&rst.Length>0&&abort.Length>0&&readReset.Length>0&&rst.Min(x=>x.Qpc)<=readReset.Max(x=>x.Qpc);
   L($"PROOF {f.Label} linked={linked} TCP_DATA={data.Length} TCP_DELIVERY={deliver.Length} AFD_READ_OK={readOk.Length} RELAY_RST_SEND={peerRST.Length} INTERNAL_RST_RECEIVED={rst.Length} AFD_ABORT={abort.Length} AFD_READ_RESET={readReset.Length} INTERNAL_FIN={fin.Length}");
   if(rst.Length>0)L($"RST_BEFORE_APP_ERROR {f.Label} delta_ms={(f.ReadEnd-rst.Min(x=>x.Qpc))*1000.0/c.Frequency:F4}");
  }
  L($"FINAL SUCCESS_PROOF={successProof} RESET_PROOF={resetProof} CONTROL_COUNT={c.Flows.Count} PEER_COUNT={peers.Count}");
  File.WriteAllLines(dest,report);
  return ok&&src.EventsLost==0&&successProof&&resetProof&&c.Flows.Count==2&&peers.Count==2?0:6;
 }
}

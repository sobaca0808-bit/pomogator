using AckReadOffline;
using static Observer;
internal static class Evidence007 {
 static int Number(string s,string pattern)=>int.TryParse(Regex.Match(s,pattern,RegexOptions.Multiline).Groups[1].Value,out int n)&&n is >0 and <65536?n:0;
 internal static bool Reliable(TcpEvidence e,Session? loss)=>e.complete&&!e.limited&&!e.overflow&&e.bad==0&&e.frames>0&&loss is {Events:0,FileLost:0,LiveLost:0};
 static string Status(string s){
  var h=Number(s,@"HTTP (\d{3})\b");
  if(h>0)return $"HTTP {h}, TLS пройден";
  foreach(var code in new[]{"10054","10013","10060","10061","RemoteCertificateNameMismatch","RemoteCertificateChainErrors","AuthenticationException","SecureConnectionError","TimeoutException"})
    if(s.Contains(code))return code;
  return "не определено";
 }
 public static bool Analyze(int pid,int ext,Owned? ownerRow,TunRoute route,string lines,string journal,Capture c,DateTime start,DateTime end,HashSet<uint> components){
  int index=route.Index;string source=route.Source.ToString();
  int stock=ownerRow?.Port??0,other=Number(lines,@"^CONNECTING (\d+) ");
  var current=journal.Split('\n').Where(l=>l.Contains("Поток 1.1.1.1:443 · порт ")).ToArray();
  int logged=current.Length==1?Number(current[0],@"порт (\d+) "):0;
  if(stock==0&&logged!=0)Log($"BUILTIN journal port={logged}; PID-сопоставление таблицей TCP не подтверждено.");
  if(stock!=0&&stock==logged){
   var tls=journal.Split('\n').Where(l=>l.Contains("HTTPS напрямую через Wintun, закреплённая цель")).ToArray();
   if(tls.Length==0)tls=journal.Split('\n').Where(l=>l.Contains("HTTPS через Wintun без системного прокси")).ToArray();
   Log("BUILTIN "+(tls.Length==1?Status(tls[0]):"неоднозначно")+" · TCP="+Flag(current[0],"TCP установлен")+" · ReadData="+Flag(current[0],"получены байты сокетом Windows")+" · код потока="+Status(current[0]));
  }else Log("BUILTIN UNKNOWN · нет однозначной новой записи с тем же портом.");
  Log("Встроенные Connect, Read, ошибка и завершение · точное время неизвестно. Время журнала не используется.");
  Log("ETW перед остановкой · "+(c.loss?.Summary??"не измерено"));
  // Packet confirmation independent of the live owner sampler, including a missed owner.
  TcpEvidence? builtin=null;
  if(logged!=0){
   builtin=new TcpEvidence(false,new Spec("007",start,logged,index,Inner:source,Until:end));builtin.FileRead(c.P);
   if(Reliable(builtin,c.loss)){
    var inside=builtin.samples.Select((x,i)=>(x,m:builtin.meta[i])).Where(t=>components.Contains(t.m.comp)).Select(t=>t.x).OrderBy(x=>x.Time).ToArray();
    var syns=inside.Where(x=>!x.Back&&(x.Flags&18)==2).Select(x=>x.Seq).Distinct().ToArray();
    var first=inside.FirstOrDefault(x=>!x.Back&&(x.Flags&18)==2);
    var last=first==null?null:inside.FirstOrDefault(x=>x.Time>first.Time&&(x.Flags&5)!=0);
    if(syns.Length==1&&first!=null&&last!=null)
     Log(FormattableString.Invariant($"BUILTIN_PACKET_BOUNDARY port={logged} source={source} SYN={first.Time:O} FIN_OR_RST={last.Time:O} span_ms={(last.Time-first.Time).TotalMilliseconds:F4}"));
    else Log($"BUILTIN_PACKET_BOUNDARY port={logged} UNKNOWN");
   }else Log($"BUILTIN_PACKET_BOUNDARY port={logged} UNKNOWN capture_incomplete");
  }else Log("BUILTIN_PACKET_BOUNDARY UNKNOWN no_journal_port");
  if(index==0||other==0||other==stock||stock!=logged){Log("Нет однозначной пары.");return false;}
  bool ok=true;
  var events=new List<(DateTime ch,DateTime sh)>();
  foreach(var (port,owner) in new[]{(stock,pid),(other,ext)}){
   if(port==0){Log($"PID={owner} порт не установлен, результат неизвестен");ok=false;continue;}
   Log($"TUPLE PID={owner} {source}:{port} -> 1.1.1.1:443 IF={index}");
   var e=port==stock&&builtin!=null?builtin:new TcpEvidence(false,new Spec("007",start,port,index,Inner:source,Until:end));if(e!=builtin)e.FileRead(c.P);
   if(!Reliable(e,c.loss)){Log($"INCOMPLETE · прочитано {e.total}; EOF={e.complete}; bad={e.bad}; frames={e.frames}; потери ETW не исключены. ACK/RST/Drop неизвестны.");ok=false;continue;}
   Log(e.Describe());
   var rows=e.samples.Select((x,i)=>(x,m:e.meta[i])).OrderBy(t=>t.x.Time).ToArray();
   bool ifMatch=rows.Any(t=>components.Contains(t.m.comp));
   Log(ifMatch?"WINTUN_COMPONENT verified":"WINTUN_COMPONENT UNKNOWN · интерфейс проверен по маршруту и уникальному адресу; прямого сопоставления компонента PktMon нет.");
   if(!ifMatch)ok=false;
   var syn=rows.Where(t=>!t.x.Back&&(t.x.Flags&2)!=0).Select(t=>t.x.Seq).Distinct().ToArray();
   if(syn.Length!=1){Log("Нет уникального SYN");ok=false;continue;}
   var ch=rows.FirstOrDefault(t=>!t.x.Back&&t.x.Kind=="CH").x;
   var sh=rows.FirstOrDefault(t=>t.x.Back&&t.x.Kind=="SH").x;
   if(ch!=null&&sh!=null&&sh.Time>ch.Time)events.Add((ch.Time,sh.Time));
   var seen=new Dictionary<(bool,uint,uint,uint,int),ulong>();
   bool Repeated(bool back,uint comp,uint edge,uint seq,int len,ulong group){var k=(back,comp,edge,seq,len);bool repeat=seen.TryGetValue(k,out ulong old)&&old!=0&&group!=0&&old!=group;seen[k]=group;return repeat;}int count=0;
   var buf=new StringBuilder();
   foreach(var (x,m) in rows){
    if(++count>1500){buf.AppendLine("Ограничен вывод событий. Сводка рассчитана по всей прочитанной записи.");ok=false;break;}
    uint finish=unchecked(x.Seq+(uint)x.Len);
    string repeat="",cover="";
    if(x.Len>0){
     if(!x.Back){if(Repeated(x.Back,m.comp,m.edgeId,x.Seq,x.Len,m.packet))repeat=" повтор исходящего диапазона (возможная ретрансляция)";}
     else{
     if(Repeated(x.Back,m.comp,m.edgeId,x.Seq,x.Len,m.packet))repeat=" повтор диапазона в точке (возможная ретрансляция)";
     var ack=rows.FirstOrDefault(t=>t.x.Time>x.Time&&!t.x.Back&&(t.x.Flags&22)==16&&unchecked((int)(t.x.Ack-finish))>=0).x;
     cover=ack==null?" ACK не наблюдался":$" покрытие={ack.Ack}@{ack.Time:HH:mm:ss.fffffff}";
     }
    }
    buf.AppendLine($"{x.Time:HH:mm:ss.fffffff} {(x.Back?"IN":"OUT")} C={m.comp} edge={m.edgeId} group={m.packet} flags={x.Flags:X2} {x.Kind} SEQ=[{x.Seq},{finish}) len={x.Len} ack={x.Ack}{cover}{repeat}"+(m.drop?$" DROP={m.why}":"")+((x.Flags&1)!=0?" FIN":"")+((x.Flags&4)!=0?" RST":"")+((x.Flags&2)!=0?" SYN":""));
   }
   Log(buf.ToString());
   Log("Входящие и исходящие повторы на разных точках захвата не равны ретрансляции. Отсутствие DropReason не исключает сброс. Нулевые идентификаторы могут означать отсутствие метаданных.");
  }
  if(events.Count==2)Log("TLS_PAIR overlap_ms="+(events.Min(t=>t.sh)-events.Max(t=>t.ch)).TotalMilliseconds.ToString("F4",System.Globalization.CultureInfo.InvariantCulture));
  else Log("TLS_PAIR UNKNOWN · нет обеих пар CH/SH. Отсутствие метки не доказывает потерю.");
  return ok;
 }
 static string Flag(string s,string name)=>s.Contains(name+" True")?"да":s.Contains(name+" False")?"нет":"неизвестно";
}

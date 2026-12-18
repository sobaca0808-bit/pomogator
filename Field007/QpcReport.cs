using static Observer;
using System.Globalization;
internal static class QpcReport {
 record Stamp(Guid Session,int Pid,long Qpc,long Freq,int Port);
 static Stamp Parse(string line){
  string F(string key)=>Regex.Match(line,$@"\b{key}=([^\s]+)").Groups[1].Value;
  return new(Guid.ParseExact(F("session"),"N"),int.Parse(F("pid"),CultureInfo.InvariantCulture),long.Parse(F("qpc"),CultureInfo.InvariantCulture),long.Parse(F("freq"),CultureInfo.InvariantCulture),int.TryParse(F("port"),out var p)?p:0);
 }
 public static void Compare(int gui,int probe,TunRoute route,string lines,string journal){
  string[] closes=journal.Split('\n').Where(x=>x.Contains("TUN_ROLLBACK_PIPE_CLOSE_BEGIN ")).ToArray();
  string[] reads=lines.Split('\n').Where(x=>x.StartsWith("PROBE_READ_ERROR ")).ToArray();
  Log($"QPC_MARKS close={closes.Length} read={reads.Length}");
  try{
   if(closes.Length!=1){Log("QPC_COMPARE UNKNOWN reason=CLOSE_MARK_MISSING_OR_AMBIGUOUS");return;}
   string close=closes[0][closes[0].IndexOf("TUN_ROLLBACK_PIPE_CLOSE_BEGIN",StringComparison.Ordinal)..].Trim();
   var a=Parse(close);
   if(a.Session!=route.Id||a.Pid!=gui||a.Freq!=Stopwatch.Frequency||a.Qpc<=0||!close.Contains("close_returned=True"))throw new IOException();
   Log(close);
   if(reads.Length!=1){Log("QPC_COMPARE UNKNOWN reason=READ_EXCEPTION_MISSING_OR_AMBIGUOUS");return;}
   var b=Parse(reads[0]);
   int port=int.Parse(Regex.Match(lines,@"^CONNECTING (\d+) ",RegexOptions.Multiline).Groups[1].Value);
   if(b.Session!=a.Session||b.Pid!=probe||b.Freq!=a.Freq||b.Qpc<=0||b.Port!=port)throw new IOException();
   long delta=a.Qpc-b.Qpc;
   long guard=Math.Max(1L,(long)Math.Ceiling(a.Freq/1000.0));
   string order=Math.Abs(delta)<=guard?"UNKNOWN":delta>0?"READ_ERROR_BEFORE_PIPE_CLOSE":"PIPE_CLOSE_BEFORE_READ_ERROR";
   Log(FormattableString.Invariant($"QPC_COMPARE session={a.Session:N} delta_ticks={delta} freq={a.Freq} guard_ticks={guard} delta_ms={delta*1000.0/a.Freq:F6} order={order}"));
  }catch{Log("QPC_COMPARE UNKNOWN reason=PROVENANCE_OR_FORMAT");}
 }
}

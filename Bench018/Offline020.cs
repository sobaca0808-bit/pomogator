using System.Security.Cryptography;
using System.Text.Json;

internal static class Offline020 {
 static void Require(bool ok,string message){if(!ok)throw new InvalidDataException(message);}
 static string Digest(string f){using var stream=File.OpenRead(f);return Convert.ToHexString(SHA256.HashData(stream)).ToLowerInvariant();}
 static T Parse<T>(JsonElement e) where T:class =>e.Deserialize<T>(Core018.Json)??throw new InvalidDataException("missing "+typeof(T).Name);
 public static int Run(string old14,string old16,string old19,string output){
  // All tests execute the same Core018.Analyze used by live Decoder018.Run.
  int legacy=Offline018.Run(old14,old16,output);if(legacy!=0)return legacy;
  var hashes=new Dictionary<string,string>{
   ["PROBE-007.txt"]="947c75d752e89f6a0e67e83fa407552af2866b24cba208dc916d75019ba14a43",
   ["SESSION.json"]="4ebda5b4fe09b715cd7e372cc44d0334a04d675239a0ebc3e7991f238b1c99a1",
   ["AFD.jsonl"]="8f1228fb31ec5a91ae4e30175ce970f230b1eaa74b366449a59f4dae1a1377d2",
   ["TCP.jsonl"]="d63f287b217d345d10b687f291afeea1cc3876c497b6e3194b9a9bd76c4cf072"};
  foreach(var x in hashes){Require(Digest(Path.Combine(old19,x.Key))==x.Value,"archive019 SHA mismatch "+x.Key);Console.WriteLine("ARCHIVE019_INPUT_SHA256 "+x.Key+" "+x.Value);}
  using var probe=JsonDocument.Parse(File.ReadAllText(Path.Combine(old19,"PROBE-007.txt")));
  using var session=JsonDocument.Parse(File.ReadAllText(Path.Combine(old19,"SESSION.json")));
  var ps=probe.RootElement;var ss=session.RootElement;
  var p=Parse<Probe018>(ps.GetProperty("probe"));var s=Parse<Session018>(ss.GetProperty("session"));
  string common=ps.GetProperty("common").GetRawText();
  Require(ss.GetProperty("common").GetRawText()==common&&p.SessionId==s.Id,"archive019 common/session mismatch");
  Require(s.Id=="7a88b2bcc5a741b2ad09430ea9b7d9f3"&&s.Frequency==10000000&&s.FullBounds&&s.Complete,"archive019 session integrity");
  Require(p.Local==new Ep018("A1",50283,4)&&p.Remote==new Ep018("A2",443,4)&&p.ReadLocal==p.Local&&p.ReadBytes==1265&&p.ReadQpc==null&&p.SendCount==1&&p.AttemptCount==1,"archive019 probe identity");
  List<Event018> Rows(string filename,string provider,int expected){
   using var en=File.ReadLines(Path.Combine(old19,filename)).GetEnumerator();
   Require(en.MoveNext(),"archive019 missing header "+filename);
   using(var hd=JsonDocument.Parse(en.Current)){
    var h=hd.RootElement;Require(h.GetProperty("kind").GetString()=="SESSION_HEADER"&&h.GetProperty("common").GetRawText()==common,"archive019 header mismatch "+filename);
   }
   var rows=new List<Event018>(expected);
   while(en.MoveNext()){
    using var jd=JsonDocument.Parse(en.Current);var root=jd.RootElement;
    Require(root.GetProperty("kind").GetString()=="EVENT"&&root.GetProperty("session").GetString()==s.Id,"archive019 row session "+filename);
    var x=Parse<Event018>(root.GetProperty("event_data"));
    Require(x.Session==s.Id&&x.Provider==provider&&x.Qpc.HasValue&&x.QpcRel.HasValue&&x.Qpc-s.ReadyQpc==x.QpcRel&&x.Qpc>=s.ReadyQpc&&x.Qpc<=s.EtwStopUpper,"archive019 row identity/time "+filename);
    rows.Add(x);
   }
   Require(rows.Count==expected,"archive019 row count "+filename);return rows;
  }
  var a=Rows("AFD.jsonl",Decoder018.AFD,ss.GetProperty("afd_count").GetInt32());
  var t=Rows("TCP.jsonl",Decoder018.TCP,ss.GetProperty("tcp_count").GetInt32());
  Require(a.Count==23402&&t.Count==263317&&a.Concat(t).Min(x=>x.Qpc)==s.FirstEventQpc&&a.Concat(t).Max(x=>x.Qpc)==s.LastEventQpc,"archive019 count or bounds");
  // Ignore the old derived UNKNOWN result; rerun the production correlation over every archived row.
  var r=Core018.Analyze(s,p,a,t);
  string dest=Path.Combine(output,"archive019");Core018.Write(dest,s,p,a,t,r);
  Console.WriteLine("ARCHIVE019_RESULT "+Core018.J(r));
  Require(r.Passed&&r.Endpoint=="E279"&&r.Tcb=="T37"&&r.AfdAppRead=="PROVED"&&r.AfdBytes==1265&&r.AppBytes==1265&&r.AppReadQpc==null&&r.CreateQpc==1511815886&&r.CreateDoneQpc==1511816179&&r.ConnectQpc==1512338315&&r.AfdReadQpc==1514660362&&r.CloseEntryQpc==1515068217,"archive019 socket chain failed");
  Require(r.TcpProcessing=="PROVED"&&r.TcpIndication=="PROVED"&&r.TcpDelivery=="UNKNOWN"&&r.TcpDeliveryReason=="TCP_REQUEST_LINK_UNPROVED","archive019 delivery distinction failed");
  using var ev=JsonDocument.Parse(Core018.J(r.TcpEvidence));
  bool Evidence(string kind,string name,string q)=>ev.RootElement.EnumerateArray().Any(x=>x.GetProperty("kind").GetString()==kind&&x.GetProperty("name").GetString()==name&&x.GetProperty("qpc").GetString()==q&&x.GetProperty("tcb").GetString()=="T37"&&x.GetProperty("num_bytes").GetString()=="1265");
  Require(Evidence("RECEIVE_PROCESSING","TcpProcessFastRxBatch","1514649206")&&Evidence("RECEIVE_PROCESSING","TcpDataTransferReceive","1514649360")&&Evidence("DELIVERY_INDICATION","TcpDeliveryIndicated","1514649333"),"archive019 exact evidence missing");
  Require(!ev.RootElement.EnumerateArray().Any(x=>x.GetProperty("kind").GetString()=="DELIVERY_REQUEST_SATISFIED"),"archive019 false request completion");
  foreach(var name in hashes.Keys)Require(Digest(Path.Combine(old19,name))==hashes[name],"archive019 input was changed "+name);
  Console.WriteLine("PASS archive019 E279 T37 A1:50283 -> A2:443 AFD_APP_READ=1265 TCP_PROCESSING=PROVED TCP_INDICATION=PROVED TCP_DELIVERY=UNKNOWN APP_READ_QPC=UNKNOWN");
  File.WriteAllText(Path.Combine(output,"SM020-offline-result.txt"),"SYNTHETIC_33_PASS=True\nARCHIVES_014_016_019_PASS=True\nNETWORK_CONTROL_EXECUTED=False\n"+Core018.J(r)+"\n");
  return 0;
 }
}

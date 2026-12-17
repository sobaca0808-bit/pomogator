using AckReadOffline;
using Pomogator.Vpn;
using System.Diagnostics.Tracing;
if(Environment.GetEnvironmentVariable("GITHUB_ACTIONS")!="true")return;
Fixtures.Test();
Console.WriteLine(File.ReadAllText("offline-tests.txt"));
var id=Guid.NewGuid().ToString("N");
var path=Path.Combine(Path.GetTempPath(),id+".etl");
using var src=new EventSource("ObserverBench"+id);
Capture.Run("logman",5000,"start",id,"-p","{"+src.Guid+"}","-o",path,"-ets","-bs","64","-nb","64","128");
try{
    for(int i=0;i<50&&!src.IsEnabled();i++)await Task.Delay(50);
    if(!src.IsEnabled())throw new Exception("Test provider disabled");
    for(int i=0;i<60000;i++){src.Write("Tick",new {N=i});if(i%500==0)await Task.Delay(5);}
    var foreign=Session.All().Single(x=>x.Name==id);
    var watch=Capture.Begin("198.51.100.10",443);
    using var cancel=new CancellationTokenSource();
    try{using(watch){cancel.Cancel();cancel.Token.ThrowIfCancellationRequested();}}
    catch(OperationCanceledException)when(cancel.IsCancellationRequested){}
    if(!watch.pDone||!watch.fDone||watch.Own(watch.P)!=null||!Session.All().Any(x=>x.Name==id&&x.Path==foreign.Path))throw new Exception("Cancel failed");
    Console.WriteLine("PASS cancellation: own PktMon stopped, filter removed, independent sentinel still active");
}finally{Capture.Run("logman",5000,"stop",id,"-ets");}
var reader=new AckReadOffline.TcpEvidence(false,new Spec(id,DateTime.UtcNow,1,1));
reader.FileRead(path);
Console.WriteLine(reader.Describe());
if(!reader.complete||reader.total<=44807||reader.bad>0)throw new Exception("Long ETL incomplete");
await NativeTunTests.Run(args[0]);


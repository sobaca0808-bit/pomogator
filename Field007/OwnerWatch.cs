using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Diagnostics;
internal record Owned(IPAddress Source,int Port,int State,long Qpc,DateTime Utc);
internal sealed class OwnerWatch:IDisposable {
 [DllImport("iphlpapi.dll")] static extern uint GetExtendedTcpTable(IntPtr buffer,ref int length,bool sort,int family,int type,uint reserved);
 readonly int pid;
 readonly CancellationTokenSource stop=new();
 readonly Thread thread;
 readonly object sync=new();
 readonly Dictionary<(string,int),Owned> hits=new();
 public volatile bool Faulted;
 public OwnerWatch(int pid){
  this.pid=pid;
  thread=new Thread(Watch){IsBackground=true,Name="SM007 owner table"};
  thread.Start();
 }
 void Watch(){
  var buf=Marshal.AllocHGlobal(1048576);
  try{
   while(!stop.IsCancellationRequested){
    int len=1048576;
    if(GetExtendedTcpTable(buf,ref len,false,2,5,0)!=0){Faulted=true;return;}
    long q=Stopwatch.GetTimestamp();
    int n=Marshal.ReadInt32(buf);
    if(n<0||n>(1048576-4)/24){Faulted=true;return;}
    for(int i=0;i<n;i++){
     int j=4+24*i,state=Marshal.ReadInt32(buf,j);
     if(state!=3&&state!=5)continue;
     if(Marshal.ReadInt32(buf,j+20)!=pid||Marshal.ReadInt32(buf,j+12)!=0x01010101||
        (ushort)IPAddress.NetworkToHostOrder(Marshal.ReadInt16(buf,j+16))!=443)continue;
     int port=(ushort)IPAddress.NetworkToHostOrder(Marshal.ReadInt16(buf,j+8));
     if(port==0)continue;
     var source=new IPAddress(BitConverter.GetBytes(Marshal.ReadInt32(buf,j+4)));
     lock(sync){
      if(hits.Count>=128&&!hits.ContainsKey((source.ToString(),port))){Faulted=true;return;}
      hits[(source.ToString(),port)]=new(source,port,state,q,DateTime.UtcNow);
     }
    }
    // A pre-armed sampler, not a notification. Explicitly bounded; a short flow can still be missed.
    Thread.Sleep(1);
   }
  }catch{Faulted=true;}finally{Marshal.FreeHGlobal(buf);}
 }
 public Owned[] Candidates(IPAddress source,long earliest) {
  lock(sync)return hits.Values.Where(h=>h.Source.Equals(source)&&h.Qpc>=earliest&&Stopwatch.GetElapsedTime(h.Qpc).TotalMilliseconds<=500).ToArray();
 }
 public void Dispose(){stop.Cancel();if(!thread.Join(3000))throw new IOException("owner sampler did not stop");stop.Dispose();}
}

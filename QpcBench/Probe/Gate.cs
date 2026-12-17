using System.Net.Sockets;
using System.Diagnostics;

// Let the real HttpClient/SslStream prepare its own fresh ClientHello.
// Never reuse messages. No network I/O until the bound socket passes the route gate.
sealed class Gate(Socket socket,Guid session,bool stall,Action connect):Stream{
 NetworkStream? net;
 int first=0,read=0,reported=0;
 readonly long frequency=Stopwatch.Frequency;
 readonly (long Qpc,DateTime Utc) anchor=(Stopwatch.GetTimestamp(),DateTime.UtcNow);
 int localPort;
 public override bool CanRead=>true;
 public override bool CanWrite=>true;
 public override bool CanSeek=>false;
 public override long Length=>throw new NotSupportedException();
 public override long Position{get=>throw new NotSupportedException();set=>throw new NotSupportedException();}
 public override long Seek(long x,SeekOrigin o)=>throw new NotSupportedException();
 public override void SetLength(long x)=>throw new NotSupportedException();
 public override void Flush(){}
 protected override void Dispose(bool disposing){if(disposing){net?.Dispose();socket.Dispose();}base.Dispose(disposing);}
 public override void Write(byte[] b,int off,int n)=>WriteAsync(b.AsMemory(off,n)).AsTask().GetAwaiter().GetResult();
 public override int Read(byte[] b,int off,int n)=>ReadAsync(b.AsMemory(off,n)).AsTask().GetAwaiter().GetResult();
 public override Task WriteAsync(byte[] b,int o,int n,CancellationToken t)=>WriteAsync(b.AsMemory(o,n),t).AsTask();
 public override Task<int> ReadAsync(byte[] b,int o,int n,CancellationToken t)=>ReadAsync(b.AsMemory(o,n),t).AsTask();
 public override ValueTask WriteAsync(ReadOnlyMemory<byte> data,CancellationToken t=default){
   t.ThrowIfCancellationRequested();
   if(Interlocked.Exchange(ref first,1)==0){
     var ready=DateTime.UtcNow;
     if(data.Length<9||data.Span[0]!=22||data.Span[1]!=3||data.Span[5]!=1)throw new IOException();
     Console.WriteLine($"HELLO {ready:O} bytes={data.Length}");
     connect();
     localPort=((System.Net.IPEndPoint)socket.LocalEndPoint!).Port;
     if(stall)socket.ReceiveTimeout=2500; // CI fixture only: real Winsock read timeout.
     t.ThrowIfCancellationRequested();
     var send=DateTime.UtcNow;
     int n=socket.Send(data.Span,SocketFlags.None);
     var sent=DateTime.UtcNow;
     Console.WriteLine($"SEND {send:O} done={sent:O} bytes={n}");
     if(n!=data.Length)throw new IOException();
     net=new NetworkStream(socket,false);
     return ValueTask.CompletedTask;
   }
   return net!.WriteAsync(data,t);
 }
 int ReadStalled(Memory<byte> b)=>socket.Receive(b.Span,SocketFlags.None);
 public override async ValueTask<int> ReadAsync(Memory<byte> b,CancellationToken t=default){
   try{
    int n=stall?ReadStalled(b):await net!.ReadAsync(b,t);
    var at=DateTime.UtcNow;
    if(b.Length>0&&Interlocked.Exchange(ref read,1)==0)Console.WriteLine($"READ {socket.LocalEndPoint} {at:O} bytes={n}");
    return n;
    }catch(Exception e){
    long qpc=Stopwatch.GetTimestamp(); // first statement at read exception boundary
    if(Interlocked.Exchange(ref reported,1)==0){
      var utc=anchor.Utc.AddSeconds((qpc-anchor.Qpc)/(double)frequency);
      var code=e.GetBaseException() is SocketException se?se.NativeErrorCode:0;
      Console.WriteLine(FormattableString.Invariant($"PROBE_READ_ERROR session={session:N} pid={Environment.ProcessId} port={localPort} qpc={qpc} freq={frequency} utc_est={utc:O} type={e.GetType().Name} socket_code={code}"));
    }
    throw;
   }
 }
}

using System.Text;
using System.Text.Json;
record TunIdentity(Guid Id,int Index,string Source);
record Flow(string Label,int Pid,string Session,int If,string Source,int LocalPort,string Remote,int RemotePort,long Handle,long Start,long Connected,long ReadBegin,long ReadEnd,long End,int Bytes,int Error,bool OwnerVerified,bool RouteAtRead,bool ResponseMatch,long Created,long BindBegin,long BindEnd,long ConnectBegin,long Closed,int BindRequestedPort);
record Controls(long Frequency,int PeerPid,long Begin,long End,List<Flow> Flows);
static class Probe010 {
 [DllImport("iphlpapi.dll")] static extern uint GetBestInterface(uint dst,out uint idx);
 [DllImport("iphlpapi.dll")] static extern uint GetExtendedTcpTable(IntPtr buffer,ref int length,bool sort,int family,int type,uint reserved);
 static readonly IPAddress Target=IPAddress.Parse(Peer.Target);
 static long Q()=>Stopwatch.GetTimestamp();
 public static TunIdentity? Current(){
  var a=NetworkInterface.GetAllNetworkInterfaces().Where(n=>n.Name.StartsWith("PmtVpn-",StringComparison.Ordinal)&&n.OperationalStatus==OperationalStatus.Up&&n.Supports(NetworkInterfaceComponent.IPv4)).ToArray();
  if(a.Length!=1)return null;var props=a[0].GetIPProperties();int index=props.GetIPv4Properties()?.Index??0;
  if(index<=0||GetBestInterface(BitConverter.ToUInt32(Target.GetAddressBytes()),out uint route)!=0||route!=index)return null;
  var src=props.UnicastAddresses.Where(u=>u.Address.AddressFamily==AddressFamily.InterNetwork&&!IPAddress.IsLoopback(u.Address)&&!u.Address.Equals(IPAddress.Any)).Select(u=>u.Address).Distinct().ToArray();
  if(src.Length!=1||NetworkInterface.GetAllNetworkInterfaces().Count(n=>n.GetIPProperties().UnicastAddresses.Any(u=>u.Address.Equals(src[0])))!=1)return null;
  return new TunIdentity(Guid.Parse(a[0].Id),index,src[0].ToString());
 }
 static void Verify(TunIdentity expected){if(Current()!=expected)throw new IOException("TUN_ROUTE_CHANGED");}
 static bool Owner(IPAddress src,int port){
  var buf=Marshal.AllocHGlobal(1048576);
  try{
   int len=1048576;if(GetExtendedTcpTable(buf,ref len,false,2,5,0)!=0)return false;int n=Marshal.ReadInt32(buf);if(n<0||n>(1048576-4)/24)return false;
   int count=0;for(int i=0;i<n;i++){int j=4+24*i;
    if(Marshal.ReadInt32(buf,j)==5&&Marshal.ReadInt32(buf,j+20)==Environment.ProcessId&&
       Marshal.ReadInt32(buf,j+4)==BitConverter.ToInt32(src.GetAddressBytes())&&Marshal.ReadInt32(buf,j+12)==BitConverter.ToInt32(Target.GetAddressBytes())&&
       (ushort)IPAddress.NetworkToHostOrder(Marshal.ReadInt16(buf,j+8))==port&&(ushort)IPAddress.NetworkToHostOrder(Marshal.ReadInt16(buf,j+16))==Peer.TargetPort)count++;
   }return count==1;
  }finally{Marshal.FreeHGlobal(buf);}
 }
 public static async Task<int> Run(string[] args){
  var expected=new TunIdentity(Guid.ParseExact(args[1],"N"),int.Parse(args[2]),args[3]);
  string file=args[4];int peerPid=int.Parse(args[5]);var flows=new List<Flow>();long startAll=Q();
  try{
   foreach(var label in new[]{"success"}){
    Verify(expected);var source=IPAddress.Parse(expected.Source);long start=Q();
    using var sock=new Socket(AddressFamily.InterNetwork,SocketType.Stream,ProtocolType.Tcp){ReceiveTimeout=2600,SendTimeout=2600,NoDelay=true};
    long created=Q();long h=sock.Handle.ToInt64();
    sock.SetSocketOption(SocketOptionLevel.IP,(SocketOptionName)31,IPAddress.HostToNetworkOrder(expected.Index));
    int reported=(int)sock.GetSocketOption(SocketOptionLevel.IP,(SocketOptionName)31)!;
    int networkOrder=IPAddress.HostToNetworkOrder(expected.Index);
    Console.WriteLine($"INTERFACE_OPTION {label} wanted={expected.Index} network_order={networkOrder} readback={reported}");
    if(reported!=expected.Index&&reported!=networkOrder)throw new IOException("interface option mismatch");
    long bindBegin=Q();sock.Bind(new IPEndPoint(source,0));long bindEnd=Q();int lp=((IPEndPoint)sock.LocalEndPoint!).Port;
    if(lp<=0||!sock.LocalEndPoint!.Equals(new IPEndPoint(source,lp)))throw new IOException("auto bind not confirmed");
    long connectBegin=Q();
    using(var ct=new CancellationTokenSource(2500))await sock.ConnectAsync(new IPEndPoint(Target,Peer.TargetPort),ct.Token);
    long connected=Q();Verify(expected);
    if(!sock.LocalEndPoint!.Equals(new IPEndPoint(source,lp))||!sock.RemoteEndPoint!.Equals(new IPEndPoint(Target,Peer.TargetPort))||!Owner(source,lp))throw new IOException("socket tuple/owner not confirmed");
    Console.WriteLine($"INTERNAL {label} session={expected.Id:N} IF={expected.Index} pid={Environment.ProcessId} {source}:{lp}->{Target}:{Peer.TargetPort} established_owner=True QPC={connected}");
    var token=Encoding.ASCII.GetBytes("SM010-S!");
    if(sock.Send(token)!=token.Length)throw new IOException("control send");
    byte[] b=new byte[1];long readBegin=Q(),readEnd;int bytes=0,error=0;bool matches=false;
    try{bytes=sock.Receive(b);readEnd=Q();matches=bytes==1&&b[0]==0x43;}
    catch(SocketException e){readEnd=Q();error=e.NativeErrorCode;}
    bool routeAtRead=Current()==expected;
    long end=Q();sock.Close();long closed=Q();
    flows.Add(new(label,Environment.ProcessId,expected.Id.ToString("N"),expected.Index,expected.Source,lp,Target.ToString(),Peer.TargetPort,h,start,connected,readBegin,readEnd,end,bytes,error,true,routeAtRead,matches,created,bindBegin,bindEnd,connectBegin,closed,0));
    Console.WriteLine($"AUTO_BIND handle={h} requested_port=0 actual_port={lp} create_begin={start} created={created} bind_begin={bindBegin} bind_end={bindEnd} connect_begin={connectBegin} connect_end={connected} close_begin={end} closed={closed}");
    Console.WriteLine($"READ_CONTROL {label} port={lp} qpc_begin={readBegin} qpc_end={readEnd} freq={Stopwatch.Frequency} bytes={bytes} socket_error={error} response_matches={matches} route_at_read={routeAtRead}");
    File.WriteAllText(file,JsonSerializer.Serialize(new Controls(Stopwatch.Frequency,peerPid,startAll,Q(),flows),new JsonSerializerOptions{WriteIndented=true}));
    if(!routeAtRead)throw new IOException("Wintun gone at read");
    if(label=="success"&&!matches)throw new IOException("first control failed; stop");
    await Task.Delay(250);
   }
   return 0; // One successful control, no repeat.
  }catch(Exception e){Console.WriteLine("PROBE_INCOMPLETE "+e.GetType().Name+" "+e.Message);return 3;}
  finally{File.WriteAllText(file,JsonSerializer.Serialize(new Controls(Stopwatch.Frequency,peerPid,startAll,Q(),flows),new JsonSerializerOptions{WriteIndented=true}));}
 }
}

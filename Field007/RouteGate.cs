using System.Net;
using System.Net.Sockets;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.Buffers.Binary;
internal record TunRoute(Guid Id,int Index,IPAddress Source);
internal static class RouteGate{
 [DllImport("iphlpapi.dll")] static extern uint GetBestInterface(uint dst,out uint idx);
 public static readonly IPAddress Target=IPAddress.Parse("1.1.1.1");
 public static int Route(uint addr=0x01010101)=>GetBestInterface(addr,out uint i)==0?(int)i:0;
 public static NetworkInterface? Tun()=>NetworkInterface.GetAllNetworkInterfaces().SingleOrDefault(n=>n.Name.StartsWith("PmtVpn-",StringComparison.Ordinal));
 public static TunRoute? Current(){
  var n=Tun();
  if(n==null||n.OperationalStatus!=OperationalStatus.Up||!n.Supports(NetworkInterfaceComponent.IPv4))return null;
  var props=n.GetIPProperties();
  int index=props.GetIPv4Properties()?.Index??0;
  if(index==0||Route()!=index)return null;
  var addresses=props.UnicastAddresses.Where(u=>u.Address.AddressFamily==AddressFamily.InterNetwork &&
     !IPAddress.IsLoopback(u.Address) && !u.Address.Equals(IPAddress.Any) && !u.Address.Equals(IPAddress.Broadcast)).Select(u=>u.Address).Distinct().ToArray();
  if(addresses.Length!=1)return null;
  var source=addresses[0];
  if(NetworkInterface.GetAllNetworkInterfaces().Count(a=>a.GetIPProperties().UnicastAddresses.Any(u=>u.Address.Equals(source)))!=1)return null;
  return new TunRoute(Guid.Parse(n.Id),index,source);
 }
 public static void Verify(TunRoute expected){
  if(Current()!=expected)throw new IOException("TUN route no longer confirmed");
 }
}

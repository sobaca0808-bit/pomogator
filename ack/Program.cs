using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.IO;
namespace Pomogator.Vpn;
class Endpoint {internal static string Address="",Tunnel="";}
partial class TcpEvidence{
    internal record Sample(DateTime? Time,uint Component,ulong Group,uint Edge,bool Back,uint Seq,uint Ack,byte Flags,int Length,uint Reason,uint Location);
    List<Sample> samples=new();
    public string Report(int port)=>"";
}
class Program{
    static int Main(){
        var x=new Capture(Guid.NewGuid().ToString("N"));Directory.CreateDirectory(x.Dir);
        using var sock=new Socket(AddressFamily.InterNetwork,SocketType.Dgram,ProtocolType.Udp);
        sock.Connect("1.1.1.1",443);
        var nic=NetworkInterface.GetAllNetworkInterfaces().First(n=>n.GetIPProperties().UnicastAddresses.Any(u=>u.Address.Equals(((IPEndPoint)sock.LocalEndPoint!).Address)));
        try{
            x.StartP(51003);x.StartN(nic.Id,false,false);
            var c=Capture.Counts();
            Console.WriteLine("OK "+c[..Math.Min(c.Length,1200)]);
        }catch(Exception e){Console.WriteLine("FAIL "+x.stage+" "+e.GetType().Name+" "+e.StackTrace);foreach(var s in Session.All().Where(t=>t.Name.ToLower().Contains("pkt")||t.Name.ToLower().Contains("net")||t.Path.Contains(x.Dir)))Console.WriteLine("TRACE "+s.Name+" "+Path.GetFileName(s.Path));return 1;}
        finally{x.Stop();Console.WriteLine($"STOP {x.pDone} {x.nDone} {x.fDone}");}
        return 0;
    }
}

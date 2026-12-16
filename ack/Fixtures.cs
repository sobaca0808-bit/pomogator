using System.Buffers.Binary;
namespace Pomogator.Vpn;
internal static class Fixtures
{
    internal static void Run()
    {
        const string host="1.1.1.1";
        const int port=59116;
        Endpoint.Address="192.0.2.3";
        static void Check(bool ok,string name){if(!ok)throw new Exception(name);}
        byte[] Frame(bool back,string prefix,uint ack=1116){
            byte[] link=Convert.FromHexString(prefix);
            byte[] b=new byte[link.Length+40]; link.CopyTo(b,0);
            Span<byte> p=b.AsSpan(link.Length);
            p[0]=69;p[9]=6;
            BinaryPrimitives.WriteUInt16BigEndian(p[2..],(ushort)(back?156:40));
            BinaryPrimitives.WriteUInt32BigEndian(p[12..],back?0x01010101u:0xc0000203u);
            BinaryPrimitives.WriteUInt32BigEndian(p[16..],back?0xc0000203u:0x01010101u);
            BinaryPrimitives.WriteUInt16BigEndian(p[20..],(ushort)(back?443:port));
            BinaryPrimitives.WriteUInt16BigEndian(p[22..],(ushort)(back?port:443));
            BinaryPrimitives.WriteUInt32BigEndian(p[24..],1000);
            BinaryPrimitives.WriteUInt32BigEndian(p[28..],ack);
            p[32]=80;p[33]=16;
            return b;
        }
        const string mac="000000000000000000000000", pppoe=mac+"886411000001009e0021";
        foreach(string prefix in new[]{"","0021","ff030021","21",mac+"0800",mac+"810000010800",pppoe,mac+"88a8000181000001886411000001009e0021"}){
            var v=new TcpEvidence();
            v.Accept(Frame(true,prefix),host,443,port,1,0,0);
            v.Accept(Frame(false,"",1115),host,443,port,1,0,0);
            v.Report(port);Check(v.ResponseSeen && !v.AckSeen,"partial ack");
            v.Accept(Frame(false,""),host,443,port,1,0,0);
            v.Report(port);Check(v.AckSeen && v.Incoming==1 && v.Outgoing==2,"format "+prefix);
            if(prefix==pppoe || prefix==mac+"0800"){var independent=new TcpEvidence();var ts=DateTime.UtcNow;independent.Ndis(Frame(true,prefix),port,2,ts);independent.Ndis(Frame(false,prefix),port,2,ts.AddMilliseconds(1));independent.Report(port);Check(independent.AckSeen,"ndis data then ack");}
        }
        var x=new TcpEvidence();
        x.Accept(Frame(true,pppoe)[..54],host,443,port,1,0,0);
        x.Accept(Frame(true,""),host,443,port+1,1,0,0);
        x.Accept(Frame(true,""),host,444,port,1,0,0);
        var wrong=Frame(true,"");wrong[19]++;
        x.Accept(wrong,host,443,port,1,0,0);
        x.Accept(Frame(false,""),host,443,port,1,0,0);
        var report=x.Report(port);
        Check(!x.ResponseSeen && !x.AckSeen && report.Contains("обрезан TCP") && report.Contains("другой порт ПК") &&
            report.Contains("другой локальный адрес") && report.Contains("другой порт цели"),"mismatch");
        var onlyOut=new TcpEvidence();
        for(int i=0;i<72;i++){
            onlyOut.Accept(Frame(false,mac+"0800"),host,443,port,1,0,0);
            onlyOut.Accept(Frame(false,pppoe),host,443,port,2,0,0);
        }
        onlyOut.Report(port);
        Check(onlyOut.Outgoing==144 && onlyOut.Incoming==0 && !onlyOut.ResponseSeen && !onlyOut.AckSeen,"outgoing only");
        Endpoint.Address=Endpoint.Tunnel;
    }
}

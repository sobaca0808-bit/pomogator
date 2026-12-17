using System.IO;
using System.Buffers.Binary;
namespace AckReadOffline;
static class Fixtures
{
    public static void Test(){
        const string output="offline-tests.txt";
        File.WriteAllText(output,"Offline only, no live capture\n");
        static void Check(bool success,string label){
            File.AppendAllText(output,(success?"PASS ":"FAIL ")+label+"\n");
            if(!success)throw new Exception();
        }
        var s=new Spec("unit",DateTime.UtcNow,57111,14);
        static void Feed(TcpEvidence v,int count,Row dummy,Row? data=null,Row? confirm=null){
            int n=0;
            v.Read(()=>++n>count?null:n==count-1&&data!=null?data:n==count&&confirm!=null?confirm:dummy);
        }
        foreach(bool ndis in new[]{false,true}){
            string src=ndis?TcpEvidence.NC:TcpEvidence.PM;
            Row Pack(bool inbound,uint ack=0,byte flags=16){
                byte[] f=Convert.FromHexString("000000000000000000000000886411000001002A0021"+new string('0',80));
                var p=f.AsSpan(22);
                p[0]=69;p[9]=6;p[3]=inbound?(byte)56:(byte)40;
                if(inbound)f[19]=58;
                BinaryPrimitives.WriteUInt32BigEndian(p[12..],inbound?0x01010101u:0xc0000201u);
                BinaryPrimitives.WriteUInt32BigEndian(p[16..],inbound?0xc0000201u:0x01010101u);
                BinaryPrimitives.WriteUInt16BigEndian(p[20..],(ushort)(inbound?443:s.Port));
                BinaryPrimitives.WriteUInt16BigEndian(p[22..],(ushort)(inbound?s.Port:443));
                BinaryPrimitives.WriteUInt32BigEndian(p[24..],100u);
                BinaryPrimitives.WriteUInt32BigEndian(p[28..],ack);p[32]=80;p[33]=flags;
                return new(src,s.Start.AddMilliseconds(inbound?1:2),()=>"<Event><Data Name='MiniportIfIndex'>14</Data><Data Name='"+(ndis?"Fragment":"Payload")+"'>"+Convert.ToHexString(f)+"</Data></Event>");
            }
            var other=new Row("other",s.Start,()=>"");
            foreach(int n in new[]{19999,20000,20001,60001}){
                var x=new TcpEvidence(ndis,s);
                Feed(x,n,other,Pack(true),Pack(false,116));string line=x.Describe();
                Check(x.complete&&x.bad==0&&x.total==n&&x.ack?.Ack==116&&x.seg?.Len==16&&!line.Contains("192.0.2.1"),src+" count="+n+" PPPoE data and ACK");
            }
            var rst=new TcpEvidence(ndis,s);
            Feed(rst,3,other,Pack(true),Pack(false,116,20));
            Check(rst.Describe().Contains("RST виден") && rst.ack==null,src+" reset ACK rejected");
            var no=new TcpEvidence(ndis,s);
            Feed(no,2,other,Pack(true),Pack(false,116));
            Check(no.Describe().Contains("RST не наблюдался"),src+" no RST observed");
            var bad=new TcpEvidence(ndis,s);
            Feed(bad,3,other,new(src,s.Start,()=>"<invalid"),new(src,s.Start,()=>"<E><Data Name='"+(ndis?"Fragment":"Payload")+"'>ZZ</Data></E>"));
            var desc=bad.Describe();
            Check(bad.bad==2&&desc.Contains("разбор XML")&&desc.Contains("HEX")&&bad.ack==null,src+" malformed XML and HEX");
            var part=new TcpEvidence(ndis,s);
            Feed(part,3,other,Pack(true),Pack(false,115));part.Describe();
            Check(part.seg!=null&&part.ack==null,src+" reject partial ACK");
            var e=new TcpEvidence(ndis,s);
            e.Read(()=>throw new InvalidDataException());Check(!e.complete&&e.Describe().Contains("чтение события ETL"),src+" injected ETL failure");
        }
        var limit=new TcpEvidence(false,s);
        var dummy=new Row("other",s.Start,()=>"");
        Feed(limit,1000001,dummy);
        Check(limit.Describe().Contains("чтение неполное")&&!limit.Describe().Contains("RST не наблюдался")&&limit.limited&&!limit.complete&&limit.bad==0,"explicit limit without corruption error");
        var missing=new TcpEvidence(true,s);
        missing.FileRead(Path.Combine(Environment.CurrentDirectory,"nonexistent.etl"));
        Check(!missing.complete&&missing.Describe().Contains("проверка файла"),"missing local file");
        Check(missing.Describe().Contains("Файл отсутствует"),"precise file absence");
        var temp=Path.Combine(Environment.CurrentDirectory,"invalid-fixture.etl");
        File.WriteAllBytes(temp,new byte[256]);
        var invalid=new TcpEvidence(false,s);
        invalid.FileRead(temp);
        File.AppendAllText(output,invalid.Describe());
        Check(invalid.bad>0&&!invalid.complete,"unreadable ETL rejected");
    }
}

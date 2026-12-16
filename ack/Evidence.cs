using System.Buffers.Binary;
using System.Diagnostics.Eventing.Reader;
using System.IO;
using System.Net;
using System.Xml.Linq;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
namespace Pomogator.Vpn;
class Endpoint {internal static string Address="",Tunnel="";}
internal sealed partial class TcpEvidence{
    internal record Sample(DateTime? Time,uint Component,ulong Group,uint Edge,bool Back,uint Seq,uint Ack,byte Flags,int Length,uint Reason,uint Location);
    readonly List<Sample> samples=new();
    public IEnumerable<uint> Components=>samples.Select(s=>s.Component).Distinct();
    public uint firstSeq,end,cover;
    public DateTime? firstTime,ackTime;
    public int frames;
    bool isNdis;
    public string Report(int port){
        var ordered=samples.OrderBy(x=>x.Time).ToArray();
        var result=new StringBuilder();
        var seg=ordered.FirstOrDefault(x=>x.Back && x.Length>0 && (x.Flags&6)==0);
        ResponseSeen=seg!=null;
        result.AppendLine($"Кадры источника {frames} · совпадения вход {Incoming}, выход {Outgoing} · с повторами по точкам");
        if(seg!=null){
            firstSeq=seg.Seq; firstTime=seg.Time; end=unchecked(seg.Seq+(uint)seg.Length);
            var a=ordered.SkipWhile(s=>s!=seg).FirstOrDefault(s=>!s.Back && (s.Flags&22)==16 && unchecked((int)(s.Ack-end))>=0);
            result.AppendLine($"Вход UTC {seg.Time:HH:mm:ss.fffffff} · SEQ [{seg.Seq},{end}) · LEN {seg.Length}");
            if(a!=null){
                AckSeen=true;cover=a.Ack;ackTime=a.Time;
                result.AppendLine($"Выход UTC {a.Time:HH:mm:ss.fffffff} · ACK {cover} · покрытие да");
            }else result.AppendLine("Нет подтверждающего ACK в записи");
        }else result.AppendLine("Входящие данные не найдены, ACK не оценён");
        foreach(var c in ordered.GroupBy(s=>(s.Component,s.Edge)).Take(32))
            result.AppendLine($"C{c.Key.Component}/{c.Key.Edge} · вход {c.Count(x=>x.Back)} · выход {c.Count(x=>!x.Back)} · отметки Drop {c.Count(x=>x.Reason!=0 || x.Location!=0)}");
        return (isNdis?result:result.AppendLine(Diagnostic())).ToString();
    }
    // Separate parser for Ethernet NDIS fragments; never use the PktMon decoder on these bytes.
    internal void Ndis(byte[] b,int port,uint id,DateTime time){
        int pos=14;
        int word(int i)=>b[i]*256+b[i+1];
        uint dword(int i)=>((uint)word(i)<<16)|(uint)word(i+2);
        if(b.Length<34)return;
        int kind=word(12);
        while(kind is 0x8100 or 0x88a8 && pos+4<=b.Length){kind=word(pos+2);pos+=4;}
        if(kind==0x8864){
            if(pos+8>b.Length||b[pos]!=17||b[pos+1]!=0||word(pos+6)!=33)return;
            pos+=8;
        }else if(kind!=2048)return;
        if(pos+20>b.Length||b[pos]>>4!=4||b[pos+9]!=6||(word(pos+6)&16383)!=0)return;
        int ip=4*(b[pos]&15),tcp=pos+ip;
        if(ip<20||b.Length<tcp+20)return;
        uint local=BinaryPrimitives.ReadUInt32BigEndian(IPAddress.Parse(Endpoint.Address).GetAddressBytes());
        const uint peer=0x01010101;
        bool back=dword(pos+12)==peer && dword(pos+16)==local && word(tcp)==443 && word(tcp+2)==port;
        if(!back && !(dword(pos+12)==local && dword(pos+16)==peer && word(tcp)==port && word(tcp+2)==443))return;
        int h=(b[tcp+12]>>4)*4,len=word(pos+2)-ip-h;
        if(h<20||len<0)return;
        if(back)Incoming++;else Outgoing++;
        samples.Add(new(time,id,0,0,back,dword(tcp+4),dword(tcp+8),b[tcp+13],len,0,0));
    }
    public void Read(string file,bool nd,int port,DateTime start,DateTime finish){
        isNdis=nd;
        using var r=new EventLogReader(new EventLogQuery(file,PathType.FilePath));
        for(int i=0;i<20000;i++){
            using var e=r.ReadEvent();if(e==null)return;
            if(e.ProviderName!=(nd?"Microsoft-Windows-NDIS-PacketCapture":"Microsoft-Windows-PktMon"))continue;
            if(e.TimeCreated?.ToUniversalTime() is not DateTime ts || ts<start || ts>finish)continue;
            var fields=XElement.Parse(e.ToXml()).Descendants().Where(y=>y.Name.LocalName=="Data" && y.Attribute("Name")!=null)
                .ToDictionary(y=>(string)y.Attribute("Name")!,y=>y.Value);
            if(!fields.TryGetValue(nd?"Fragment":"Payload",out string? hex))continue;
            frames++;
            var b=Convert.FromHexString(hex);
            uint V(string k)=>uint.TryParse(fields.GetValueOrDefault(k),out uint v)?v:0;
            if(nd)Ndis(b,port,V("MiniportIfIndex"),ts);
            else Accept(b,"1.1.1.1",443,port,V("ComponentId"),V("DropReason"),V("DropLocation"),ts,0,V("EdgeId"));
        }
        throw new InvalidDataException();
    }
}

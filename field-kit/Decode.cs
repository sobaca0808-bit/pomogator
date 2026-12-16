using System.Buffers.Binary;
using System.Net;
namespace Pomogator.Vpn;

internal sealed partial class TcpEvidence
{
    internal bool ResponseSeen {get; private set;}
    internal bool AckSeen {get; private set;}
    internal int Incoming, Outgoing;
    readonly SortedDictionary<string,int> stats=new();
    static ushort U(ReadOnlySpan<byte> b,int i)=>BinaryPrimitives.ReadUInt16BigEndian(b[i..]);
    void Count(string s)=>stats[s]=stats.GetValueOrDefault(s)+1;
    internal void Missing(string why)=>Count("ETL · "+why);
    internal void Accept(ReadOnlySpan<byte> frame,string remote,int remotePort,int localPort,uint component,uint reason,uint location,
        DateTime? timestamp=null,ulong group=0,uint edge=0,uint? direction=null)
    {
        string fmt="неизвестно", side="?", meta=direction.HasValue?direction.Value.ToString():"?";
        void End(string why)=>Count($"dirETL={meta} · {fmt} · {side} · {why}");
        var b=frame;
        int offset=0;
        // A genuine raw IPv4 packet can have 08 00 at offsets 12..13.
        bool raw=b.Length>=20 && b[0]>>4==4 && (b[0]&15)>=5 && b[9]==6 &&
            (new IPAddress(b[12..16]).ToString()==remote || new IPAddress(b[16..20]).ToString()==remote);
        if(raw)fmt="IPv4";
        else if(b.Length>=14 && U(b,12) is 0x0800 or 0x8100 or 0x88a8 or 0x8864 or 0x9100)
        {
            fmt="Ethernet";
            int type=U(b,12); offset=14;
            for(int i=0;i<2 && (type is 0x8100 or 0x88a8 or 0x9100);i++){
                fmt+="/VLAN";
                if(b.Length<offset+4){End("короткий VLAN");return;}
                type=U(b,offset+2);offset+=4;
            }
            if(type==0x8864){
                fmt+="/PPPoE";
                if(b.Length<offset+7 || b[offset]!=0x11 || b[offset+1]!=0){End("заголовок PPPoE");return;}
                int size=U(b,offset+4);
                offset+=6;
                int proto=b[offset]==0x21?1:b.Length>=offset+2 && U(b,offset)==0x21?2:0;
                if(proto==0 || size<proto+20){End("нет IPv4 PPP");return;}
                offset+=proto;
                if(b.Length>=offset+4 && U(b,offset+2)>size-proto){End("длина PPPoE");return;}
            }else if(type!=0x0800){End("не IPv4");return;}
        }
        else if(b.Length>=4 && U(b,0)==0xff03 && U(b,2)==0x21){offset=4;fmt="PPP/HDLC";}
        else if(b.Length>=2 && U(b,0)==0x21){offset=2;fmt="PPP";}
        else if(b.Length>=1 && b[0]==0x21){offset=1;fmt="PPP/PFC";}
        else if(b.Length>0 && b[0]>>4==4)fmt="IPv4";
        else {End("формат или обрезка");return;}
        b=b[offset..];
        if(b.Length<20 || b[0]>>4!=4){End("нет заголовка IPv4");return;}
        int ip=(b[0]&15)*4,total=U(b,2);
        var src=new IPAddress(b[12..16]).ToString();
        var dst=new IPAddress(b[16..20]).ToString();
        bool back=src==remote;
        if(!back && dst!=remote){End("не совпал адрес цели");return;}
        side=back?"вход":"выход";
        if(back)incomingIp++;else outgoingIp++;
        if((back?dst:src)!=TunConfig.Address){End("другой локальный адрес");return;}
        if(ip<20 || total<ip){End("длина IPv4");return;}
        if(b[9]!=6){End("не TCP");return;}
        if((U(b,6)&0x3fff)!=0){End("фрагмент IPv4");return;}
        if(b.Length<ip+4){End("нет портов");return;}
        var t=b[ip..];
        if(U(t,back?0:2)!=remotePort){End("другой порт цели");return;}
        if(U(t,back?2:0)!=localPort){End("другой порт ПК");return;}
        if(t.Length<20){End("обрезан TCP");return;}
        int h=(t[12]>>4)*4,data=total-ip-h;
        if(h<20 || data<0){End("длина TCP/IP");return;}
        if(back)Incoming++;else Outgoing++;
        End(data>0?"с данными":(t[13]&2)!=0?"SYN":(t[13]&4)!=0?"RST":"без данных");
        samples.Add(new(timestamp?.ToUniversalTime(),component,group,edge,back,
            BinaryPrimitives.ReadUInt32BigEndian(t[4..]),BinaryPrimitives.ReadUInt32BigEndian(t[8..]),t[13],data,reason,location));
    }
    int incomingIp,outgoingIp;
    string Diagnostic()=>$"IPv4 по адресу цели · вход {incomingIp} · выход {outgoingIp}\nПолное совпадение · вход {Incoming} · выход {Outgoing}\nНаправление по адресам. dirETL — исходный код PktMon. Считаются события, включая повторы на разных компонентах.\n"+
        string.Join("\n",stats.Take(100).Select(p=>p.Key+" × "+p.Value))+
        (stats.Count>100?"\nГрупп пропущено "+(stats.Count-100):"");
}

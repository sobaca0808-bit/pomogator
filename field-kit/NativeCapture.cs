using System.IO;
using System.Buffers.Binary;
namespace Pomogator.Vpn;
internal static class NativeCapture
{
    // Windows writes little-endian pcapng. Do not retain frame bytes or interface options.
    internal static int Read(Stream input,TcpEvidence view,string target,int remotePort,int port)
    {
        using var br=new BinaryReader(input);
        int packets=0,blocks=0;
        bool section=false;
        while(input.Position<input.Length)
        {
            uint type=br.ReadUInt32(),size=br.ReadUInt32();
            if(++blocks>40000 || size<12 || size>1048576 || size%4!=0 || size-8>input.Length-input.Position)
                throw new InvalidDataException();
            byte[] data=br.ReadBytes((int)size-12);
            if(br.ReadUInt32()!=size)throw new InvalidDataException();
            uint Field(int offset)=>BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(offset));
            if(type==0x0a0d0d0a){
                if(data.Length<16 || Field(0)!=0x1a2b3c4d)throw new InvalidDataException();
                section=true;
            }
            if(!section)throw new InvalidDataException();
            if(type!=6)continue;
            if(data.Length<20 || Field(12)>data.Length-20 || Field(12)>Field(16))throw new InvalidDataException();
            view.Accept(data.AsSpan(20,(int)Field(12)),target,remotePort,port,Field(0),0,0);
            packets++;
        }
        if(!section)throw new InvalidDataException();
        return packets;
    }
}

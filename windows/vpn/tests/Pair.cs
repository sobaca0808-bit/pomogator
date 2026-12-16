using Pomogator.Vpn;
using System.Buffers.Binary;
internal static class PacketTests
{
    internal static void Verify()
    {
        var labels=PacketComponents.Read("""[{"Components":[{"Id":7,"Name":"ExampleAdapter","DriverName":"adapter.sys","Properties":[{"Name":"secret","Value":"hidden"}]}]}]""");
        var ids=new HashSet<uint>();
        var layout=PacketComponents.Read("""[{"Components":[{"Name":"Wintun","Id":19,"Properties":[{"Name":"Miniport ifIndex","Value":55}]}]}]""",55,ids);
        var empty=new TcpEvidence(layout,ids).Report(49152);
        if(!empty.Contains("C19 (IF Wintun)=Wintun") || !empty.Contains("ACK данных оценить нельзя"))throw new Exception(empty);
        var trace=new TcpEvidence(labels);
        byte[] response=Convert.FromHexString("45000032000040004006000001010101C612F00101BBC00000000065000000015010000000000000");
        byte[] answer=Convert.FromHexString("450000280000400040060000C612F00101010101C00001BB000000010000006F5010000000000000");
        void Feed(byte[] b,uint drop=0)=>trace.Accept(b,"1.1.1.1",443,49152,7,drop,0);
        Feed(response,17);
        response[27]=120;
        trace.Accept(response,"1.1.1.1",443,49152,91,0,0);
        response[27]=101;
        answer[31]=110;
        Feed(answer);
        if(!trace.Report(49152).Contains("ответа False"))throw new Exception("partial ACK");
        answer[31]=111;
        answer[21]=1;
        Feed(answer);
        if(!trace.Report(49152).Contains("ответа False"))throw new Exception("cross-flow ACK");
        answer[21]=0;
        Feed(answer);
        answer[33]=4;
        Feed(answer);
        var report=trace.Report(49152);
        if(!report.Contains("ответа True") || !report.Contains("из Windows") || !report.Contains("reason=17"))
            throw new Exception(report);
        if(!report.Contains("SEQ [101,111)") || !report.Contains("C7=ExampleAdapter/adapter.sys") ||
            report.Contains("C91") || report.Contains("hidden") || !report.Contains("ACK=111"))throw new Exception(report);
        var wrap=new TcpEvidence();
        BinaryPrimitives.WriteUInt32BigEndian(response.AsSpan(24),uint.MaxValue-4);
        BinaryPrimitives.WriteUInt32BigEndian(answer.AsSpan(28),5);
        answer[33]=16;
        wrap.Accept(response,"1.1.1.1",443,49152,7,0,0);
        wrap.Accept(answer,"1.1.1.1",443,49152,7,0,0);
        if(!wrap.Report(49152).Contains("ответа True"))throw new Exception("ACK wrap");
    }
}

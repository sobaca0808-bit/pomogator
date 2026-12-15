using Pomogator.Vpn;
using System.Buffers.Binary;
internal static class PacketTests
{
    internal static void Verify()
    {
        var trace=new TcpEvidence();
        byte[] response=Convert.FromHexString("45000032000040004006000001010101C612F00101BBC00000000065000000015010000000000000");
        byte[] answer=Convert.FromHexString("450000280000400040060000C612F00101010101C00001BB000000010000006F5010000000000000");
        void Feed(byte[] b,uint drop=0)=>trace.Accept(b,"1.1.1.1",443,49152,7,drop,0);
        Feed(response,17);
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
    }
}

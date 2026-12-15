using System.Diagnostics;
using System.Net;
using System.Net.Security;
using System.Security.Cryptography;
using Pomogator.Vpn;
internal static partial class NativeTunTests
{
    static string MonitorCommand(params string[] args)
    {
        var info=new ProcessStartInfo(Path.Combine(Environment.SystemDirectory,"pktmon.exe")){UseShellExecute=false,RedirectStandardOutput=true};
        foreach(var arg in args) info.ArgumentList.Add(arg);
        using var p=Process.Start(info)!;
        var output=p.StandardOutput.ReadToEnd();
        p.WaitForExit();
        Console.WriteLine($"MONITOR {args[0]} code={p.ExitCode} "+output.Trim().ReplaceLineEndings(" ").Take(180).Aggregate("",(a,b)=>a+b));
        return output;
    }
}

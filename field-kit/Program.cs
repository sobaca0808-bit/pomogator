using System.Net.Http;
using System.IO;
using System.Threading;
using System.Windows.Forms;
using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;
using System.Text.RegularExpressions;
using Pomogator.Vpn;

// Standalone observer. No VPN binaries linked.
namespace Pomogator.Vpn;
internal static class TunConfig
{
    internal const string Tunnel="198.18.240.1";
    internal static string Address { get; set; }=Tunnel;
}
internal static class Program
{
    const string Title="Контроль ACK · Direct 3";
    const string Target="1.1.1.1";
    static readonly StringBuilder Log=new();
    static bool Ask(string text)=>MessageBox.Show(text,Title,MessageBoxButtons.OKCancel,MessageBoxIcon.Information,
        MessageBoxDefaultButton.Button2)==DialogResult.OK;
    static string status="Контроль не начался. Проверьте состояние PktMon.";
    internal static string Outcome(bool https,bool complete,bool response,bool ack) =>
        !https?"Прямой HTTPS не прошёл проверку HTTP 200 с телом.":
        !complete?"HTTPS прошёл. Запись недоступна или ограничена.":
        !response?"HTTPS прошёл. Ответ с данными в захвате не найден. ACK оценить нельзя.":
        !ack?"HTTPS прошёл. Ответ виден, подтверждающий ACK не найден.":
        "HTTPS прошёл. Ответ и подтверждающий ACK видны.";
    static bool Start(PacketWatch watch)
    {
        string msg=watch.Start();
        Log.AppendLine(msg);
        return msg.Contains("начата запись");
    }
    static bool Baseline()
    {
        using var watch=new PacketWatch(Target,443);
        if(!Start(watch))return false;
        int port=0;
        bool https=false;
        try
        {
            using var handler=new SocketsHttpHandler{UseProxy=false,AllowAutoRedirect=false,UseCookies=false};
            handler.ConnectCallback=async (ctx,ct)=>{
                var sock=new Socket(AddressFamily.InterNetwork,SocketType.Stream,ProtocolType.Tcp);
                try
                {
                    await sock.ConnectAsync(IPAddress.Parse(Target),443,ct);
                    var local=(IPEndPoint)sock.LocalEndPoint!;
                    TunConfig.Address=local.Address.ToString();
                    port=local.Port;
                    return new NetworkStream(sock,true);
                }
                catch{sock.Dispose();throw;}
            };
            using var http=new HttpClient(handler){Timeout=TimeSpan.FromSeconds(8),MaxResponseContentBufferSize=65536};
            http.DefaultRequestHeaders.Accept.ParseAdd("application/dns-json");
            using var reply=http.GetAsync("https://cloudflare-dns.com/dns-query?name=example.com&type=A").GetAwaiter().GetResult();
            https=reply.StatusCode==HttpStatusCode.OK && reply.Content.ReadAsByteArrayAsync().GetAwaiter().GetResult().Length>0
                && TunConfig.Address!=TunConfig.Tunnel;
        }
        catch(Exception ex){Log.AppendLine("HTTPS · "+ex.GetType().Name);}
        Thread.Sleep(350);
        string trace=watch.Finish(port);
        Log.AppendLine("До TUN · без прокси · TLS + HTTP 200 и тело "+https).AppendLine(trace);
        TunConfig.Address=TunConfig.Tunnel;
        status=Outcome(https,watch.Complete,watch.ResponseSeen,watch.AckSeen);
        Log.AppendLine(status);
        return https && watch.Complete && watch.ResponseSeen && watch.AckSeen;
    }
    [STAThread]
    static int Main(string[] args)
    {
        bool ci=args.SequenceEqual(new[]{"--check"}) && Environment.GetEnvironmentVariable("GITHUB_ACTIONS")=="true";
        if(ci){Fixtures.Run(); Log.AppendLine("PASS 8 link formats, partial ACK, truncated PPPoE, address and port mismatches, distinct outcomes");}
        if(!ci && !Ask("Оставьте VPN отключённым. Контроль прямого HTTPS. Закройте программы с чувствительным трафиком.\n\nРазрешить прямой контрольный HTTPS до cloudflare-dns.com без прокси до включения TUN? PktMon временно запишет первые 96 байт пакетов к 1.1.1.1:443. Не запускайте другие записи PktMon."))return 1;
        Log.AppendLine("ACK · проверка Direct 3 · "+DateTimeOffset.Now.ToString("o"));
        try
        {
            var ok=Baseline();
            Log.AppendLine("ACK_CONTROL="+ok);
            if(ci)return ok && Log.ToString().Contains("PCAPNG · экспорт Windows") && Log.ToString().Split("ACK данных виден").Length==3?0:1;
            MessageBox.Show(status+" Проверка завершена. VPN оставьте отключённым.",Title);
        }
        catch(Exception ex){Log.AppendLine("Остановка · "+ex.GetType().Name);return 1;}
        finally
        {
            if(ci)File.WriteAllText("ack-ci.txt",Log.ToString(),Encoding.UTF8);
            else
            {
                string output=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory),"ACK-"+Guid.NewGuid().ToString("N")[..8]+".txt");
                try{File.WriteAllText(output,Log.ToString(),Encoding.UTF8);MessageBox.Show("Отчёт на рабочем столе — "+Path.GetFileName(output)+"\nСохраните этот файл для сверки.",Title);}
                catch{MessageBox.Show(Log.ToString(),Title);}
            }
        }
        return 0;
    }
}

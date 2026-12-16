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

// Packaging-only host. The PacketWatch implementation is linked directly from 4af6016.
namespace Pomogator.Vpn;
internal static class TunConfig
{
    internal const string Tunnel="198.18.240.1";
    internal static string Address { get; set; }=Tunnel;
}
internal static class Program
{
    const string Title="Контроль ACK · 4af6016";
    const string Target="1.1.1.1";
    static readonly StringBuilder Log=new();
    static bool Ask(string text)=>MessageBox.Show(text,Title,MessageBoxButtons.OKCancel,MessageBoxIcon.Information,
        MessageBoxDefaultButton.Button2)==DialogResult.OK;
    static bool Seen(string trace)=>trace.Contains("ответ с данными True") &&
        trace.Contains("ACK наблюдаемого ответа True") && trace.Contains("из Windows SEQ=");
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
        return https && Seen(trace);
    }
    static int[] Ports()=>IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpConnections()
        .Where(c=>c.LocalEndPoint.Address.ToString()==TunConfig.Tunnel &&
           c.RemoteEndPoint.Address.ToString()==Target && c.RemoteEndPoint.Port==443)
        .Select(c=>c.LocalEndPoint.Port).Distinct().ToArray();
    static Dictionary<uint,string> Layout()
    {
        try
        {
            using var p=Process.Start(new ProcessStartInfo(Path.Combine(Environment.SystemDirectory,"pktmon.exe"),"list --json")
            {UseShellExecute=false,CreateNoWindow=true,RedirectStandardOutput=true})!;
            var raw=p.StandardOutput.ReadToEndAsync();
            if(!p.WaitForExit(4500)){p.Kill();return new();}
            return PacketComponents.Read(raw.Result);
        }
        catch{return new();}
    }
    static void Observe()
    {
        if(Ports().Length!=0){Log.AppendLine("Найден старый поток. Проверка остановлена.");return;}
        using var watch=new PacketWatch(Target,443);
        if(!Start(watch))return;
        using var banner=new Form{Text=Title,Width=480,Height=130,StartPosition=FormStartPosition.CenterScreen,
            ControlBox=false,ShowInTaskbar=true};
        var label=new Label{Dock=DockStyle.Fill,TextAlign=ContentAlignment.MiddleCenter};
        banner.Controls.Add(label);
        banner.Show();
        var timer=Stopwatch.StartNew();
        var ports=new HashSet<int>();
        Task<Dictionary<uint,string>>? map=null;
        long first=-1;
        while(timer.ElapsedMilliseconds<90000)
        {
            Application.DoEvents();
            foreach(var port in Ports())ports.Add(port);
            if(first<0 && ports.Count>0){first=timer.ElapsedMilliseconds;map=Task.Run(Layout);}
            if(first>=0 && timer.ElapsedMilliseconds-first>=1800)break;
            label.Text=first<0?"Теперь нажмите «Подключить» в режиме TUN.\nОжидание до "+(90-(int)timer.Elapsed.TotalSeconds)+" с. Не закрывайте проверку.":"Собираю события одного потока…";
            Thread.Sleep(20);
        }
        banner.Close();
        string result=watch.Finish(ports.Count==1?ports.Single():0);
        Log.AppendLine("TUN · 1.1.1.1:443 · портов найдено "+ports.Count).AppendLine(result);
        if(map!=null && map.Wait(5500))
            foreach(var id in Regex.Matches(result,@"\bC(\d+)(?:/|=| )").Select(m=>uint.Parse(m.Groups[1].Value)).Distinct())
                if(map.Result.TryGetValue(id,out var name))Log.AppendLine($"Карта во время TUN C{id}={name}");
        Log.AppendLine("Сверьте порт и результат TLS/HTTP с отчётом клиента. ACK не доказывает успех HTTPS.");
    }
    [STAThread]
    static int Main(string[] args)
    {
        bool ci=args.SequenceEqual(new[]{"--check"}) && Environment.GetEnvironmentVariable("GITHUB_ACTIONS")=="true";
        if(!ci && !Ask("Откройте клиент обычным пользователем, выберите TUN, пока не подключайтесь. Закройте программы с чувствительным трафиком.\n\nРазрешить прямой контрольный HTTPS до cloudflare-dns.com без прокси до включения TUN? PktMon временно запишет первые 54 байта пакетов к 1.1.1.1:443. Не запускайте другие записи PktMon."))return 1;
        Log.AppendLine("ACK · проверка 4af6016 · "+DateTimeOffset.Now.ToString("o"));
        try
        {
            var ok=Baseline();
            Log.AppendLine("ACK_CONTROL="+ok);
            if(ci)return ok?0:1;
            if(!ok)MessageBox.Show("Контроль HTTPS и ACK не подтверждён. Не запускайте TUN. Сохраните отчёт.",Title);
            else if(Ask("До TUN подтверждены HTTPS с телом и ACK. Начать отдельную запись TUN на срок до 90 секунд? После ОК переключитесь в клиент и нажмите «Подключить» один раз. Не запускайте три режима."))Observe();
        }
        catch(Exception ex){Log.AppendLine("Остановка · "+ex.GetType().Name);return 1;}
        finally
        {
            if(ci)File.WriteAllText("ack-ci.txt",Log.ToString(),Encoding.UTF8);
            else
            {
                string output=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory),"ACK-"+Guid.NewGuid().ToString("N")[..8]+".txt");
                try{File.WriteAllText(output,Log.ToString(),Encoding.UTF8);MessageBox.Show("Отчёт на рабочем столе — "+Path.GetFileName(output)+"\nДождитесь результата клиента, отключитесь и сохраните его диагностику отдельно.",Title);}
                catch{MessageBox.Show(Log.ToString(),Title);}
            }
        }
        return 0;
    }
}

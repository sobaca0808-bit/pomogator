using System.Diagnostics;
using System.IO;
using System.Text;
using System.Windows.Forms;
namespace Pomogator.Vpn;
class Program{
    static string ReportFile(string id)=>Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory),"ACK-Control-"+id[..8]+".txt");
    static int Guard(string id,int pid){
        if(!Guid.TryParseExact(id,"N",out _))return 2;
        using var ev=EventWaitHandle.OpenExisting("Local\\ack"+id);
        using var ready=EventWaitHandle.OpenExisting("Local\\start"+id);
        using var parent=Process.GetProcessById(pid);
        if(parent.MainModule?.FileName!=Environment.ProcessPath)return 2;
        ready.Set();
        var timer=Stopwatch.StartNew();
        while(!ev.WaitOne(150)){
            if(!parent.HasExited && timer.Elapsed.TotalSeconds<45)continue;
            var cap=new Capture(id);
            if(!parent.HasExited){try{parent.Kill();parent.WaitForExit(2000);}catch{}}
            Thread.Sleep(700);
            cap.Stop(true);
            try{File.AppendAllText(ReportFile(id),$"Аварийный контроль. Проверка остановки · PktMon {cap.pDone}, NDISCAP {cap.nDone}, фильтр снят {cap.fDone}. Повтор не запускать.\r\n");}catch{}
            return 1;
        }
        return 0;
    }
    static int Run(string test,CancellationToken cancel){
        string id=Guid.NewGuid().ToString("N");
        var trial=new Trial(id,test,cancel);
        bool success=false;
        try{
            Directory.CreateDirectory(trial.cap.Dir);
            if(new DriveInfo(Path.GetPathRoot(trial.cap.Dir)!).AvailableFreeSpace<536870912)throw new IOException();
            using var ev=new EventWaitHandle(false,EventResetMode.ManualReset,"Local\\ack"+id);
            using var ready=new EventWaitHandle(false,EventResetMode.ManualReset,"Local\\start"+id);
            using var guard=Process.Start(new ProcessStartInfo(Environment.ProcessPath!){UseShellExecute=false,Arguments=$"--guard {id} {Environment.ProcessId}"})!;
            if(!ready.WaitOne(9000)){ev.Set();throw new TimeoutException();}
            try{trial.Execute();}
            finally{if(!trial.clean){trial.cap.Stop();}ev.Set();}
            success=trial.clean && test switch {
                "fail"=>trial.secondFailed&&!trial.asked&&!trial.ready,
                "cancel"=>trial.ready&&!trial.asked&&trial.cancelled,
                _=>trial.ready&&trial.https&&trial.paired
            };
        }catch(Exception e){trial.report.AppendLine("Остановка · "+e.GetType().Name);}
        trial.report.AppendLine((success?"PASS ":"НЕ ПОДТВЕРЖДЕНО ")+test);
        var path=test=="direct"?ReportFile(id):Path.Combine(Environment.CurrentDirectory,"dist",test+".txt");
        try{File.WriteAllText(path,trial.report.ToString(),new UTF8Encoding(true));}catch{return 3;}
        if(!trial.clean)return 2;
        return success?0:1;
    }
    [STAThread]
    static int Main(string[] args){
        if(args.Length==3 && args[0]=="--guard" && int.TryParse(args[2],out int pid)){try{return Guard(args[1],pid);}catch{return 2;}}
        if(args.Length==2 && args[0]=="--ci" && args[1] is "fail" or "cancel" or "ok" && Environment.GetEnvironmentVariable("GITHUB_ACTIONS")=="true")return Run(args[1],CancellationToken.None);
        if(args.Length>0)return 2;
        using var gate=new Mutex(true,"Global\\AckControlSingle048",out bool alone);
        if(!alone){MessageBox.Show("Окно контроля уже открыто.");return 1;}
        Application.EnableVisualStyles();
        using var form=new Form{Text="AckCheck Control",Width=560,Height=345,StartPosition=FormStartPosition.CenterScreen,MaximizeBox=false};
        var label=new Label{Dock=DockStyle.Fill,Padding=new Padding(20),Text="Оставьте VPN отключённым. Закройте программы с личным трафиком. Не запускайте другие записи.\n\nОдин прямой запрос к cloudflare-dns.com. PktMon и NDISCAP запишут заголовки. На PPPoE в локальной записи могут быть заголовки других соединений, включая трафик раздачи. Если это недопустимо, закройте окно.\n\nТрассы остаются на ПК в %LOCALAPPDATA%\\AckCheckControl\\Traces. В чат передавайте только отчёт с рабочего стола."};
        var button=new Button{Dock=DockStyle.Bottom,Height=54,Text="Начать контроль"};
        form.Controls.Add(label);form.Controls.Add(button);
        using var stop=new CancellationTokenSource();
        bool busy=false,done=false;
        form.FormClosing+=(_,e)=>{if(busy){e.Cancel=true;stop.Cancel();}};
        button.Click+=async(_,_)=>{
            if(done){form.Close();return;}
            if(busy){stop.Cancel();button.Enabled=false;return;}
            busy=true;button.Text="Отменить";label.Text="Идёт контроль. Дождитесь остановки обеих записей.";
            int code=await Task.Run(()=>Run("direct",stop.Token));
            label.Text=(code switch{0=>"Контроль пройден.",1=>"Контроль остановлен или результат не подтверждён.",2=>"Остановка записи не подтверждена. Смотрите отчёт.",_=>"Не удалось сохранить отчёт."})+
                "\n\nНе повторяйте запуск. "+(code==3?"":"На рабочем столе найдите новый ACK-Control-xxxxxxxx.txt.");
            done=true;busy=false;button.Enabled=true;button.Text="Закрыть";
        };
        Application.Run(form);return 0;
    }
}

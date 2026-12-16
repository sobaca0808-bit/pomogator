using System.Globalization;
using System.IO;
using System.Text;
using System.Text.RegularExpressions;
using System.Windows.Forms;
namespace AckReadOffline;
class Program
{
    static bool Plain(string p)=>(File.GetAttributes(p)&(FileAttributes.ReparsePoint|FileAttributes.Offline))==0;
    internal static Spec Config(string value){
        var fields=value.Trim().Split('|');
        if(fields.Length!=4||!Regex.IsMatch(fields[0],"^[a-f0-9]{8}$"))throw new FormatException();
        var t=DateTime.ParseExact(fields[1],"O",CultureInfo.InvariantCulture,DateTimeStyles.RoundtripKind);
        var port=int.Parse(fields[2]);var adapter=int.Parse(fields[3]);
        if(t.Kind!=DateTimeKind.Utc||port<1||port>65535||adapter<1)throw new FormatException();
        return new Spec(fields[0],t,port,adapter);
    }
    static string ReadLocal(){
        var output=new StringBuilder("AckRead Offline · проверка сохранённых записей\n");
        string step="чтение локальной карточки";
        try{
            var marker=Path.Combine(AppContext.BaseDirectory,"session.txt");
            if(!Plain(marker)||new FileInfo(marker).Length>180)throw new FormatException();
            var spec=Config(File.ReadAllText(marker));
            output.AppendLine("Сеанс "+spec.Id+" · окно от готовности обоих источников +10 с");
            step="поиск папки сеанса";
            string local=Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            if(!Path.IsPathFullyQualified(local)||local.StartsWith(@"\\")||new DriveInfo(Path.GetPathRoot(local)!).DriveType!=DriveType.Fixed)throw new IOException();
            var root=Path.Combine(local,"AckCheckControl");
            if(!Plain(root)||!Plain(Path.Combine(root,"Traces")))throw new IOException();
            string[] dirs=Directory.GetDirectories(Path.Combine(root,"Traces"),spec.Id+"*")
               .Where(p=>Regex.IsMatch(Path.GetFileName(p),"^[a-f0-9]{32}$")&&Plain(p)).Take(2).ToArray();
            if(dirs.Length!=1){output.AppendLine("Папка не найдена или совпало несколько папок. Чтение отменено.");return output.ToString();}
            step="анализ";
            var a=new TcpEvidence(false,spec);var b=new TcpEvidence(true,spec);
            foreach(var item in new[]{a,b}){
                try{item.FileRead(Path.Combine(dirs[0],item==a?"p.etl":"n.etl"));output.AppendLine(item.Describe());}
                catch(Exception e){output.AppendLine((item==a?"p.etl":"n.etl")+" · формирование сводки · "+e.GetType().Name);}
            }
            if(a.seg!=null && b.seg!=null){
                bool match=a.local==b.local && a.seg.Seq==b.seg.Seq && a.seg.Len==b.seg.Len &&
                   Math.Abs((a.seg.Time-b.seg.Time).TotalMilliseconds)<1000;
                output.AppendLine("Одинаковые адреса, порты и первый диапазон в пределах 1 с · "+(match?"да":"не подтверждено"));
            }
            output.AppendLine("Подсчёт включает повторы. Отсутствие наблюдений не доказывает потерю данных.");
        }catch(Exception e){output.AppendLine(step+" · "+e.GetType().Name+" · проверьте распаковку и учётную запись Windows.");}
        return output.ToString();
    }
    [STAThread]
    static int Main(string[] args){
        if(args.Length==1 && args[0]=="--fixtures" && Environment.GetEnvironmentVariable("GITHUB_ACTIONS")=="true"){
            try{Fixtures.Test();return 0;}
            catch(Exception e){File.AppendAllText("offline-tests.txt","FAIL "+e.GetType().Name+"\n");return 1;}
        }
        if(args.Length!=0)return 1;
        Application.EnableVisualStyles();
        var dialog=new Form{Text="AckRead Offline",Width=500,Height=245,StartPosition=FormStartPosition.CenterScreen,MaximizeBox=false};
        var msg=new Label{Dock=DockStyle.Fill,Padding=new Padding(18),Text="Чтение двух сохранённых ETL текущего пользователя. Новых захватов и подключений нет. Исходные файлы останутся на месте. Сводка будет записана в папку с программой."};
        var btn=new Button{Dock=DockStyle.Bottom,Height=48,Text="Проверить сохранённые трассы"};
        dialog.Controls.Add(msg);dialog.Controls.Add(btn);
        bool busy=false,done=false;
        dialog.FormClosing+=(_,e)=>e.Cancel=busy;
        btn.Click+=async(_,_)=>{
            if(done){dialog.Close();return;}
            busy=true;btn.Enabled=false;msg.Text="Читаю записи. Дождитесь сообщения о результате.";
            var report=await Task.Run(ReadLocal);
            try{
                string name="ACK-Offline-"+Guid.NewGuid().ToString("N")[..8]+".txt";
                using var f=new FileStream(Path.Combine(AppContext.BaseDirectory,name),FileMode.CreateNew,FileAccess.Write);
                using var w=new StreamWriter(f,new UTF8Encoding(true));w.Write(report);
                msg.Text="Проверка завершена. Отчёт рядом с программой — "+name+"\n\nПередайте только этот TXT. Исходные трассы не отправляйте.";
            }catch{msg.Text="Сводку сохранить не удалось. Не отправляйте трассы."; }
            busy=false;done=true;btn.Text="Закрыть";btn.Enabled=true;
        };
        Application.Run(dialog);return 0;
    }
}

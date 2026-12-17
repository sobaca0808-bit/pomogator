using System.Runtime.InteropServices;
using System.Diagnostics;
using System.IO;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
namespace Pomogator.Vpn;
internal record Session(string Name,string Path,uint Events,uint FileLost,uint LiveLost){
    public string Summary => $"EventsLost={Events}, LogBuffersLost={FileLost}, RealTimeBuffersLost={LiveLost}";
    [DllImport("advapi32.dll",CharSet=CharSet.Unicode)]
    static extern uint QueryAllTracesW([In,Out] IntPtr[] entries,uint count,out uint used);
    // EVENT_TRACE_PROPERTIES v1 on Windows x64, followed by two WCHAR buffers.
    public static List<Session> All(){
        var buf=new IntPtr[128];
        try{
            for(int i=0;i<buf.Length;i++){
                var p=buf[i]=Marshal.AllocHGlobal(8320);
                Marshal.Copy(new byte[8320],0,p,8320);
                Marshal.WriteInt32(p,0,8320);Marshal.WriteInt32(p,112,4224);Marshal.WriteInt32(p,116,128);
            }
            uint error=QueryAllTracesW(buf,(uint)buf.Length,out uint n);
            if(error!=0 || n>buf.Length)throw new IOException("ETW");
            var list=new List<Session>();
            foreach(var p in buf.Take((int)n)){
                string Read(int ofs){
                    int i=Marshal.ReadInt32(p,ofs);
                    if(i<120 || i>=8318)return "";
                    return (Marshal.PtrToStringUni(p+i,Math.Min(2048,(8320-i)/2))??"").Split('\0')[0];
                }
                list.Add(new(Read(116),Read(112),(uint)Marshal.ReadInt32(p,88),(uint)Marshal.ReadInt32(p,96),(uint)Marshal.ReadInt32(p,100)));
            }
            return list;
        }finally{foreach(var p in buf)if(p!=IntPtr.Zero)Marshal.FreeHGlobal(p);}
    }
}
internal class Capture(string id):IDisposable{
    public static string Root => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"TunObserverLab","Traces");
    public string Dir=>Path.Combine(Root,id);
    public string P=>Path.Combine(Dir,"p.etl");
    public string N=>Path.Combine(Dir,"n.etl");
    string Tag=>"AC"+id[..10];
    public static string Run(string exe,int timeout,params string[] args){
        var info=new ProcessStartInfo(Path.Combine(Environment.SystemDirectory,exe+".exe")){
            UseShellExecute=false,CreateNoWindow=true,RedirectStandardOutput=true,RedirectStandardError=true,
            WorkingDirectory=Environment.SystemDirectory};
        foreach(var arg in args)info.ArgumentList.Add(arg);
        using var proc=Process.Start(info)!;
        var o=proc.StandardOutput.ReadToEndAsync();var e=proc.StandardError.ReadToEndAsync();
        if(!proc.WaitForExit(timeout)){try{proc.Kill();}catch{}throw new TimeoutException();}
        if(proc.ExitCode!=0 || !string.IsNullOrWhiteSpace(e.Result))throw new IOException(exe);
        return o.Result.Trim();
    }
    public static string Pm(params string[] args)=>Run("pktmon",5000,args);
    static string Net(params string[] args)=>Run("netsh",9000,new[]{"trace"}.Concat(args).ToArray());
    public Session? Own(string file)=>Session.All().SingleOrDefault(x=>x.Path.Equals(file,StringComparison.OrdinalIgnoreCase));
    public string stage="проверка";
    public string map="",counters="",before="";
    public bool pDone=true,nDone=true,fDone=true;
    static string Filters()=>Pm("filter","list");
    static bool Empty(string s)=>s.Length is >0 and <181 && !s.Any(char.IsDigit);
    public void StartP(string remote,int port){
        stage="проверка свободных сеансов";
        if(Session.All().Any(x=>Regex.IsMatch(x.Name,"^(PktMon|NetshTrace|NetTrace)$",RegexOptions.IgnoreCase)) ||
           !Empty(Pm("status")) || !Empty(Filters()))throw new IOException();
        map=Pm("list","--json");
        var filters=Filters();
        if(!Empty(filters))throw new IOException();
        stage="фильтр PktMon";
        fDone=false;
        Pm("filter","add",Tag,"-i",remote,"-t","TCP","-p",port.ToString());
        string own=Filters();
        if(!Only(own))throw new IOException();
        File.WriteAllText(Path.Combine(Dir,"owner.txt"),own);
        stage="старт PktMon";
        pDone=false;
        Pm("start","--capture","--pkt-size","96","--file-name",P,"--file-size","256");
        Thread.Sleep(300);
        if(Own(P)==null)throw new IOException();
    }
    public bool SameFilter()=>File.ReadAllText(Path.Combine(Dir,"owner.txt"))==Filters();
    bool Only(string value)=>value.Contains(Tag)&&value.Split('\n').Count(l=>l.TrimStart().FirstOrDefault() is >= '0' and <= '9')==1;

    public void Dispose(){
        if(!pDone && Own(P)!=null && SameFilter()){
            Console.WriteLine(Own(P)?.Summary??"ETW loss unmeasured");
            Pm("stop");
        }
        pDone=Own(P)==null;
        if(!pDone)throw new IOException("Own session stop unconfirmed");
        if(!fDone && Only(Filters()) && SameFilter() && Empty(Pm("status"))){
            Pm("filter","remove",Tag);
            fDone=!Filters().Contains(Tag);
        }
        if(!fDone)throw new IOException("Own filter removal unconfirmed");
    }
    public static Capture Begin(string host,int port){
        var c=new Capture(Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(c.Dir);
        try{c.StartP(host,port);return c;}catch{Console.WriteLine(c.stage);c.Dispose();throw;}
    }
}

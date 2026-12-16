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
internal class Capture(string id){
    public static string Root => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"AckCheckControl","Traces");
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
    public void StartP(int port){
        stage="проверка свободных сеансов";
        if(Session.All().Any(x=>Regex.IsMatch(x.Name,"^(PktMon|NetshTrace|NetTrace)$",RegexOptions.IgnoreCase)) ||
           !Empty(Pm("status")) || !Empty(Filters()))throw new IOException();
        map=Pm("list","--json");
        var filters=Filters();
        if(!Empty(filters))throw new IOException();
        stage="фильтр PktMon";
        fDone=false;
        Pm("filter","add",Tag,"-i","1.1.1.1","-t","TCP","-p","443");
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
    public void StartN(string guid,bool ppp,bool fail){
        stage="готовность NDISCAP";
        string help=Net("show","capturefilterhelp");
        if(ppp && !help.Contains("CustomMac",StringComparison.OrdinalIgnoreCase))throw new IOException();
        if(!help.Contains("PacketTruncateBytes",StringComparison.OrdinalIgnoreCase) || !help.Contains("CaptureInterface",StringComparison.OrdinalIgnoreCase))throw new IOException();
        if(Session.All().Any(x=>Regex.IsMatch(x.Name,"^(NetshTrace|NetTrace)$",RegexOptions.IgnoreCase)))throw new IOException();
        stage="старт NDISCAP";
        nDone=false;
        var opts=new List<string>{"start","capture=yes","persistent=no","report=disabled","correlation=no","maxsize=32","filemode=single",
            "tracefile="+N,"CaptureInterface="+guid,"PacketTruncateBytes="+(ppp?"62":"64")};
        if(ppp)opts.AddRange(new[]{"Ethernet.Type=0x8864","CustomMac=UINT8(31,0x06)"});
        else opts.AddRange(new[]{"Ethernet.Type=IPv4","IPv4.Address=1.1.1.1","Protocol=6"});
        if(fail)opts.Add("InvalidControlOption=1");
        Net(opts.ToArray());
        Thread.Sleep(300);
        if(Own(N)==null || Own(P)==null || !Net("show","status").Contains(id,StringComparison.OrdinalIgnoreCase))throw new IOException();
    }
    public static string Counts(){try{return Pm("counters","--json","--zero");}catch{return "";}}
    bool Stopped(string path){
        int absent=0;
        for(int i=0;i<18;i++){
            Thread.Sleep(125);
            try{absent=Own(path)==null?absent+1:0;if(absent==2)return true;}catch{absent=0;}
        }
        return false;
    }
    public void Stop(bool rescue=false){
        void FinishN(){
            try{
                if(Own(N)!=null && Net("show","status").Contains(id,StringComparison.OrdinalIgnoreCase)){
                    try{Run("netsh",12000,"trace","stop");}catch{}
                }
                nDone=Stopped(N);
            }catch{nDone=false;}
        }
        FinishN();
        try{
            if(Own(P)!=null)Pm("stop");
            pDone=Stopped(P);
        }catch{pDone=false;}
        if(!nDone)FinishN();
        try{
            if(!pDone)return;
            var now=Filters();
            if(!now.Contains(Tag)){fDone=true;return;}
            var owner=Path.Combine(Dir,"owner.txt");
            if(Only(now)&&File.Exists(owner)&&File.ReadAllText(owner)==now&&Empty(Pm("status"))&&Filters()==now){
                Pm("filter","remove");fDone=Empty(Filters());
            }else fDone=false;
        }catch{fDone=false;}
    }
}

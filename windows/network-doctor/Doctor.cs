using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using System.ServiceProcess;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Text.RegularExpressions;
using System.Xml;

[assembly: AssemblyTitle("POMOGATOR Windows Network Doctor")]
[assembly: AssemblyProduct("POMOGATOR Windows Network Doctor")]
[assembly: AssemblyVersion("0.1.0.0")]
[assembly: AssemblyFileVersion("0.1.0.0")]

internal static class Doctor
{
    static volatile bool cancelled;
    static readonly UTF8Encoding Utf8 = new UTF8Encoding(false);
    static string key;
    static string Exe { get { return Assembly.GetExecutingAssembly().Location; } }
    static string Now { get { return DateTime.UtcNow.ToString("o"); } }
    static bool Admin()
    {
        using (var id = WindowsIdentity.GetCurrent())
            return new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
    }
    static string Code(Exception e) { return e.GetType().Name + " 0x" + e.HResult.ToString("X8"); }
    static string Safe(string s)
    {
        if (String.IsNullOrEmpty(s)) return "UNKNOWN";
        if (s.Length > 120 || s.IndexOfAny(new[]{'\\','/',':','@','\r','\n'}) >= 0 ||
            Regex.IsMatch(s, @"\b\d{1,3}(\.\d{1,3}){3}\b")) return "[redacted]";
        return Regex.Replace(s, @"[^\p{L}\p{N}\p{M} ._()#-]", "_");
    }
    static int Main(string[] args)
    {
        Console.OutputEncoding = Utf8;
        if (args.Length == 1 && args[0] == "--native-wfp") return Native(Wfp);
        if (args.Length == 1 && args[0] == "--native-winsock") return Native(Winsock);
        if (args.Length == 1 && args[0] == "--native-ras") return Native(Ras);
        if (args.Length == 1 && args[0] == "--self-test") return SelfTest();
        bool batch = args.Length == 1 && args[0] == "--batch";
        if (args.Length != 0 && !batch) return 2;
        if (!Environment.Is64BitOperatingSystem || !Environment.Is64BitProcess)
        { Console.WriteLine("Нужна Windows 10/11 x64."); return 2; }
        Console.CancelKeyPress += delegate(object sender, ConsoleCancelEventArgs e) { e.Cancel = true; cancelled = true; };
        byte[] secret = new byte[32]; using(var rng = RandomNumberGenerator.Create()) rng.GetBytes(secret);
        key = Convert.ToBase64String(secret);
        Array.Clear(secret,0,secret.Length);
        string folder = Path.Combine(Path.GetDirectoryName(Exe), "RESULTS");
        string path = null;
        StreamWriter report = null;
        try
        {
            foreach (string dir in new[]{folder, Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"PomogatorNetworkDoctor","RESULTS")})
            {
                try
                {
                    Directory.CreateDirectory(dir);
                    path = Path.Combine(dir, "NETWORK-DOCTOR-" + DateTime.UtcNow.ToString("yyyyMMdd-HHmmss") + "-" + Guid.NewGuid().ToString("N").Substring(0,8) + ".txt");
                    report = new StreamWriter(new FileStream(path,FileMode.CreateNew,FileAccess.Write,FileShare.Read),new UTF8Encoding(true));
                    break;
                }
                catch (UnauthorizedAccessException) { }
                catch (IOException) { }
            }
            if (report == null) throw new IOException("Report cannot be created.");
            report.AutoFlush = true;
            Action<string> write = delegate(string s) { report.WriteLine(s); };
            write("ПОМОГАТОР Windows Network Doctor 0.1.0 | READ-ONLY");
            write("SESSION=" + Guid.NewGuid().ToString("N") + " UTC_START=" + Now);
            write("ADMIN=" + Admin() + " ARCH=x64 QPC_HZ=" + Stopwatch.Frequency);
            write("Аудит конфигурации, не проверка соединения. Сетевые запросы отсутствуют. IP заменены псевдонимами в пределах отчёта. Названия драйверов и компоненты могут раскрывать состав установленного ПО. Отчёт локальный.");
            write("Причина WinSock 10054: UNKNOWN. Задача — выявить кандидатов для последующей проверки; наличие фильтра или отсутствие событий не доказывает блокировку.");
            Console.WriteLine("ПОМОГАТОР Windows Network Doctor 0.1.0");
            Console.WriteLine("Только чтение. Никаких подключений, ремонта или изменений защиты.");
            Console.WriteLine("Ctrl+C — отмена. " + (Admin() ? "Права администратора: да." : "Без администратора: часть данных может быть UNKNOWN."));
            string script;
            using(var sr = new StreamReader(Assembly.GetExecutingAssembly().GetManifestResourceStream("Audit.ps1"),Utf8)) script = sr.ReadToEnd();
            var sections = new[] {
                "SYSTEM","SERVICES","ADAPTERS","NDIS","TCPIP","REGISTRY","DRIVERS","ICS",
                "RAS","WINSOCK","WFP","WFP_EVENTS"
            };
            int ok = 0, unknown = 0;
            foreach(string section in sections)
            {
                if (cancelled) { write("[" + section + "] STATUS=UNKNOWN причина: отменено до запуска"); unknown++; continue; }
                Console.WriteLine("Проверка: " + section);
                write("\n[" + section + "] UTC=" + Now + " QPC=" + Stopwatch.GetTimestamp());
                string mode = section == "RAS" ? "--native-ras" : section == "WINSOCK" ? "--native-winsock" : section == "WFP" ? "--native-wfp" : null;
                var result = mode != null ? Run(Exe,mode,null,section,35) :
                    Run(Path.Combine(Environment.SystemDirectory,"WindowsPowerShell","v1.0","powershell.exe"),
                        PowerShellArgs(script), null, section,55);
                write(result.Text);
                write("SECTION_END UTC=" + Now + " QPC=" + Stopwatch.GetTimestamp());
                if (result.Ok) ok++; else unknown++;
            }
            write("\nИТОГ: " + (cancelled ? "CANCELLED" : unknown > 0 ? "PARTIAL" : "COLLECTED"));
            write("SECTIONS_OK=" + ok + " SECTIONS_UNKNOWN=" + unknown + " UTC_END=" + Now);
            write("Не исправляли Winsock, маршруты, DNS, драйверы, ICS, службы, аудит или защиту. Не запускали VPN, не записывали пакеты. Неполные данные не считаются нормой.");
            write("Следующий шаг: сравнить конфигурацию с рабочим Windows; при необходимости отдельный согласованный замер того же сокета. Ошибка 10054 остаётся UNKNOWN.");
            report.Dispose(); report = null;
            Console.WriteLine("\nГотово. Отчёт: " + path);
            Console.WriteLine("Перед отправкой проверьте содержимое отчёта.");
            if (!batch && !Console.IsInputRedirected) { Console.WriteLine("Нажмите Enter для выхода."); Console.ReadLine(); }
            return cancelled ? 3 : 0;
        }
        catch (Exception e) { Console.WriteLine("Аудит завершён: " + Code(e)); return 2; }
        finally { if(report!=null) report.Dispose(); key=null; }
    }
    // The script is trusted, embedded, plain text. No command-line data from the user.
    // Quote one argv according to the Windows process argument escaping rules.
    static string PowerShellArgs(string script)
    {
        if(script.Length>20000) throw new InvalidOperationException("embedded script length");
        var b=new StringBuilder("\""); int slash=0;
        foreach(char c in script) {
            if(c=='\\') { slash++; continue; }
            if(c=='"') {b.Append('\\',slash*2+1);b.Append('"');}
            else {b.Append('\\',slash);b.Append(c);}
            slash=0;
        }
        b.Append('\\',slash*2);b.Append('"');
        return "-NoLogo -NoProfile -NonInteractive -OutputFormat Text -Command "+b.ToString();
    }
    sealed class Result { public bool Ok; public string Text; }
    static Result Run(string file, string arg, string input, string section, int seconds)
    {
        if(cancelled) return Unknown("cancelled before process start");
        var b = new StringBuilder(); var errors = new StringBuilder(); bool truncated = false; bool errorTruncated=false;
        bool outputDone=false, errorDone=false;
        int cap = 600000;
        try
        {
            var psi = new ProcessStartInfo(file,arg) { UseShellExecute=false, CreateNoWindow=true,
                RedirectStandardOutput=true, RedirectStandardError=true, RedirectStandardInput=input!=null,
                StandardOutputEncoding=Utf8, StandardErrorEncoding=Utf8, WorkingDirectory=Environment.SystemDirectory };
            psi.EnvironmentVariables["PMT_DOCTOR_SECTION"]=section;
            psi.EnvironmentVariables["PMT_DOCTOR_KEY"]=key ?? "";
            using(var p = new Process { StartInfo=psi })
            {
                p.OutputDataReceived += delegate(object sender, DataReceivedEventArgs e) {
                    lock(b) {
                        if(e.Data==null) outputDone=true;
                        else if(b.Length+e.Data.Length+2 <= cap) b.AppendLine(e.Data); else truncated=true;
                    }
                };
                p.ErrorDataReceived += delegate(object sender,DataReceivedEventArgs e) {
                    lock(errors) {
                        if(e.Data==null) errorDone=true;
                        else if(errors.Length+e.Data.Length+2<=65536) errors.AppendLine(e.Data); else errorTruncated=true;
                    }
                };
                if(!p.Start()) return Unknown("process start failed");
                p.BeginOutputReadLine(); p.BeginErrorReadLine();
                if(input!=null) Task.Factory.StartNew(delegate { try { p.StandardInput.Write(input); p.StandardInput.Close(); } catch(IOException) {} catch(InvalidOperationException) {} });
                var sw = Stopwatch.StartNew();
                while(!p.WaitForExit(150))
                {
                    if(cancelled || sw.Elapsed.TotalSeconds>=seconds)
                    {
                        string reason=cancelled ? "cancelled" : "timeout";
                        try {
                            if(!p.HasExited) p.Kill();
                            if(!p.WaitForExit(3000)) { cancelled=true; return Unknown(reason+"; child termination unconfirmed; audit halted"); }
                        } catch(Exception e) {
                            cancelled=true;
                            return Unknown(reason+"; child termination unconfirmed "+Code(e)+"; audit halted");
                        }
                        return Unknown(reason);
                    }
                }
                // Read completion is also bounded: descendants may retain a pipe handle.
                while(true) {
                    bool outEof, errEof;
                    lock(b) outEof=outputDone;
                    lock(errors) errEof=errorDone;
                    if(cancelled || sw.Elapsed.TotalSeconds>=seconds) {
                        cancelled=true;
                        return Unknown("output drain interrupted or timed out; audit halted");
                    }
                    if(outEof && errEof) break;
                    Thread.Sleep(20);
                }
                string output;
                lock(b) output=b.ToString();
                if(truncated) return Unknown("output limit; partial stream discarded");
                string errorText; lock(errors) errorText=errors.ToString();
                var parsed=CollectorProtocol.Parse(output,errorText,p.ExitCode,errorTruncated);
                var rows=new List<string>(parsed.Rows);
                if(parsed.ProgressOnly)rows.Add("PowerShell initialization progress only (no error records).");
                // Emit fixed reason codes, never raw error text or child UNKNOWN reasons.
                if(!parsed.Complete)rows.Add("STATUS=UNKNOWN причина: "+parsed.Reason+" exit="+p.ExitCode);
                else rows.Add("STATUS=OK");
                return new Result{Ok=parsed.Complete,Text=String.Join(Environment.NewLine,rows.ToArray())};
            }
        }
        catch(Exception e) { return Unknown(Code(e)); }
    }
    static bool IsProgressOnly(string input) { return CollectorProtocol.IsProgressOnly(input); }
    static Result Unknown(string s) { return new Result{Ok=false,Text="STATUS=UNKNOWN причина: "+s}; }
    static void D(string s) { Console.WriteLine("D|" + s); }
    static int Native(Action action)
    {
        try { action(); Console.WriteLine("STATUS=OK"); return 0; }
        catch(Exception ex) { Console.WriteLine("STATUS=UNKNOWN "+Code(ex)); return 1; }
    }
    static bool Running(string service)
    {
        using(var controller=new ServiceController(service)) return controller.Status==ServiceControllerStatus.Running;
    }
    static void Check(uint code,string label) { if(code!=0) { D(label+" error=0x"+code.ToString("X8")); throw new InvalidOperationException(label); } }
    // WFP management read APIs only: no policy, filter conditions or app IDs collected.
    delegate uint CreateEnum(IntPtr engine,IntPtr template,out IntPtr en);
    delegate uint Enumerate(IntPtr engine,IntPtr en,uint count,out IntPtr array,out uint returned);
    delegate uint DestroyEnum(IntPtr engine,IntPtr en);
    [StructLayout(LayoutKind.Sequential)] struct ProviderHead { public Guid id; public IntPtr name,description; public uint flags; }
    static void Wfp()
    {
        if(!Running("BFE")) { D("BFE not already running; not starting it"); throw new InvalidOperationException(); }
        IntPtr engine; Check(FwpmEngineOpen0(null,10,IntPtr.Zero,IntPtr.Zero,out engine),"FwpmEngineOpen0");
        try {
            CountWfp(engine,"providers",FwpmProviderCreateEnumHandle0,FwpmProviderEnum0,FwpmProviderDestroyEnumHandle0,true);
            CountWfp(engine,"callouts",FwpmCalloutCreateEnumHandle0,FwpmCalloutEnum0,FwpmCalloutDestroyEnumHandle0,false);
            CountWfp(engine,"filters",FwpmFilterCreateEnumHandle0,FwpmFilterEnum0,FwpmFilterDestroyEnumHandle0,false);
        } finally { Check(FwpmEngineClose0(engine),"FwpmEngineClose0"); }
        D("Objects accessible to current token; not a blockage verdict.");
    }
    static void CountWfp(IntPtr engine,string label,CreateEnum create,Enumerate next,DestroyEnum destroy,bool providers)
    {
        IntPtr en; Check(create(engine,IntPtr.Zero,out en),label+" create");
        uint total=0;
        try {
            while(true) {
                IntPtr arr; uint n;
                Check(next(engine,en,128,out arr,out n),label+" enum");
                try {
                    if(n>128 || (n>0 && arr==IntPtr.Zero)) throw new InvalidOperationException();
                    total+=n;
                    if(total>50000) throw new InvalidOperationException("enumeration cap");
                    if(providers)
                        for(int i=0;i<n;i++) {
                            IntPtr ptr=Marshal.ReadIntPtr(arr,i*IntPtr.Size);
                            if(ptr==IntPtr.Zero) throw new InvalidOperationException("null provider entry");
                            var v=(ProviderHead)Marshal.PtrToStructure(ptr,typeof(ProviderHead));
                            D("provider="+Safe(Marshal.PtrToStringUni(v.name))+" flags=0x"+v.flags.ToString("X"));
                        }
                } finally { if(arr!=IntPtr.Zero) FwpmFreeMemory0(ref arr); }
                if(n==0) break;
            }
        } finally { Check(destroy(engine,en),label+" destroy"); }
        D(label+" visible_count="+total);
    }
    [DllImport("fwpuclnt.dll",CharSet=CharSet.Unicode)] static extern uint FwpmEngineOpen0(string server,uint auth,IntPtr identity,IntPtr session,out IntPtr engine);
    [DllImport("fwpuclnt.dll")] static extern uint FwpmEngineClose0(IntPtr engine);
    [DllImport("fwpuclnt.dll")] static extern void FwpmFreeMemory0(ref IntPtr p);
    [DllImport("fwpuclnt.dll")] static extern uint FwpmProviderCreateEnumHandle0(IntPtr e,IntPtr t,out IntPtr h);
    [DllImport("fwpuclnt.dll")] static extern uint FwpmProviderEnum0(IntPtr e,IntPtr h,uint c,out IntPtr a,out uint n);
    [DllImport("fwpuclnt.dll")] static extern uint FwpmProviderDestroyEnumHandle0(IntPtr e,IntPtr h);
    [DllImport("fwpuclnt.dll")] static extern uint FwpmCalloutCreateEnumHandle0(IntPtr e,IntPtr t,out IntPtr h);
    [DllImport("fwpuclnt.dll")] static extern uint FwpmCalloutEnum0(IntPtr e,IntPtr h,uint c,out IntPtr a,out uint n);
    [DllImport("fwpuclnt.dll")] static extern uint FwpmCalloutDestroyEnumHandle0(IntPtr e,IntPtr h);
    [DllImport("fwpuclnt.dll")] static extern uint FwpmFilterCreateEnumHandle0(IntPtr e,IntPtr t,out IntPtr h);
    [DllImport("fwpuclnt.dll")] static extern uint FwpmFilterEnum0(IntPtr e,IntPtr h,uint c,out IntPtr a,out uint n);
    [DllImport("fwpuclnt.dll")] static extern uint FwpmFilterDestroyEnumHandle0(IntPtr e,IntPtr h);
    [StructLayout(LayoutKind.Sequential,CharSet=CharSet.Unicode)]
    struct Proto {
        public uint s1,s2,s3,s4,flags; public Guid provider; public uint catalog;
        public int chainLength; [MarshalAs(UnmanagedType.ByValArray,SizeConst=7)] public uint[] chain;
        public int version,family,maxAddr,minAddr,socket,protocol,maxOffset,order,security;
        public uint messageSize,reserved;
        [MarshalAs(UnmanagedType.ByValTStr,SizeConst=256)] public string name;
    }
    delegate int Wsc(IntPtr protocols,IntPtr buffer,ref uint bytes,out int error);
    [DllImport("ws2_32.dll")] static extern int WSCEnumProtocols(IntPtr protocols,IntPtr buffer,ref uint bytes,out int error);
    [DllImport("ws2_32.dll")] static extern int WSCEnumProtocols32(IntPtr protocols,IntPtr buffer,ref uint bytes,out int error);
    static void Winsock() { Catalog("x64",WSCEnumProtocols); Catalog("x86",WSCEnumProtocols32); }
    static void Catalog(string arch,Wsc fn)
    {
        uint len=0; int error;
        int ret=fn(IntPtr.Zero,IntPtr.Zero,ref len,out error);
        if(ret==0 && len==0) { D(arch+" entries=0"); return; }
        if(ret!=-1 || error!=10055 || len==0 || len>4*1024*1024) { D(arch+" sizing error="+error); throw new InvalidOperationException(); }
        IntPtr buf=Marshal.AllocHGlobal((int)len); uint capacity=len;
        try {
            int n=fn(IntPtr.Zero,buf,ref len,out error);
            int size=Marshal.SizeOf(typeof(Proto));
            if(n<0 || (long)n*size>capacity || len>capacity) { D(arch+" enum error="+error); throw new InvalidOperationException(); }
            var entries = new List<Proto>(); var ids=new HashSet<uint>();
            for(int i=0;i<n;i++) { Proto p=(Proto)Marshal.PtrToStructure(IntPtr.Add(buf,i*size),typeof(Proto)); entries.Add(p); ids.Add(p.catalog); }
            bool missing=false, tcp4=false, tcp6=false; int layered=0;
            foreach(var p in entries) {
                if(p.chainLength>1) layered++;
                if(p.chainLength<0 || p.chainLength>7) missing=true;
                else if(p.chainLength>1) for(int j=0;j<p.chainLength;j++) if(!ids.Contains(p.chain[j])) missing=true;
                if(p.socket==1 && p.protocol==6 && p.chainLength==1) { tcp4 |= p.family==2; tcp6 |= p.family==23; }
                D(arch+" id="+p.catalog+" provider="+p.provider+" family="+p.family+" socket="+p.socket+" protocol="+p.protocol+" chainLength="+p.chainLength+" name="+Safe(p.name));
            }
            D(arch+" entries="+n+" layered="+layered+" chain_reference_missing="+missing+" base_tcp4="+tcp4+" base_tcp6="+tcp6);
            if(missing || !tcp4 || !tcp6) D("REVIEW: каталог требует проверки; не доказательство причины 10054.");
        } finally { Marshal.FreeHGlobal(buf); }
    }
    // ND-001 A05: Windows SDK 10.0.26100.0 x64 compile-only assertions
    // establish RASCONNW size=1388 and native pack-4 offsets. Validate the
    // CLR projection at runtime BEFORE making a RAS API call.
    [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode, Pack=4)]
    struct RasConn {
        public uint size; public IntPtr handle;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst=257)] public string entry;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst=17)] public string deviceType;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst=129)] public string deviceName;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst=260)] public string phonebook;
        public uint subEntry; public Guid guid; public uint flags;
        public uint luidLow; public int luidHigh; public Guid correlation;
    }
    [DllImport("rasapi32.dll",CharSet=CharSet.Unicode)] static extern uint RasEnumConnectionsW(IntPtr buffer,ref uint bytes,out uint count);
    [DllImport("iphlpapi.dll")] static extern uint ConvertInterfaceLuidToIndex(ref ulong luid,out uint index);
    static void RequireRasLayout()
    {
        Type t=typeof(RasConn);
        if(!Environment.Is64BitProcess || Marshal.SizeOf(t)!=1388)
            throw new InvalidOperationException("RASCONNW x64 ABI size mismatch");
        string[] fields={"size","handle","entry","deviceType","deviceName","phonebook","subEntry","guid","flags","luidLow","luidHigh","correlation"};
        int[] offsets={0,4,12,526,560,818,1340,1344,1360,1364,1368,1372};
        for(int i=0;i<fields.Length;i++)
            if(Marshal.OffsetOf(t,fields[i]).ToInt64()!=offsets[i])
                throw new InvalidOperationException("RASCONNW x64 ABI offset mismatch");
    }
    static void Ras()
    {
        RequireRasLayout();
        if(!Running("RasMan")) { D("RasMan not already running; no activation"); throw new InvalidOperationException(); }
        int size=Marshal.SizeOf(typeof(RasConn));
        uint bytes=(uint)size,count,capacity=(uint)size;
        IntPtr buf=Marshal.AllocHGlobal(size);
        try {
            Marshal.WriteInt32(buf,size);
            uint code=RasEnumConnectionsW(buf,ref bytes,out count);
            if(code==603 && bytes>size && bytes<=1024*1024) {
                Marshal.FreeHGlobal(buf); buf=IntPtr.Zero; capacity=bytes; buf=Marshal.AllocHGlobal((int)capacity);
                Marshal.WriteInt32(buf,size); code=RasEnumConnectionsW(buf,ref bytes,out count);
            }
            Check(code,"RasEnumConnections");
            if(bytes>capacity || (long)count*size>bytes || (long)count*size>capacity)
                throw new InvalidOperationException("RAS buffer length");
            int pppoe=0;
            for(int i=0;i<count;i++) {
                var c=(RasConn)Marshal.PtrToStructure(IntPtr.Add(buf,i*size),typeof(RasConn));
                bool isPppoe=String.Equals(c.deviceType,"pppoe",StringComparison.OrdinalIgnoreCase);
                if(isPppoe) pppoe++;
                ulong luid=((ulong)(uint)c.luidHigh<<32)|c.luidLow; uint index;
                uint r=ConvertInterfaceLuidToIndex(ref luid,out index);
                D("RAS entry type="+(isPppoe?"PPPoE":Safe(c.deviceType))+" IF="+(r==0?index.ToString():"UNKNOWN")+" (enumerated, not active-state proof)");
            }
            D("RAS visible_connections="+count+" PPPoE_entries="+pppoe);
        } finally { if(buf!=IntPtr.Zero) Marshal.FreeHGlobal(buf); }
    }
    static int SelfTest()
    {
        try { RequireRasLayout(); } catch { return 1; }
        const string ns="http://schemas.microsoft.com/powershell/2004/04";
        if(!IsProgressOnly("#< CLIXML\n<Objs xmlns=\""+ns+"\"><Obj S=\"progress\" /></Objs>") || IsProgressOnly("#< CLIXML\n<Objs xmlns=\""+ns+"\"><S S=\"error\">error</S></Objs>") || IsProgressOnly("not XML"))return 1;
        if(CollectorProtocol.Parse("STATUS=OK\n","",0,false).Complete ||
            !CollectorProtocol.Parse("D|CONTROL\nSTATUS=OK\n","",0,false).Complete ||
            CollectorProtocol.Parse("D|CONTROL\nSTATUS=OK\nD|EXTRA\n","",0,false).Complete)return 1;
        if(Marshal.SizeOf(typeof(Proto))!=628 || Safe("vless://secret")!="[redacted]" || Safe("192.0.2.1")!="[redacted]" || Safe("klim6.sys")!="klim6.sys") return 1;
        var r=Run(Path.Combine(Environment.SystemDirectory,"cmd.exe"),"/d /c exit 7",null,"TEST",3);
        if(r.Ok || !r.Text.Contains("UNKNOWN"))return 1;
        r=Run(Path.Combine(Environment.SystemDirectory,"cmd.exe"),"/d /c echo STATUS=OK",null,"TEST",3);
        if(r.Ok || !r.Text.Contains("EMPTY"))return 1;
        cancelled=true; r=Run(Path.Combine(Environment.SystemDirectory,"WindowsPowerShell","v1.0","powershell.exe"),"-NoProfile -NonInteractive -Command Start-Sleep 30",null,"TEST",1); cancelled=false;
        if(r.Ok || !r.Text.Contains("cancelled before process start"))return 1;
        r=Run(Path.Combine(Environment.SystemDirectory,"WindowsPowerShell","v1.0","powershell.exe"),"-NoProfile -NonInteractive -Command Start-Sleep 30",null,"TEST",1);
        if(r.Ok || cancelled || !r.Text.Contains("timeout"))return 1;
        r=Run(Path.Combine(Environment.SystemDirectory,"WindowsPowerShell","v1.0","powershell.exe"),
            PowerShellArgs("$ErrorActionPreference='Stop'; Write-Output \"D|CONTROL\"; Write-Output 'STATUS=OK'"), null, "TEST",10);
        if(!r.Ok || !r.Text.Contains("CONTROL")) {Console.WriteLine(r.Text);return 1;}
        Console.WriteLine("SELFTEST PASS: ABI size, privacy, missing marker, completion marker, cancel/timeout");
        return 0;
    }
}

// BEGIN ND001 COLLECTOR PROTOCOL (pure data; no Windows commands or IO)
internal static class CollectorProtocol
{
    const int OutCap=600000, ErrCap=65536, RowCap=8192, LineCap=4096;
    const string PsNs="http://schemas.microsoft.com/powershell/2004/04";
    internal sealed class Outcome
    {
        public readonly bool Complete, ProgressOnly;
        public readonly string Reason;
        public readonly string[] Rows;
        public Outcome(bool complete,string reason,string[] rows,bool progressOnly)
        {Complete=complete;Reason=reason;Rows=rows;ProgressOnly=progressOnly;}
    }
    static Outcome Empty(string reason) { return new Outcome(false,reason,new string[0],false); }
    static Outcome Partial(string reason,List<string> rows,bool progress)
    {return new Outcome(false,reason,rows.ToArray(),progress);}
    static bool CleanLine(string s)
    {
        foreach(char c in s)
        {
            var cat=Char.GetUnicodeCategory(c);
            if(Char.IsControl(c) || cat==System.Globalization.UnicodeCategory.Format || Char.IsSurrogate(c))return false;
        }
        return true;
    }
    internal static Outcome Parse(string stdout,string stderr,int exitCode,bool stderrTruncated)
    {
        stdout=stdout??"";stderr=stderr??"";
        if(stdout.Length>OutCap)return Empty("STDOUT_LIMIT");
        string[] lines=stdout.Replace("\r\n","\n").Split('\n');
        int count=lines.Length;if(count>0 && lines[count-1].Length==0)count--;
        var rows=new List<string>();bool end=false,unknown=false;
        for(int i=0;i<count;i++)
        {
            string line=lines[i];
            // Unexpected, ambiguous, or out-of-bounds framing invalidates all rows.
            if(end || line.Length==0 || line.Length>LineCap || !CleanLine(line))return Empty("FRAMING");
            if(line.StartsWith("D|",StringComparison.Ordinal))
            {
                if(line.Length<=2 || rows.Count>=RowCap)return Empty("FRAMING");
                rows.Add(line.Substring(2));
            }
            else if(line=="STATUS=OK")
            {
                if(unknown)return Empty("FRAMING");
                end=true;
            }
            else if(line=="STATUS=UNKNOWN" || line.StartsWith("STATUS=UNKNOWN ",StringComparison.Ordinal))unknown=true;
            else return Empty("FRAMING");
        }
        bool progress=!stderrTruncated && IsProgressOnly(stderr);
        if(stderrTruncated || stderr.Length>ErrCap || (!String.IsNullOrWhiteSpace(stderr) && !progress))return Partial("STDERR",rows,false);
        if(exitCode!=0)return Partial("EXIT_NONZERO",rows,progress);
        if(unknown)return Partial("REPORTED_UNKNOWN",rows,progress);
        if(!end)return Partial("MISSING_COMPLETION",rows,progress);
        if(rows.Count==0)return Partial("EMPTY",rows,progress);
        // COLLECTED is a transport/coverage status only: not a finding of a healthy network.
        return new Outcome(true,"COLLECTED",rows.ToArray(),progress);
    }
    internal static bool IsProgressOnly(string input)
    {
        if(String.IsNullOrWhiteSpace(input) || input.Length>ErrCap)return false;
        string s=input.Trim().TrimStart('\uFEFF').TrimStart();
        if(!s.StartsWith("#< CLIXML",StringComparison.Ordinal))return false;
        s=s.Substring(9).Trim();
        try
        {
            var doc=new XmlDocument();doc.XmlResolver=null;
            using(var sr=new StringReader(s))
            using(var xr=XmlReader.Create(sr,new XmlReaderSettings{DtdProcessing=DtdProcessing.Prohibit,XmlResolver=null,MaxCharactersInDocument=ErrCap}))doc.Load(xr);
            if(doc.DocumentElement==null || doc.DocumentElement.LocalName!="Objs" || doc.DocumentElement.NamespaceURI!=PsNs)return false;
            int n=0;
            foreach(XmlNode child in doc.DocumentElement.ChildNodes)
            {
                if(child.NodeType==XmlNodeType.Whitespace || child.NodeType==XmlNodeType.SignificantWhitespace)continue;
                var e=child as XmlElement;
                if(e==null || e.NamespaceURI!=PsNs || (e.LocalName!="Obj" && e.LocalName!="S") || e.GetAttribute("S")!="progress")return false;
                foreach(XmlNode descendant in e.GetElementsByTagName("*"))
                {
                    var de=descendant as XmlElement;
                    if(de!=null && de.HasAttribute("S") && de.GetAttribute("S")!="progress")return false;
                    if(de!=null && de.NamespaceURI==PsNs && de.LocalName=="T" && de.InnerText.IndexOf("ErrorRecord",StringComparison.Ordinal)>=0)return false;
                }
                n++;
            }
            return n>0;
        }
        catch {return false;}
    }
}
// END ND001 COLLECTOR PROTOCOL

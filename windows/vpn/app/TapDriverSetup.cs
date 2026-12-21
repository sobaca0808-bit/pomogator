using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Security.Cryptography;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;
using Microsoft.Win32;

namespace Pomogator.Vpn;

// The official MSI is distributed verbatim. It is installed only with explicit
// consent and Windows elevation, before arming TUN or capturing its baseline.
internal static class TapDriverSetup
{
    internal const string MsiName = "OpenVPN-2.7.10-I001-amd64.msi";
    internal const string MsiSha = "77B20C83628280422CA04D8979FF61E5871592283231B258EEC63AFD1E8F3BC3";
    internal const string ToolSha = "74C5A202DA94902CAE874B342C59DEE40F0D999A1A3A551730C557E54FCDAB9B";
    internal static string ToolPath => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),"OpenVPN","bin","tapctl.exe");
    private static string MsiPath => Path.Combine(AppContext.BaseDirectory,"drivers",MsiName);
    private static string Hash(Stream stream) => Convert.ToHexString(SHA256.HashData(stream));
    internal enum State { Ready, Missing, ExistingUnverified, Unknown }
    internal sealed record Status(State State, string Code);

    // Check staged compatible signed package, not whether an adapter is already present:
    // tapctl creates a new, session-owned device from a staged driver.
    internal static Status Inspect()
    {
        try
        {
            var openVpn = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),"OpenVPN");
            bool tool = File.Exists(ToolPath), verified = false;
            if (tool)
            {
                using var f = File.OpenRead(ToolPath);
                verified = Hash(f).Equals(ToolSha,StringComparison.OrdinalIgnoreCase);
            }
            // The signed 9.27.0 driver and catalog were independently
            // attested on the 0.4.10 Windows stand. Check the actual staged
            // bytes rather than guessing the localized published-INF syntax.
            const string driverHash="581DCAACE05D5C1AC9512457FF50565ACA5D904D2C209BD3FC369CA4D4A0D2B1";
            const string catalogHash="EE062E5EF2743CEAB10C64830E4CEFE52E35CC1ECE85947AC4E61DDD1C0B05F7";
            bool anyTap=false, supported=false, incompatible=false;
            bool Pinned(string name,string pin)
            {
                if(!File.Exists(name))return false;
                using var f=File.OpenRead(name);
                return Hash(f).Equals(pin,StringComparison.OrdinalIgnoreCase);
            }
            var repository=Path.Combine(Environment.SystemDirectory,"DriverStore","FileRepository");
            foreach(var dir in Directory.EnumerateDirectories(repository))
            {
                var driver=Path.Combine(dir,"tap0901.sys");
                var catalog=Path.Combine(dir,"tap0901.cat");
                if(!File.Exists(driver) && !File.Exists(catalog))continue;
                anyTap=true;
                if(Pinned(driver,driverHash) && Pinned(catalog,catalogHash))supported=true;
                else incompatible=true;
            }
            var systemDriver=Path.Combine(Environment.SystemDirectory,"drivers","tap0901.sys");
            if(File.Exists(systemDriver))
            {
                anyTap=true;
                if(!Pinned(systemDriver,driverHash))incompatible=true;
            }
            supported &= !incompatible;
            if (verified && supported) return new(State.Ready,"TAP_READY_9_27_0");
            // Do not repair/update another installed OpenVPN product, tool or TAP
            // package. A different installation needs separate user action.
            bool existing = Directory.Exists(openVpn);
            foreach (var view in new[]{RegistryView.Registry64, RegistryView.Registry32})
            {
                using var machine=RegistryKey.OpenBaseKey(RegistryHive.LocalMachine,view);
                using var uninstall=machine.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall");
                if(uninstall!=null)
                    foreach(var name in uninstall.GetSubKeyNames())
                    {
                        using var product=uninstall.OpenSubKey(name);
                        if(product?.GetValue("DisplayName") is string title && title.StartsWith("OpenVPN",StringComparison.OrdinalIgnoreCase))
                            existing=true;
                    }
            }
            if (tool || anyTap || existing)
                return new(State.ExistingUnverified,!tool?"TAP_TOOL_MISSING_EXISTING_INSTALL":!verified?"TAP_TOOL_HASH_MISMATCH":"TAP_DRIVER_PACKAGE_UNCONFIRMED");
            return new(State.Missing,"TAP_NOT_INSTALLED");
        }
        catch (Exception) { return new(State.Unknown,"TAP_INVENTORY_UNAVAILABLE"); }
    }

    internal static void RequireReady()
    {
        var status=Inspect();
        if(status.State!=State.Ready)
            throw new VpnError(status.Code+" · TAP-Windows6 не подготовлен. Установите драйвер из комплекта с согласия пользователя или выберите Wintun.");
    }

    // Native Windows trust provider, usable on Windows 10 without depending
    // on a particular PowerShell version. The pinned full-file hash binds
    // the installer to the independently validated official OpenVPN publisher.
    [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)]
    private struct TrustFile
    {
        public uint Size;
        [MarshalAs(UnmanagedType.LPWStr)] public string Path;
        public IntPtr File, Subject;
    }
    [StructLayout(LayoutKind.Sequential)]
    private struct TrustData
    {
        public uint Size;
        public IntPtr PolicyCallback, SipClient;
        public uint Ui, Revocation, Choice;
        public IntPtr FileInfo;
        public uint StateAction;
        public IntPtr StateData, Url;
        public uint Flags, UiContext;
        public IntPtr SignatureSettings;
    }
    [DllImport("wintrust.dll",ExactSpelling=true)]
    private static extern int WinVerifyTrust(IntPtr window,ref Guid action,ref TrustData data);

    private static void VerifyPublisher(string path)
    {
        var info=new TrustFile {Size=(uint)Marshal.SizeOf<TrustFile>(),Path=path};
        var ptr=Marshal.AllocHGlobal(Marshal.SizeOf<TrustFile>());
        try
        {
            Marshal.StructureToPtr(info,ptr,false);
            var data=new TrustData {
                Size=(uint)Marshal.SizeOf<TrustData>(),Ui=2,Revocation=1,Choice=1,
                FileInfo=ptr,StateAction=1,Flags=0x80,UiContext=1
            };
            var action=new Guid("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");
            int result;
            try {result=WinVerifyTrust(new IntPtr(-1),ref action,ref data);}
            finally {data.StateAction=2;_ = WinVerifyTrust(new IntPtr(-1),ref action,ref data);}
            if(result!=0)throw new VpnError("TAP_MSI_AUTHENTICODE_WINTRUST_0x"+unchecked((uint)result).ToString("X8"));
        }
        finally {Marshal.DestroyStructure<TrustFile>(ptr);Marshal.FreeHGlobal(ptr);}
    }

    internal static async Task<bool> EnsureAsync(Func<bool> consent,Action<string> log,CancellationToken token)
    {
        var status=await Task.Run(Inspect,token);
        log("TAP_SETUP "+status.Code);
        if(status.State==State.Ready)return true;
        if(status.State!=State.Missing)
            throw new VpnError(status.Code+" · Существующая установка TAP/OpenVPN не будет изменена автоматически. Выберите Wintun или согласуйте восстановление драйвера.");
        if(!consent()){log("TAP_SETUP USER_DECLINED");return false;}
        token.ThrowIfCancellationRequested();
        if(!File.Exists(MsiPath))throw new VpnError("TAP_MSI_MISSING · Распакуйте архив полностью, включая папку drivers.");
        // The UI performs no privileged installation itself. The consented
        // elevated child stages exact bytes under Program Files before trust
        // verification and Windows Installer, never in a user-writable folder.
        using(var initial=File.OpenRead(MsiPath))
            if(!Hash(initial).Equals(MsiSha,StringComparison.OrdinalIgnoreCase))
                throw new VpnError("TAP_MSI_HASH_MISMATCH");
        token.ThrowIfCancellationRequested();
        int exit;
        if(TunWindows.Administrator())
        {
            // Already elevated (including test runner). Do not invoke a second
            // shell elevation or a second windowless WPF startup.
            log("TAP_SETUP ALREADY_ELEVATED");
            exit=await InstallElevated(Environment.ProcessId,log);
        }
        else
        {
            var start=new ProcessStartInfo(Environment.ProcessPath!) {
                UseShellExecute=true,Verb="runas",WorkingDirectory=AppContext.BaseDirectory
            };
            start.ArgumentList.Add("--tap-setup-admin");
            start.ArgumentList.Add(Environment.ProcessId.ToString());
            Process? installer;
            try{installer=await Task.Run(()=>Process.Start(start));}
            catch(Win32Exception error) when(error.NativeErrorCode==1223){log("TAP_SETUP UAC_DECLINED");return false;}
            using var p=installer??throw new VpnError("TAP_MSI_START_FAILED");
            log("TAP_SETUP ELEVATED_WORKER_STARTED");
            await p.WaitForExitAsync();
            exit=p.ExitCode;
        }
        log("TAP_SETUP MSI_WORKER_EXIT="+exit+" HEX=0x"+unchecked((uint)exit).ToString("X8"));
        if(exit is 3010 or 1641)throw new VpnError("TAP_SETUP_REBOOT_REQUIRED · Перезагрузите Windows перед подключением.");
        if(exit!=0 && exit!=65009)throw new VpnError("TAP_MSI_FAILED_"+exit+" (0x"+unchecked((uint)exit).ToString("X8")+")");
        log(exit==65009?"TAP_SETUP READY_WITHOUT_INSTALL":"TAP_SETUP MSI_SHA256_OK AUTHENTICODE_OPENVPN_VALID MSI_EXIT=0");
        token.ThrowIfCancellationRequested();
        for(int i=0;i<20;i++)
        {
            status=await Task.Run(Inspect,token);
            if(status.State==State.Ready){log("TAP_SETUP "+status.Code);return true;}
            await Task.Delay(250,token);
        }
        throw new VpnError("TAP_SETUP_POSTCHECK_"+status.Code);
    }
    internal static async Task<int> InstallElevated(int parent,Action<string>? log=null)
    {
        if(!TunWindows.Administrator() || !TunWindows.SupportsWindows)return 65001;
        try
        {
            using var caller=Process.GetProcessById(parent);
            if(caller.HasExited || !string.Equals(caller.MainModule?.FileName,Environment.ProcessPath,StringComparison.OrdinalIgnoreCase))return 65002;
        }
        catch(Exception){return 65002;}
        var current=Inspect();
        if(current.State==State.Ready)return 65009;
        if(current.State!=State.Missing)return 65003;
        // A random new subdirectory below the protected Program Files root:
        // standard users cannot replace the verified package between validation
        // and msiexec. Never read or remove pre-existing content here.
        string? staged=null, dir=null, installerLog=null;
        bool ownedDir=false;
        try
        {
            var pf=Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
            if(string.IsNullOrEmpty(pf) || !Directory.Exists(pf) || (File.GetAttributes(pf)&FileAttributes.ReparsePoint)!=0)return 65004;
            dir=Path.Combine(pf,"PomogatorTapSetup-"+Guid.NewGuid().ToString("N"));
            if(Directory.Exists(dir))return 65004;
            Directory.CreateDirectory(dir);
            ownedDir=true;
            staged=Path.Combine(dir,MsiName);
            using(var src=new FileStream(MsiPath,FileMode.Open,FileAccess.Read,FileShare.Read))
            using(var dst=new FileStream(staged,FileMode.CreateNew,FileAccess.Write,FileShare.None))
                await src.CopyToAsync(dst);
            using(var file=File.OpenRead(staged))
                if(!Hash(file).Equals(MsiSha,StringComparison.OrdinalIgnoreCase))return 65005;
            log?.Invoke("TAP_SETUP STAGED_HASH_OK");
            // Trust provider works on the admin-only copy; Windows performs
            // its own signed-driver checks during standard MSI installation.
            try {await Task.Run(()=>VerifyPublisher(staged));}
            catch(VpnError error)
            {
                var m=Regex.Match(error.Message,@"^TAP_MSI_AUTHENTICODE_WINTRUST_0x([0-9A-F]{8})$");
                return m.Success && uint.TryParse(m.Groups[1].Value,System.Globalization.NumberStyles.HexNumber,null,out var hr)?unchecked((int)hr):65006;
            }
            log?.Invoke("TAP_SETUP WINTRUST_OK");
            if(Inspect().State!=State.Missing)return 65003;
            var start=new ProcessStartInfo(Path.Combine(Environment.SystemDirectory,"msiexec.exe")) {
                UseShellExecute=false,CreateNoWindow=true,WorkingDirectory=Environment.SystemDirectory
            };
            installerLog=Path.Combine(dir,"install.log");
            start.Arguments="/i \""+staged+"\" /qn /norestart ADDLOCAL=OpenVPN,Drivers,Drivers.TAPWindows6 INSTALLDIR=\""+Path.Combine(pf,"OpenVPN")+"\" /L*v \""+installerLog+"\"";
            log?.Invoke("TAP_SETUP MSI_START");
            using var p=Process.Start(start);
            if(p==null)return 65007;
            log?.Invoke("TAP_SETUP MSI_PID="+p.Id);
            await p.WaitForExitAsync();
            log?.Invoke("TAP_SETUP MSI_PROCESS_EXIT="+p.ExitCode);
            return p.ExitCode;
        }
        catch(Exception){return 65008;}
        finally
        {
            if(ownedDir)
            {
                try{if(staged!=null && File.Exists(staged))File.Delete(staged);}catch{}
                try{if(installerLog!=null && File.Exists(installerLog))File.Delete(installerLog);}catch{}
                try{if(dir!=null && Directory.Exists(dir))Directory.Delete(dir,false);}catch{}
            }
        }
    }

}

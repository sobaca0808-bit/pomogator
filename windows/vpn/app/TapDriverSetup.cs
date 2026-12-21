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

    // Check staged compatible INF, not whether an adapter is already present:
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
            bool anyTap = false, supported = false;
            foreach (var path in Directory.EnumerateFiles(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows),"INF"),"oem*.inf"))
            {
                var info = new FileInfo(path);
                if (info.Length > 16*1024*1024) return new(State.Unknown,"TAP_INF_TOO_LARGE");
                var inf = File.ReadAllText(path);
                if (!Regex.IsMatch(inf,@"(?im)^\s*%[^%\r\n]+%\s*=\s*[^,\r\n]+,\s*(?:root\\)?tap0901\s*(?:;[^\r\n]*)?$")) continue;
                anyTap = true;
                if (Regex.IsMatch(inf,@"(?im)^\s*DriverVer\s*=\s*[^,\r\n]+,\s*9\.27\.0(?:\.0)?\s*(?:;[^\r\n]*)?$")) supported = true;
            }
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
                return new(State.ExistingUnverified,!tool?"TAP_TOOL_MISSING_EXISTING_INSTALL":!verified?"TAP_TOOL_HASH_MISMATCH":"TAP_DRIVER_VERSION_UNCONFIRMED");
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
        // The Windows MSI trust provider needs unrestricted access while
        // evaluating the signature. Verify the pinned bytes both before the
        // trust check and again under a deny-write/delete lock for installation.
        using(var initial=File.OpenRead(MsiPath))
            if(!Hash(initial).Equals(MsiSha,StringComparison.OrdinalIgnoreCase))
                throw new VpnError("TAP_MSI_HASH_MISMATCH");
        await Task.Run(()=>VerifyPublisher(MsiPath),token);
        using var file=new FileStream(MsiPath,FileMode.Open,FileAccess.Read,FileShare.Read);
        if(!Hash(file).Equals(MsiSha,StringComparison.OrdinalIgnoreCase))
            throw new VpnError("TAP_MSI_HASH_MISMATCH_AFTER_SIGNATURE");
        log("TAP_SETUP MSI_SHA256_OK AUTHENTICODE_OPENVPN_VALID");
        token.ThrowIfCancellationRequested();
        status=await Task.Run(Inspect,token);
        if(status.State==State.Ready)return true;
        if(status.State!=State.Missing)throw new VpnError("TAP_SETUP_CHANGED · Установка не изменена.");
        var start=new ProcessStartInfo(Path.Combine(Environment.SystemDirectory,"msiexec.exe")) {
            UseShellExecute=true,Verb="runas",WorkingDirectory=Environment.SystemDirectory
        };
        foreach(var arg in new[]{"/i",MsiPath,"/passive","/norestart","ADDLOCAL=OpenVPN,Drivers,Drivers.TAPWindows6",
            "INSTALLDIR="+Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),"OpenVPN")})
            start.ArgumentList.Add(arg);
        Process? installer;
        try{installer=await Task.Run(()=>Process.Start(start));}
        catch(Win32Exception error) when(error.NativeErrorCode==1223){log("TAP_SETUP UAC_DECLINED");return false;}
        using var p=installer??throw new VpnError("TAP_MSI_START_FAILED");
        // Do not forcibly terminate Windows Installer mid-transaction, and do
        // not begin TUN if the user cancelled while installation was running.
        await p.WaitForExitAsync();
        log("TAP_SETUP MSI_EXIT="+p.ExitCode);
        if(p.ExitCode is 3010 or 1641)throw new VpnError("TAP_SETUP_REBOOT_REQUIRED · Перезагрузите Windows перед подключением.");
        if(p.ExitCode!=0)throw new VpnError("TAP_MSI_FAILED_"+p.ExitCode);
        token.ThrowIfCancellationRequested();
        for(int i=0;i<20;i++)
        {
            status=await Task.Run(Inspect,token);
            if(status.State==State.Ready){log("TAP_SETUP "+status.Code);return true;}
            await Task.Delay(250,token);
        }
        throw new VpnError("TAP_SETUP_POSTCHECK_"+status.Code);
    }
}

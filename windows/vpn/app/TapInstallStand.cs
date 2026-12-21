#if TUN_AB_UI
using System.IO;
using System.Net;
namespace Pomogator.Vpn;
internal static class TapInstallStand
{
    internal static async Task<int> Run(string report)
    {
        void Log(string value)=>File.AppendAllText(report,value+Environment.NewLine);
        try
        {
            if(Environment.GetEnvironmentVariable("GITHUB_ACTIONS")!="true" || !TunWindows.Administrator())
                throw new InvalidOperationException("Only elevated disposable stand");
            var status=TapDriverSetup.Inspect();
            Log("BEFORE "+status.Code);
            if(status.State!=TapDriverSetup.State.Missing)throw new InvalidOperationException("Not a clean stand");
            var peer=IPAddress.Parse("1.1.1.1");
            var legacy=new TunRecovery(Guid.NewGuid(),peer.ToString(),TunWindows.Capture(peer),DeviceLaunchAttempted:true,UseTap:true);
            if(!TunWindows.Clean(legacy))throw new InvalidOperationException("Legacy empty session not proven clean");
            Log("LEGACY_NO_DEVICE_CLEAN=True");
            var declined=await TapDriverSetup.EnsureAsync(()=>false,Log,CancellationToken.None);
            if(declined || TapDriverSetup.Inspect().State!=TapDriverSetup.State.Missing || File.Exists(LocalData.TunRecovery))
                throw new InvalidOperationException("Decline changed state");
            Log("DECLINE_NO_INSTALL=True");
            var accepted=await TapDriverSetup.EnsureAsync(()=>true,Log,CancellationToken.None);
            if(!accepted || TapDriverSetup.Inspect().State!=TapDriverSetup.State.Ready || File.Exists(LocalData.TunRecovery))
                throw new InvalidOperationException("Installation insufficient");
            Log("INSTALL_READY=True");
            bool called=false;
            if(!await TapDriverSetup.EnsureAsync(()=>{called=true;return false;},Log,CancellationToken.None)||called)
                throw new InvalidOperationException("Repeated preflight prompted");
            Log("REPEAT_NO_INSTALL=True");
            if(TunWindows.Clean(legacy))throw new InvalidOperationException("Legacy ambiguity not rejected with installed device");
            Log("LEGACY_EXISTING_DEVICE_REFUSED=True");
            Log("TAP_INSTALL_STAND_PASS");
            return 0;
        }
        catch(Exception ex){Log("TAP_INSTALL_STAND_FAIL "+ex.GetType().Name+" "+ex.Message);return 1;}
    }
}
#endif

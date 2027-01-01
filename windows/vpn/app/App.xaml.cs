using System.IO;
using System.Windows;

namespace Pomogator.Vpn;

public partial class App : Application
{
    private FileStream? instance;

    protected override async void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        if(e.Args.Length==2 && e.Args[0]=="--tap-setup-admin")
        {
            if(int.TryParse(e.Args[1],out var caller) && caller>0)
                Shutdown(await TapDriverSetup.InstallElevated(caller));
            else Shutdown(65002);
            return;
        }
        if (e.Args.Length == 3 && e.Args[0] == "--tun-helper")
        {
            if (Guid.TryParseExact(e.Args[1], "N", out var id) && int.TryParse(e.Args[2], out var parent) && parent > 0)
                Shutdown(await TunSession.RunWorker(id, parent));
            else Shutdown(1);
            return;
        }
#if TUN_AB_UI
        if(e.Args.Length==2 && e.Args[0]=="--wfp006-stand")
        {
            ShutdownMode=ShutdownMode.OnExplicitShutdown;
            Shutdown(await Wfp006Stand.Run(e.Args[1]));
            return;
        }
        if(e.Args.Length==2 && e.Args[0]=="--tap-install-stand")
        {
            ShutdownMode=ShutdownMode.OnExplicitShutdown;
            Shutdown(await TapInstallStand.Run(e.Args[1]));
            return;
        }
#endif
        try { instance = LocalData.Lock(); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            MessageBox.Show("Приложение уже открыто или папка настроек недоступна.", "ПОМОГАТОР VPN");
            Shutdown();
            return;
        }
        var window = new MainWindow { StartInTray = e.Args.Contains("--tray", StringComparer.OrdinalIgnoreCase) };
        MainWindow = window;
        window.Show();
#if TUN_AB_UI
        if(e.Args.Length==2&&e.Args[0]=="--ab-ui")
        {
            ShutdownMode=ShutdownMode.OnExplicitShutdown;
            // Loaded has installed the real WPF window and tray. No model-only test.
            await window.Dispatcher.InvokeAsync(()=>{},System.Windows.Threading.DispatcherPriority.ApplicationIdle);
            var code=await TunAbFixture.Run(window,e.Args[1]);
            window.Close();
            Shutdown(code);
        }
#endif
    }

    protected override void OnExit(ExitEventArgs e)
    {
        instance?.Dispose();
        base.OnExit(e);
    }
}


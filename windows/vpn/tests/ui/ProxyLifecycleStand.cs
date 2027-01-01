using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Text.Json;
using Microsoft.Win32;
using Pomogator.Vpn;

internal static class ProxyLifecycleStand
{
    private static void Gate()
    {
        if (!OperatingSystem.IsWindows() || Environment.GetEnvironmentVariable("GITHUB_ACTIONS") != "true")
            throw new InvalidOperationException("Disposable Windows CI only.");
    }

    private static void Check(bool condition, string description)
    {
        if (!condition) throw new InvalidOperationException(description);
        Console.WriteLine("PASS " + description);
    }

    private static void Refuses(Action action, string description)
    {
        try { action(); }
        catch (VpnError) { Check(true, description); return; }
        throw new InvalidOperationException("Expected refusal: " + description);
    }

    private static string Snapshot()
    {
        using var root = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Internet Settings");
        using var connections = root?.OpenSubKey("Connections");
        return JsonSerializer.Serialize(new {
            lan = new WinInet().Read(), effective = WinInet.ReadEffective(),
            enable = root?.GetValue("ProxyEnable"), server = root?.GetValue("ProxyServer"),
            bypass = root?.GetValue("ProxyOverride"), pac = root?.GetValue("AutoConfigURL"),
            lanBytes = connections?.GetValue("DefaultConnectionSettings"), savedBytes = connections?.GetValue("SavedLegacySettings")
        });
    }

    private static async Task IdleWindow(string exe, int seconds, string label)
    {
        var before = Snapshot();
        var recovery = File.Exists(LocalData.Recovery) ? File.ReadAllBytes(LocalData.Recovery) : null;
        using var app = Process.Start(new ProcessStartInfo(exe) {
            WorkingDirectory = Path.GetDirectoryName(exe)!, UseShellExecute = false
        }) ?? throw new InvalidOperationException("Cannot launch production EXE");
        try
        {
            var limit = Stopwatch.StartNew();
            while (limit.Elapsed < TimeSpan.FromSeconds(30))
            {
                app.Refresh();
                if (app.HasExited) throw new InvalidOperationException("GUI exited before ready");
                if (app.MainWindowHandle != IntPtr.Zero && app.MainWindowTitle.StartsWith("ПОМОГАТОР VPN 0.4.12"))
                    break;
                await Task.Delay(250);
            }
            Check(app.MainWindowHandle != IntPtr.Zero && app.MainWindowTitle.StartsWith("ПОМОГАТОР VPN 0.4.12"), label + " production GUI visible");
            for (int i = 0; i < seconds; i++)
            {
                app.Refresh();
                if (app.HasExited || Snapshot() != before) throw new InvalidOperationException(label + " idle proxy changed");
                if (recovery == null ? File.Exists(LocalData.Recovery) :
                    !File.Exists(LocalData.Recovery) || !File.ReadAllBytes(LocalData.Recovery).SequenceEqual(recovery))
                    throw new InvalidOperationException(label + " idle recovery changed");
                await Task.Delay(1000);
            }
            Check(Snapshot() == before, label + $" idle {seconds}s unchanged");
            Check(app.CloseMainWindow(), label + " ordinary window close");
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
            await app.WaitForExitAsync(timeout.Token);
            Check(app.ExitCode == 0 && Snapshot() == before, label + " close unchanged");
        }
        finally { if (!app.HasExited) { app.Kill(); await app.WaitForExitAsync(); } }
    }

    internal static void CrashChild(string ready)
    {
        Gate();
        using var guard = LocalData.Lock();
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var sys = new SystemProxy();
        sys.Enable(((IPEndPoint)listener.LocalEndpoint).Port, Environment.ProcessId, Console.WriteLine);
        File.WriteAllText(ready, "armed");
        Thread.Sleep(TimeSpan.FromMinutes(2)); // parent terminates this disposable process only
        sys.Restore(log: Console.WriteLine);
    }

    internal static async Task Run(string exe)
    {
        Gate();
        Check(RasProxyScope.Active() == null, "stand has LAN only; actual PPPoE not tested");
        var win = new WinInet();
        var initial = win.Read();
        Check(!initial.InUse && !File.Exists(LocalData.Recovery) && !File.Exists(LocalData.TunRecovery), "clean baseline (no user proxy/recovery)");
        var fixture = new ProxyState(ProxyState.Direct, "127.0.0.1:58939", "", "");
        var other = new ProxyState(ProxyState.Direct | ProxyState.ExplicitProxy, "127.0.0.1:58938", "", "");
        try
        {
            win.Write(fixture);
            Check(win.Read() == fixture, "disabled stale address fixture");
            await IdleWindow(exe, 3, "clean startup");
            var bad = ProxyControl.Prepare(win, 58937) with { Before = other };
            LocalData.Save(LocalData.Recovery, bad);
            await IdleWindow(exe, 60, "stale invalid recovery");
            var badBaseline = Snapshot();
            Refuses(() => new SystemProxy().Restore(true), "unsafe active before state refused");
            Check(Snapshot() == badBaseline && File.Exists(LocalData.Recovery), "invalid record retained, zero writes");
            File.Delete(LocalData.Recovery); // only our synthetic DPAPI fixture
            using var reservation = new TcpListener(IPAddress.Loopback, 0);
            reservation.Start();
            int unused = ((IPEndPoint)reservation.LocalEndpoint).Port;
            reservation.Stop();
            Refuses(() => new SystemProxy().Enable(unused, Environment.ProcessId, Console.WriteLine), "dead listener refused");
            Check(win.Read() == fixture && !File.Exists(LocalData.Recovery), "no proxy changes with failed listener");
            using var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            int port = ((IPEndPoint)listener.LocalEndpoint).Port;
            Refuses(() => new SystemProxy().Enable(port, int.MaxValue, Console.WriteLine), "foreign listener PID refused");
            var sys = new SystemProxy();
            sys.Enable(port, Environment.ProcessId, Console.WriteLine);
            Check(sys.Active && sys.HasRecovery && win.Read().Server == $"127.0.0.1:{port}" &&
                WinInet.ReadEffective().InUse, "owned real TCP listener enabled");
            Check(sys.Restore(log: Console.WriteLine) == RestoreResult.Restored && win.Read() == fixture &&
                !sys.HasRecovery, "normal restore exact");
            Check(sys.Restore() == RestoreResult.AlreadyRestored, "idempotent restore");
            sys.Enable(port, Environment.ProcessId, Console.WriteLine);
            win.Write(other);
            Check(sys.Restore(log: Console.WriteLine) == RestoreResult.ChangedElsewhere &&
                win.Read() == other && !sys.HasRecovery, "foreign proxy preserved");
            await IdleWindow(exe, 3, "foreign proxy startup");
            win.Write(fixture);
            LocalData.Save(LocalData.Recovery, ProxyControl.Prepare(win, port));
            var stale = Snapshot();
            Check(new SystemProxy().Restore(true) == RestoreResult.AlreadyRestored &&
                Snapshot() == stale && !File.Exists(LocalData.Recovery), "already repaired record clears without write");

            // Raw manual disable must never be undone by stale cached WinINet.
            sys.Enable(port, Environment.ProcessId, Console.WriteLine);
            using (var registry = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Internet Settings", true)!)
                registry.SetValue("ProxyEnable", 0, RegistryValueKind.DWord);
            var manual = Snapshot();
            try { new SystemProxy().Restore(true, Console.WriteLine); }
            catch (VpnError) { Check(File.Exists(LocalData.Recovery), "inconsistent raw setting retains recovery"); }
            using (var registry = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Internet Settings")!)
                Check(registry.GetValue("ProxyEnable") is 0, "external manual disable not re-enabled");
            Check(Snapshot() == manual, "external manual disable not overwritten");
            if (File.Exists(LocalData.Recovery)) File.Delete(LocalData.Recovery); // test-owned marker
            win.Write(fixture);
            sys = new SystemProxy();

            // A real process arms the persisted production recovery and dies. The
            // application must not perform an automatic restore on restart.
            string ready = Path.Combine(Path.GetTempPath(), "pmt-0412-" + Guid.NewGuid().ToString("N"));
            var launch = new ProcessStartInfo(Environment.ProcessPath!) { UseShellExecute = false };
            launch.ArgumentList.Add("--proxy-crash"); launch.ArgumentList.Add(ready);
            using (var child = Process.Start(launch) ?? throw new InvalidOperationException("Crash fixture launch"))
            {
                try
                {
                    var clock = Stopwatch.StartNew();
                    while (!File.Exists(ready) && !child.HasExited && clock.Elapsed < TimeSpan.FromSeconds(20))
                        await Task.Delay(100);
                    Check(File.Exists(ready) && !child.HasExited && File.Exists(LocalData.Recovery), "crash transaction armed");
                    child.Kill();
                    await child.WaitForExitAsync();
                }
                finally
                {
                    if (!child.HasExited) { child.Kill(); await child.WaitForExitAsync(); }
                    File.Delete(ready);
                }
            }
            await IdleWindow(exe, 3, "crash recovery startup");
            Check(new SystemProxy().Restore(true, Console.WriteLine) == RestoreResult.Restored &&
                win.Read() == fixture && !File.Exists(LocalData.Recovery), "explicit crash recovery exact");

            // Actual ordinary HTTPS through a locally owned Xray HTTP proxy.
            // Test only the WinINet proxy path; no user VLESS secret or TUN change.
            int proxyPort = Xray.FreePort();
            string config = JsonSerializer.Serialize(new {
                inbounds = new[] { new { listen = "127.0.0.1", protocol = "http", port = proxyPort } },
                outbounds = new[] { new { protocol = "freedom" } }
            });
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(40));
            using (var xray = await Xray.StartAsync(Path.Combine(Path.GetDirectoryName(exe)!, "xray.exe"), config,
                proxyPort, deadline.Token, WindowsLifetime.Attach, WindowsLifetime.OwnsLoopback))
            {
                try
                {
                    sys.Enable(proxyPort, xray.ProcessId, Console.WriteLine);
                    using var client = SystemProxy.Client(proxyPort);
                    using var result = await client.GetAsync("https://example.com/", deadline.Token);
                    var body = await result.Content.ReadAsByteArrayAsync(deadline.Token);
                    Check(result.StatusCode == HttpStatusCode.OK && body.Length > 0, "HTTPS via verified local Xray HTTP proxy, certificate validation on");
                }
                finally { if (sys.Active) sys.Restore(log: Console.WriteLine); }
            }
            Check(win.Read() == fixture && !File.Exists(LocalData.Recovery), "proxy session ordinary rollback");
        }
        finally
        {
            // Only our disposable fixture state. Never execute this on a user PC.
            if (File.Exists(LocalData.Recovery)) File.Delete(LocalData.Recovery);
            win.Write(initial);
        }
        Check(win.Read() == initial, "original WinINet state restored");
        using var direct = new HttpClient(new HttpClientHandler { UseProxy = false, AllowAutoRedirect = false });
        direct.Timeout = TimeSpan.FromSeconds(20);
        using var ordinary = await direct.GetAsync("https://example.com/");
        Check(ordinary.StatusCode == HttpStatusCode.OK && (await ordinary.Content.ReadAsByteArrayAsync()).Length > 0,
            "ordinary direct HTTPS after restore");
        Console.WriteLine("PROXY_0412_STAND_PASS");
    }
}

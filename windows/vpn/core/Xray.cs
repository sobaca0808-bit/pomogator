using System.Diagnostics;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Text;

namespace Pomogator.Vpn;

public sealed class Xray : IDisposable
{
    private readonly Process process;
    private IDisposable? lifetime;
    private bool disposed;
    private readonly Func<int, int, bool>? ownsPort;
    public int Port { get; }
    public int ProcessId => process.Id;
    public bool Running => !disposed && !process.HasExited;
    public int? ExitCode => !disposed && process.HasExited ? process.ExitCode : null;

    private Xray(Process process, int port, Func<int, int, bool>? ownsPort)
    { this.process = process; Port = port; this.ownsPort = ownsPort; }

    public static int FreePort()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        try { return ((IPEndPoint)listener.LocalEndpoint).Port; }
        finally { listener.Stop(); }
    }

    public static async Task<Xray> StartWithPortsAsync(string executable,
        Func<(string Config, int Port, int[] OtherPorts)> plan, CancellationToken token,
        Func<Process, IDisposable?> protect, Func<int, int, bool> ownsPort, Action<int>? startupExit = null,
        Func<string, int, CancellationToken, Task<Xray>>? launch = null)
    {
        for (var attempt = 1; ; attempt++)
        {
            token.ThrowIfCancellationRequested();
            var (config, port, otherPorts) = plan();
            var collision = 0;
            Xray? candidate = null;
            try
            {
                candidate = launch != null ? await launch(config, port, token) :
                    await StartAsync(executable, config, port, token, protect, ownsPort, startupSeconds: 10,
                        diagnosticLine: line =>
                        {
                            if (line.Contains("address already in use", StringComparison.OrdinalIgnoreCase) ||
                                line.Contains("Only one usage of each socket address", StringComparison.OrdinalIgnoreCase))
                                Interlocked.Exchange(ref collision, 1);
                        }, startupExit: startupExit);
                using var ready = CancellationTokenSource.CreateLinkedTokenSource(token);
                ready.CancelAfter(TimeSpan.FromSeconds(3));
                try
                {
                    foreach (var additional in otherPorts)
                        while (!await candidate.IsProxyReadyAsync(additional, ready.Token))
                            await Task.Delay(100, ready.Token);
                }
                catch (OperationCanceledException) when (!token.IsCancellationRequested)
                { throw new VpnError("Xray не подтвердил один из входов локального прокси.", Check.Proxy); }
                return candidate;
            }
            catch (VpnError error) when (attempt < 3 && !token.IsCancellationRequested &&
                (error.FailedCheck == Check.Proxy || Volatile.Read(ref collision) != 0))
            { candidate?.Dispose(); }
            catch { candidate?.Dispose(); throw; }
        }
    }

    public static async Task<Xray> StartAsync(string executable, string config, int port, CancellationToken token,
        Func<Process, IDisposable?>? protect = null, Func<int, int, bool>? ownsPort = null, Action? started = null, bool inheritConsole = false, int startupSeconds = 6,
        Action<string>? diagnosticLine = null, Action<int>? startupExit = null, TunEgress? tunEgress = null, bool stageTcp = false, bool filterLab = false,
        Action<string, string?>? diagnosticStream = null, Action<string, int>? startupStage = null, Guid? tapGuid = null)
    {
        var info = new ProcessStartInfo(executable) {
            UseShellExecute = false, CreateNoWindow = !inheritConsole, RedirectStandardInput = true,
            RedirectStandardOutput = true, RedirectStandardError = true,
            StandardInputEncoding = new UTF8Encoding(false),
            WorkingDirectory = Path.GetDirectoryName(Path.GetFullPath(executable))!
        };
        foreach (var arg in new[] { "run", "-format", "json", "-config", "stdin:" }) info.ArgumentList.Add(arg);
        info.Environment["XRAY_LOCATION_ASSET"] = info.WorkingDirectory;
        info.Environment.Remove("XRAY_LOCATION_CONFIG");
        info.Environment.Remove("XRAY_LOCATION_CONFDIR");
        info.Environment.Remove("XRAY_VMESS_AEAD_FORCED");
        info.Environment.Remove("POMOGATOR_TAP_GUID");
        if(tapGuid is { } guid) info.Environment["POMOGATOR_TAP_GUID"]=guid.ToString("B");
        TunEgress.Configure(info, tunEgress);
        info.Environment["POMOGATOR_FILTER_LAB"] = filterLab && stageTcp && tunEgress?.Protocol == ProtocolType.Tcp ? "1" : "0";
        info.Environment["POMOGATOR_STAGE_TCP"] = stageTcp && tunEgress != null ? "1" : "0";
        var process = new Process { StartInfo = info };
        try { if (!process.Start()) throw new InvalidOperationException(); }
        catch
        {
            process.Dispose();
            throw new VpnError("Не удалось запустить ядро. Проверьте комплект приложения и разрешение Windows на запуск.", Check.Xray);
        }

        var result = new Xray(process, port, ownsPort);
        startupStage?.Invoke("process-started", process.Id);
        try
        {
            result.lifetime = protect?.Invoke(process);
            started?.Invoke();
            if (diagnosticLine != null || diagnosticStream != null)
            {
                process.OutputDataReceived += (_, e) => { diagnosticStream?.Invoke("stdout", e.Data); if (e.Data is { } line) diagnosticLine?.Invoke(line); };
                process.ErrorDataReceived += (_, e) => { diagnosticStream?.Invoke("stderr", e.Data); if (e.Data is { } line) diagnosticLine?.Invoke(line); };
            }
            process.BeginOutputReadLine();
            process.BeginErrorReadLine();
            using var startup = CancellationTokenSource.CreateLinkedTokenSource(token);
            startup.CancelAfter(TimeSpan.FromSeconds(startupSeconds));
            startupStage?.Invoke("config-write", process.Id);
            await process.StandardInput.WriteAsync(config.AsMemory(), startup.Token);
            await process.StandardInput.FlushAsync(startup.Token);
            process.StandardInput.Close();
            startupStage?.Invoke("wait-local-listener", process.Id);

            while (true)
            {
                if (!result.Running)
                {
                    RecordExit();
                    throw new VpnError("Ядро отклонило профиль или завершило запуск. Проверьте параметры TLS, REALITY и транспорта.", Check.Xray);
                }
                if (await result.IsProxyReadyAsync(port, startup.Token)) { startupStage?.Invoke("local-listener-ready", process.Id); return result; }
                await Task.Delay(100, startup.Token);
            }
        }
        catch (OperationCanceledException) when (!token.IsCancellationRequested)
        {
            if (diagnosticStream != null && !result.Running) RecordExit();
            result.Dispose();
            throw new VpnError($"За {startupSeconds} секунд ядро не открыло локальный порт.", Check.Proxy);
        }
        catch (IOException)
        {
            RecordExit();
            result.Dispose();
            throw new VpnError("Ядро завершилось до загрузки профиля.", Check.Xray);
        }
        catch
        {
            result.Dispose();
            throw;
        }

        void RecordExit()
        {
            // A timed wait alone can drop the final redirected diagnostic on fast exits.
            if ((diagnosticLine != null || diagnosticStream != null) && process.WaitForExit(500)) process.WaitForExit();
            if (startupExit == null || result.ExitCode is not { } code) return;
            startupExit(code);
        }
    }

    public async Task<bool> IsProxyReadyAsync(int port, CancellationToken token)
    {
        if (!Running || ownsPort != null && !ownsPort(port, process.Id)) return false;
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(token);
        deadline.CancelAfter(TimeSpan.FromSeconds(1));
        try { return await Listening(port, deadline.Token); }
        catch (OperationCanceledException) when (!token.IsCancellationRequested) { return false; }
    }

    public static async Task<TimeSpan> CheckServerAsync(Profile profile, CancellationToken token) =>
        (await CheckServerSourceAsync(profile, token)).Elapsed;

    public static async Task<(TimeSpan Elapsed, IPAddress Source)> CheckServerSourceAsync(Profile profile, CancellationToken token)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(token);
        deadline.CancelAfter(TimeSpan.FromSeconds(6));
        var quic = TunEgress.UsesQuic(profile);
        using var socket = new Socket(quic ? SocketType.Dgram : SocketType.Stream, quic ? ProtocolType.Udp : ProtocolType.Tcp);
        try
        {
            var watch = Stopwatch.StartNew();
            await socket.ConnectAsync(profile.Host, profile.Port, deadline.Token);
            var address = ((IPEndPoint)socket.LocalEndPoint!).Address;
            return (watch.Elapsed, address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address);
        }
        catch (OperationCanceledException) when (!token.IsCancellationRequested)
        { throw new VpnError(quic ? "Не удалось определить адрес источника для UDP за 6 секунд." : "VPN-сервер не ответил на TCP-проверку за 6 секунд."); }
        catch (SocketException error)
        {
            throw new VpnError((error.SocketErrorCode is SocketError.HostNotFound or SocketError.TryAgain or SocketError.NoData
                ? "Windows не разрешила имя VPN-сервера. Проверьте адрес и DNS."
                : quic ? "Исходящий маршрут UDP недоступен." : "VPN-сервер недоступен по TCP.") + $" WinSock {error.NativeErrorCode}.");
        }
    }

    public static HttpClient ThroughProxy(int port)
    {
        var handler = new HttpClientHandler {
            UseProxy = true, Proxy = new WebProxy($"http://127.0.0.1:{port}"), AllowAutoRedirect = false,
            UseCookies = false, UseDefaultCredentials = false
        };
        return new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(12) };
    }

    public static async Task VerifyAsync(int port, CancellationToken token)
    {
        using var client = ThroughProxy(port);
        await VerifyAsync(client, new Uri("https://www.gstatic.com/generate_204"), token);
    }

    public static async Task VerifyAsync(HttpClient client, Uri endpoint, CancellationToken token)
    {
        try
        {
            using var response = await client.GetAsync(endpoint, HttpCompletionOption.ResponseHeadersRead, token);
            if (response.StatusCode != HttpStatusCode.NoContent)
                throw new VpnError($"Контрольный HTTPS-запрос вернул HTTP {(int)response.StatusCode} вместо 204. Трафик не подтверждён.");
        }
        catch (OperationCanceledException) when (!token.IsCancellationRequested)
        { throw new VpnError("Контрольный HTTPS-запрос через прокси не ответил за 12 секунд. Проверьте профиль и доступ к контрольному адресу."); }
        catch (HttpRequestException)
        { throw new VpnError("HTTPS через прокси не прошёл. Возможны ошибка TLS, недоступность сайта или проблема с DNS на стороне VPN."); }
    }

    private static async Task<bool> Listening(int port, CancellationToken token)
    {
        using var socket = new TcpClient();
        try { await socket.ConnectAsync(IPAddress.Loopback, port, token); return true; }
        catch (SocketException) { return false; }
    }

    public void DrainExitedDiagnostics()
    {
        if (!disposed && process.HasExited && process.WaitForExit(500)) process.WaitForExit();
    }

    public void RequestGracefulStop(Action signal)
    {
        if (!Running) return;
        signal();
        process.WaitForExit(5000);
    }

    public void Dispose()
    {
        if (disposed) return;
        disposed = true;
        try
        {
            if (lifetime != null)
            {
                lifetime.Dispose();
                lifetime = null;
                if (process.WaitForExit(2000)) return;
            }
            if (!process.HasExited)
            {
                try { process.Kill(entireProcessTree: true); }
                catch (InvalidOperationException) when (process.HasExited) { }
                if (!process.WaitForExit(2000)) throw new VpnError("Windows не подтвердила завершение Xray.");
            }
        }
        finally { process.Dispose(); }
    }
}

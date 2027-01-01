using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text.Json;
using Microsoft.Win32.SafeHandles;

namespace Pomogator.Vpn;

internal sealed record TunRequest(string Peer, Profile? Profile, bool Recover, TunBaseline Before, bool Lab = false, bool Direct = true);
internal sealed record TunReply(bool Success, string Message, TunObservation? Observation = null, string? EngineNote = null,
    int DiagnosticsPort = 0, int EnginePid = 0, TunControlEndpoint? Control = null,
    int Sequence = 0, string[]? Events = null, TunReference? Reference = null, int CarrierPid = 0);

internal sealed record TunReference(TunProbe Before, TunProbe? After = null);

internal sealed class TunSession(TunRecovery record) : IDisposable
{
    private Process? helper;
    private NamedPipeServerStream? pipe;
    private Task<string?>? stopNotice;
    private int sequence;
    private readonly ConcurrentDictionary<int, TaskCompletionSource<string[]?>> pendingSamples = new();
    internal TunObservation? Observation { get; private set; }
    internal string? EngineNote { get; private set; }
    internal int DiagnosticsPort { get; private set; }
    internal int CarrierPid { get; private set; }
    internal int EnginePid { get; private set; }
    internal int PeerPort { get; private set; }
    internal bool PeerTcpTransport { get; private set; }
    internal TunControlEndpoint? Control { get; private set; }
    internal TunReference? Reference { get; private set; }
    internal TunRecovery Record { get; private set; } = record;
    private bool recoveryArmed;

    private static bool SamePlan(TunRecovery expected, TunRecovery saved) => expected.Id == saved.Id &&
        expected.UseTap == saved.UseTap && (expected.TapGuid==null || expected.TapGuid==saved.TapGuid) &&
        (expected.PnpInstanceId==null || string.Equals(expected.PnpInstanceId,saved.PnpInstanceId,StringComparison.OrdinalIgnoreCase)) &&
        expected.Peer == saved.Peer && expected.InstalledDns == saved.InstalledDns &&
        TunWindows.MatchesBaseline(expected.Before, saved.Before) && TunWindows.MatchesBaseline(saved.Before, expected.Before) &&
        (expected.InstalledRoutes ?? []).SequenceEqual(saved.InstalledRoutes ?? []);

    internal TunRecovery SavedRecovery()
    {
        var saved=LocalData.Read<TunRecovery>(LocalData.TunRecovery);
        if(saved==null && !recoveryArmed) return Record;
        if(saved==null || !SamePlan(Record,saved)) throw new VpnError("Запись восстановления TUN не совпадает с текущим сеансом.");
        return saved;
    }
    internal bool Running => helper is { HasExited: false };

    private static string PipeName(Guid id) => "PomogatorTun-" + id.ToString("N");

    internal bool Lab {get; private set;}
    internal async Task StartAsync(Profile profile, CancellationToken token, bool lab = false)
    {
        Lab=lab;
        PeerPort = profile.Port;
        PeerTcpTransport = !TunEgress.UsesQuic(profile);
        if (TunWindows.OtherVpn()) throw new VpnError("Найден другой VPN или UBoost. Выберите локальный прокси либо завершите другой VPN самостоятельно.");
        if (File.Exists(LocalData.TunRecovery) || !TunWindows.Vacant(Record)) throw new VpnError("Имя или идентификатор интерфейса TUN уже занят.");
        LocalData.Save(LocalData.TunRecovery, Record);
        recoveryArmed=true;
        bool direct = true;
#if TUN_AB_UI
        if (TunAbFixture.Active) direct = TunAbFixture.Direct;
#endif
        await Exchange(new TunRequest(Record.Peer, profile with { Full = null }, false, Record.Before, lab, direct), token);
        Record=SavedRecovery();
    }

    internal async Task RestoreAsync(CancellationToken token)
    {
        var saved=SavedRecovery();
        if(!string.Equals(Record.PnpInstanceId,saved.PnpInstanceId,StringComparison.OrdinalIgnoreCase) || Record.TapGuid!=saved.TapGuid)
            throw new VpnError("Запись восстановления TUN изменилась после согласия.");
        var review=await StaleTunRecovery.Review(LocalData.TunRecovery,false,saved);
        if(review.Record==null || !SamePlan(saved,review.Record) ||
            !string.Equals(saved.PnpInstanceId,review.Record.PnpInstanceId,StringComparison.OrdinalIgnoreCase))
            throw new VpnError("Принадлежность записи восстановления TUN не подтверждена; запись сохранена.");
        if(review.State==StaleTunState.OwnedResidual)
        {
            await Exchange(new TunRequest(saved.Peer, null, true, saved.Before), token);
            Dispose(); // wait for exact helper exit before re-inspecting/archiving
        }
        else if(review.State!=StaleTunState.AlreadyClean)
            throw new VpnError("Состояние TUN не подтверждено; запись восстановления сохранена.");
        var final=await StaleTunRecovery.Review(LocalData.TunRecovery,true,saved);
        if(final.State!=StaleTunState.AlreadyClean || final.ArchivePath==null)
            throw new VpnError("Полное отсутствие компонентов сеанса не подтверждено; запись восстановления сохранена.");
    }

    private async Task Exchange(TunRequest request, CancellationToken token)
    {
        pipe = new NamedPipeServerStream(PipeName(Record.Id), PipeDirection.InOut, 1, PipeTransmissionMode.Byte,
            PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly);
        var start = new ProcessStartInfo(Environment.ProcessPath!) { UseShellExecute = true, Verb = "runas",
            WorkingDirectory = AppContext.BaseDirectory };
        start.ArgumentList.Add("--tun-helper");
        start.ArgumentList.Add(Record.Id.ToString("N"));
        start.ArgumentList.Add(Environment.ProcessId.ToString());
        try
        {
            helper = await Task.Run(() => Process.Start(start), token) ?? throw new VpnError("Помощник TUN не запустился.");
        }
        catch (Win32Exception error) when (error.NativeErrorCode == 1223)
        { throw new VpnError("Запрос прав администратора для TUN отменён."); }

        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(token);
        deadline.CancelAfter(TimeSpan.FromSeconds(110));
        try
        {
            var pending = pipe.WaitForConnectionAsync(deadline.Token);
            if (await Task.WhenAny(pending, helper.WaitForExitAsync(deadline.Token)) != pending && !pipe.IsConnected)
                throw new VpnError("Помощник TUN завершился. Повышение прав требуется под той же учётной записью Windows.");
            await pending;
            if (!GetNamedPipeClientProcessId(pipe.SafePipeHandle, out var client) || client != helper.Id)
                throw new VpnError("Windows не подтвердила личность помощника TUN.");
            await Send(pipe, request, deadline.Token);
            var reply = await Read<TunReply>(pipe, deadline.Token);
            Observation = reply.Observation;
            EngineNote = reply.EngineNote;
            DiagnosticsPort = reply.DiagnosticsPort;
            CarrierPid = reply.CarrierPid;
            EnginePid = reply.EnginePid;
            Control = reply.Control;
            Reference = reply.Reference;
            if (!reply.Success) throw new VpnError(reply.Message);
            if (!request.Recover) stopNotice = ReadStop(pipe);
        }
        catch (OperationCanceledException) when (!token.IsCancellationRequested)
        { throw new VpnError("Помощник TUN не ответил за 110 секунд."); }
    }

    internal async Task<string[]?> SampleEvents(CancellationToken token,int command=0)
    {
        if (pipe is not { IsConnected: true } channel) return null;
        var id = command==0 ? Interlocked.Increment(ref sequence) : command;
        var completion = new TaskCompletionSource<string[]?>(TaskCreationOptions.RunContinuationsAsynchronously);
        pendingSamples.TryAdd(id, completion);
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(token);
        deadline.CancelAfter(TimeSpan.FromSeconds(command==0?2:24));
        try
        {
            await Send(channel, id, deadline.Token);
            return await completion.Task.WaitAsync(deadline.Token);
        }
        catch (OperationCanceledException) when (!token.IsCancellationRequested) { return null; }
        catch (Exception error) when (error is IOException or ObjectDisposedException or InvalidOperationException) { return null; }
        finally { pendingSamples.TryRemove(id, out _); }
    }

    private async Task<string?> ReadStop(Stream channel)
    {
        try
        {
            while (true)
            {
                var reply = await Read<TunReply>(channel, CancellationToken.None);
                if (reply.Sequence == 0) return reply.EngineNote;
                if (pendingSamples.TryRemove(reply.Sequence, out var sample)) sample.TrySetResult(reply.Events);
            }
        }
        catch (Exception error) when (error is IOException or ObjectDisposedException or OperationCanceledException or JsonException)
        { return null; }
        finally
        {
            foreach (var sample in pendingSamples.Values) sample.TrySetResult(null);
        }
    }

    internal async Task<string?> ReadEngineStop()
    {
        if (stopNotice is { } pending && await Task.WhenAny(pending, Task.Delay(250)) == pending)
            return await pending ?? EngineNote;
        return EngineNote;
    }

    public void Dispose()
    {
#if TUN_AB_UI
        var wfpClose=TunAbFixture.Wfp004 && pipe!=null ? TunAbFixture.WfpStamp("PIPE_CLOSE_BEGIN") : null;
#endif
        pipe?.Dispose(); // EOF also stops the helper if the UI process was terminated.
#if TUN_AB_UI
        if(wfpClose!=null) {
            try { File.AppendAllText(Path.Combine(Environment.GetEnvironmentVariable("PMT_AB_ROLLBACK_GATE")!,"WFP-TIMING.txt"),wfpClose+Environment.NewLine); }
            catch { /* diagnostic loss must not block rollback */ }
        }
#endif
        pipe = null;
        if (helper is { } current)
        {
            try { if(!current.WaitForExit(25000)) throw new VpnError("Помощник TUN не завершился; запись восстановления сохранена."); }
            finally { current.Dispose(); helper = null; }
        }
    }

    internal static async Task<int> RunWorker(Guid id, int parent)
    {
        if (!TunWindows.Administrator() || !TunWindows.SupportsWindows) return 1;
        using var channel = new NamedPipeClientStream(".", PipeName(id), PipeDirection.InOut, PipeOptions.Asynchronous);
        using var boot = new CancellationTokenSource(TimeSpan.FromSeconds(106));
        TunRecovery? record = null;
        Xray? engine = null;
        Xray? referenceEngine = null;
        TunConsole? console = null;
        TunObservation? observation = null;
        PacketWatch? capture=null;
        bool exampleUsed=false;
        string? exampleExpired=null;
        bool launchingTun = false;
        bool launchedByWorker = false;
        int tunPid = 0;
        var diagnostic = new TunEngineDiagnostic();
        try
        {
            await channel.ConnectAsync(boot.Token);
            if (!GetNamedPipeServerProcessId(channel.SafePipeHandle, out var server) || server != parent) return 1;
            using (var caller = Process.GetProcessById(parent))
                if (!string.Equals(caller.MainModule?.FileName, Environment.ProcessPath, StringComparison.OrdinalIgnoreCase)) return 1;
            var request = await Read<TunRequest>(channel, boot.Token);
            if (!IPAddress.TryParse(request.Peer, out var peer) || peer.AddressFamily != AddressFamily.InterNetwork) return 1;
            record = LocalData.Read<TunRecovery>(LocalData.TunRecovery);
            if (record == null || record.Id != id || record.Peer != peer.ToString() ||
                !TunWindows.MatchesBaseline(record.Before, request.Before) || record.InstalledDns != TunConfig.Resolver ||
                record.InstalledRoutes != null && !record.InstalledRoutes.SequenceEqual(TunConfig.Routes(peer))) return 1;
            if (request.Recover)
            {
                string? reason = null;
                var restored = await TunWindows.Recover(record, code => reason = code);
                await Send(channel, new TunReply(restored, "Не удалось безопасно убрать оставшийся интерфейс TUN. Запись восстановления сохранена. " +
                    (reason == null ? "" : "Диагностика: " + reason + ".")), boot.Token);
                return restored ? 0 : 1;
            }

            if (request.Profile is not { Full: null } profile ||
                profile.Security is not ("tls" or "reality") || profile.Id == Guid.Empty || profile.Port is < 1 or > 65535) return 1;
            diagnostic = new TunEngineDiagnostic(peer, profile.Port, profile.Transport == "raw");
            diagnostic.HelperStage("preflight");
            if (!IPAddress.TryParse(record.Before.SourceIpv4, out var source) || !record.Before.HasSource(source))
                throw new VpnError("Не подтверждён исходный IPv4 для подключения Xray. TUN не запущен.");
            if (!TunWindows.Vacant(record) || TunWindows.OtherVpn() || SystemProxy.AnyInUse() ||
                !TunWindows.MatchesBaseline(request.Before, TunWindows.Capture(peer)))
                throw new VpnError("Перед запуском изменился рабочий интерфейс или появился другой VPN. Настройки не применены.");
            var uplink = TunWindows.UplinkName(record.Before, source);
            // Parent EOF cancels the reference and the TUN boot. The reference uses the same
            // high-integrity token, executable, endpoint and outbound as the combined engine.
            using var alive = CancellationTokenSource.CreateLinkedTokenSource(boot.Token);
            var runtime = Read<int>(channel, CancellationToken.None);
            var image = Path.Combine(AppContext.BaseDirectory, TunConfig.Executable);
            TunReference? reference = null;
            TunControlEndpoint? referenceEndpoint = null;
            bool direct = true;
#if TUN_AB_UI
            if (TunAbFixture.Active) direct = request.Direct;
#endif
            var linkId = Guid.NewGuid();
            int linkPort = Xray.FreePort();
            {
                int referencePort;
                do { referencePort = Xray.FreePort(); } while (referencePort == linkPort);
                var endpoint = referenceEndpoint = PrivateControl(referencePort);
                var transportConfig = TunConfig.UplinkOutbound(peer, source, uplink, profile);
                var referenceConfig = TunConfig.Carrier(endpoint, linkPort, linkId, transportConfig);
#if TUN_AB_UI
                if (TunAbFixture.Active) referenceConfig = TunAbFixture.Adapt(referenceConfig);
#endif
                diagnostic.HelperStage("reference-core-start");
                var referenceStart = Xray.StartAsync(image,
                    referenceConfig,
                    endpoint.Port, alive.Token, WindowsLifetime.Attach, WindowsLifetime.OwnsLoopback, startupSeconds: 8);
                if (await Task.WhenAny(referenceStart, runtime) == runtime) alive.Cancel();
                referenceEngine = await referenceStart;
                diagnostic.HelperStage("reference-https-before");
                var probe = TunConnectivity.CheckControl(endpoint, referenceEngine.ProcessId, alive.Token);
                if (await Task.WhenAny(probe, runtime) == runtime) alive.Cancel();
                reference = new(await probe);
                if (!reference.Before.Success || !WindowsLifetime.OwnsLoopback(linkPort, referenceEngine.ProcessId))
                    throw new VpnError("Не подтверждён независимый канал VLESS до установки TUN.");
            }

            alive.Token.ThrowIfCancellationRequested();
            if (!TunWindows.Vacant(record) || !TunWindows.MatchesBaseline(record.Before, TunWindows.Capture(peer)) ||
                TunWindows.UplinkName(record.Before, source) != uplink)
                throw new VpnError("Исходная сеть изменилась во время контрольной пробы. TUN не запущен.");
            console = new TunConsole();
            var port = Xray.FreePort();
            int diagnosticsPort;
            do { diagnosticsPort = Xray.FreePort(); } while (diagnosticsPort == port);
            int controlPort;
            do { controlPort = Xray.FreePort(); } while (controlPort == port || controlPort == diagnosticsPort);
            var control = PrivateControl(controlPort);
            launchingTun = true;
            diagnostic.HelperStage("tun-config");
            var config = TunConfig.Engine(id, peer, source, uplink, profile, port, diagnosticsPort, control,
                direct ? null : TunConfig.Link(linkPort, linkId));
#if TUN_AB_UI
            if (TunAbFixture.Active) config = TunAbFixture.Adapt(config);
#endif
            // The UI's consent and installation precede baseline capture. Check
            // again here before arming device cleanup; no install from helper.
            if(record.UseTap)
            {
                diagnostic.HelperStage("tap-preflight");
                TapDriverSetup.RequireReady();
            }
            // Arm the protected record before the owned process can create the adapter.
            record = record with { DeviceLaunchAttempted = true };
            LocalData.Save(LocalData.TunRecovery, record);
            launchedByWorker = true;
            if(record.UseTap)
            {
                diagnostic.HelperStage("tap-create");
                var owned=await TunWindows.CreateTap(record,alive.Token);
                LocalData.Save(LocalData.TunRecovery,owned);
                record=owned;
                diagnostic.HelperStage("tap-owned");
            }
            diagnostic.HelperStage("tun-core-start");
            var start = Xray.StartAsync(image, config, port,
                alive.Token, WindowsLifetime.Attach, WindowsLifetime.OwnsLoopback, inheritConsole: true, startupSeconds: request.Lab ? 50 : 24,
                diagnosticStream: diagnostic.ReadStream, startupStage: (stage,pid)=>{ Volatile.Write(ref tunPid,pid); diagnostic.ProcessStage(stage,pid); }, startupExit: diagnostic.Exited,
                tunEgress: TunEgress.ForProfile(peer, source, record.Before.Uplink, profile), stageTcp: true, filterLab: request.Lab, tapGuid: record.UseTap ? record.TapGuid : null);
            while (!start.IsCompleted)
            {
                RememberInstance();
                if (await Task.WhenAny(start, runtime, Task.Delay(150)) == runtime) { alive.Cancel(); break; }
            }
            engine = await start;
            RememberInstance();
            diagnostic.HelperStage("tun-readiness");
            // Xray starts tagged listeners in unspecified order. Its startup marker appears only
            // after the TUN handler has applied its filters and the other features have started.
            var wait = TunReadiness.Wait(() =>
            {
                RememberInstance();
                var state = TunWindows.Observe(record);
                return observation = state.Ready && (!diagnostic.Started || !diagnostic.GVisor || diagnostic.Tap!=record.UseTap) ?
                    state with { ErrorCode = diagnostic.Tap!=record.UseTap ? "TUN_ADAPTER_MISMATCH" : diagnostic.GVisor ? "TUN_ENGINE_NOT_READY" : "TUN_GVISOR_NOT_CONFIRMED" } : state;
            }, () => engine.Running,
                TimeSpan.FromSeconds(request.Lab ? 45 : 10), TimeSpan.FromMilliseconds(300), alive.Token);
            if (await Task.WhenAny(wait, runtime) == runtime) alive.Cancel();
            observation = await wait;
            if (observation.Failure is { } failure)
            {
                if (engine.ExitCode is { } code) { engine.DrainExitedDiagnostics(); diagnostic.Exited(code); }
                throw new VpnError(failure);
            }
            RememberInstance();
            if (record.PnpInstanceId == null || record.UseTap && record.TapGuid==null)
                throw new VpnError("Точный PnP ID виртуального адаптера не сохранён. Безопасное восстановление не подтверждено.");
#if TUN_AB_UI
            // Runner-only startup checkpoint. No fault hook in the field assembly.
            if (TunAbFixture.Active && TunAbFixture.RollbackMode is "normal" or "fault" or "active-fault")
            {
                if (!direct || !observation.Ready || observation.Index <= 0 || !engine.Running)
                    throw new VpnError("STAND_ROLLBACK_GATE_UNKNOWN");
                diagnostic.HelperStage("stand-wintun-ready");
                await TunAbFixture.RollbackGate(observation.Index, engine.ProcessId, alive.Token);
                observation = TunWindows.Observe(record);
                if (!observation.Ready || !engine.Running)
                    throw new VpnError("STAND_ROLLBACK_GATE_CHANGED");
                if (TunAbFixture.RollbackMode == "fault")
                {
                    // Simulate premature death of only this owned TUN child; never touch a foreign process.
                    using var child = Process.GetProcessById(engine.ProcessId);
                    if (!engine.Running || child.HasExited ||
                        !string.Equals(child.MainModule?.FileName, image, StringComparison.OrdinalIgnoreCase))
                        throw new VpnError("STAND_FAULT_CHILD_UNKNOWN");
                    child.Kill(entireProcessTree: false);
                    if (!child.WaitForExit(5000) || engine.Running)
                        throw new VpnError("STAND_FAULT_EXIT_UNKNOWN");
                    diagnostic.HelperStage("stand-fault-confirmed");
                    throw new VpnError("STAND_CONTROLLED_XRAY_EXIT_AFTER_WINTUN");
                }
            }
#endif
            if (reference is { Before.Success: true } && referenceEndpoint is { } bound && referenceEngine is { Running: true })
            {
                diagnostic.HelperStage("reference-https-active");
                var probe = TunConnectivity.CheckControl(bound, referenceEngine.ProcessId, alive.Token);
                if (await Task.WhenAny(probe, runtime) == runtime) alive.Cancel();
                reference = reference with { After = await probe };
            }
            if (referenceEngine is not { Running: true } || !WindowsLifetime.OwnsLoopback(linkPort, referenceEngine.ProcessId))
                throw new VpnError("Транспорт VLESS остановлен.");
            diagnostic.HelperStage("ready");
            var note = (record.UseTap ? "TAP-Windows6 · " : "Wintun · ") + (direct ? "TUN B · напрямую в VLESS (без loopback-звена)" : "TUN A · VLESS через loopback-звено") +
                (request.Lab ? " · пошаговый эксперимент" : " · единая транзакция") + " · " + diagnostic.Stages + " · " + diagnostic.StartupReport;
            await Send(channel, new TunReply(true, "", observation, EngineNote: note, DiagnosticsPort: diagnosticsPort,
                EnginePid: engine.ProcessId, Control: control, Reference: reference, CarrierPid: direct ? engine.ProcessId : referenceEngine.ProcessId), boot.Token);
            Task<string[]>? wfp = null;
            while (engine.Running && referenceEngine.Running)
            {
                if(capture?.Expired==true){capture.Dispose();if(exampleUsed)exampleExpired=$"EXAMPLE_EXPIRED cleanup={capture.Clean} raw_removed={capture.RawAbsent}";capture=null;}
                if (await Task.WhenAny(runtime, Task.Delay(250)) != runtime) continue;
                if (!runtime.IsCompletedSuccessfully || runtime.Result <= 0) return 0;
                if(!request.Lab && (runtime.Result==TunExampleProbe.StartCommand ||
                    runtime.Result>=TunExampleProbe.FinishCommand && runtime.Result<=TunExampleProbe.FinishCommand+65535))
                {
                    int command=runtime.Result;
                    string[] lines;
                    if(command==TunExampleProbe.StartCommand)
                    {
                        if(exampleUsed || capture!=null)lines=["EXAMPLE_START_DENIED one attempt only"];
                        else
                        {
                            exampleUsed=true;
                            try
                            {
                                using var deadline=new CancellationTokenSource(TimeSpan.FromSeconds(4));
                                IPAddress[] addresses;
#if TUN_AB_UI
                                if(TunAbFixture.Active) addresses=[IPAddress.Parse(TunAbFixture.Target)];
                                else
#endif
                                addresses=await Dns.GetHostAddressesAsync(TunExampleProbe.Host,AddressFamily.InterNetwork,deadline.Token);
                                var target=addresses.FirstOrDefault(x=>!x.Equals(peer) && !IPAddress.IsLoopback(x) &&
                                    TunWindows.Index(x)==observation.Index);
                                if(target==null)lines=["EXAMPLE_ROUTE_UNKNOWN no eligible IPv4 for example.com"];
                                else if(TunWindows.Observe(record,target).Failure is { } problem)lines=["EXAMPLE_ROUTE_UNKNOWN "+problem];
                                else
                                {
                                    capture=new PacketWatch(target.ToString(),443,id,observation.Index);
                                    string started=capture.Start();
                                    if(started.StartsWith("PktMon · начата запись",StringComparison.Ordinal))
                                        lines=[$"EXAMPLE_READY {target} {observation.Index}",started];
                                    else
                                    {
                                        capture.Dispose();
                                        lines=[$"EXAMPLE_CAPTURE_UNAVAILABLE cleanup={capture.Clean} raw_removed={capture.RawAbsent}",started];
                                        capture=null;
                                    }
                                }
                            }
                            catch(Exception error)
                            {
                                capture?.Dispose();
                                lines=[$"EXAMPLE_START_ERROR {error.GetType().Name} 0x{error.HResult:X8} WinSock={(error is SocketException se?se.NativeErrorCode:0)} cleanup={capture?.Clean}"];
                                capture=null;
                            }
                        }
                    }
                    else if(capture==null)lines=[exampleExpired??"EXAMPLE_CAPTURE_UNKNOWN no active capture"];
                    else
                    {
                        int portNumber=command-TunExampleProbe.FinishCommand;
                        string report=capture.Finish(portNumber,out bool match);
                        capture.Dispose();
                        lines=[$"EXAMPLE_CAPTURE_RESULT match={match} cleanup={capture.Clean} raw_removed={capture.RawAbsent}",report];
                        capture=null;
                    }
                    // Separate, fixed-purpose commands; do not accept paths or arbitrary destinations.
                    using var exampleNotice=new CancellationTokenSource(TimeSpan.FromSeconds(2));
                    await Send(channel,new TunReply(true,"",Sequence:command,Events:lines),exampleNotice.Token);
                    runtime=Read<int>(channel,CancellationToken.None);
                    continue;
                }
                if(request.Lab && runtime.Result is >=100000 and <=265535)
                {
                    var command=runtime.Result;
                    string result="PktMon · нет активной записи";
                    if(command==100000 && capture==null)
                    {
                        capture=new PacketWatch(TunConfig.InternetProbe,443);
                        result=capture.Start();
                    }
                    else if(command>=200000 && capture!=null)
                    {
                        result=capture.Finish(command-200000);
                        capture.Dispose();
                        capture=null;
                    }
                    await Send(channel,new TunReply(true,"",Sequence:command,Events:[result]),CancellationToken.None);
                    runtime=Read<int>(channel,CancellationToken.None);
                    continue;
                }
                var events = diagnostic.TakeEvents(out var denials);
                if (denials.Length > 0)
                {
                    var evidence = new[] { "WFP · предыдущее чтение ещё выполняется." };
                    if (wfp == null || wfp.IsCompleted)
                    {
                        wfp = Task.Run(() =>
                        {
                            try { return TunWfpDiagnostic.Read(image, peer, profile.Port, source, denials); }
                            catch (Exception error) { return [$"WFP · чтение не завершено · код 0x{error.HResult:X8}."]; }
                        });
                        evidence = await Task.WhenAny(wfp, Task.Delay(750)) == wfp ? await wfp :
                            ["WFP · истекло время ожидания чтения."];
                    }
                    events = events.Concat(evidence).ToArray();
                }
                using var notice = new CancellationTokenSource(TimeSpan.FromSeconds(2));
                await Send(channel, new TunReply(true, "", Sequence: runtime.Result, Events: events), notice.Token);
                runtime = Read<int>(channel, CancellationToken.None);
            }
            if (!runtime.IsCompleted && engine.ExitCode is { } exit)
            {
                diagnostic.Exited(exit);
                using var notice = new CancellationTokenSource(TimeSpan.FromSeconds(2));
                await Send(channel, new TunReply(false, "", EngineNote: diagnostic.Description), notice.Token);
            }
            return 0;
        }
        catch (Exception error)
        {
            if (engine?.ExitCode is { } crashed) { engine.DrainExitedDiagnostics(); diagnostic.Exited(crashed); }
            diagnostic.HelperError(error);
            try
            {
                if (channel.IsConnected)
                {
                    var message = launchingTun && engine == null && error is VpnError && record?.UseTap != true ?
                        "Ядро Xray не завершило запуск виртуального адаптера. Подробности в отчёте." :
                        error is VpnError ? error.Message : "Windows отклонила TUN. Код 0x" + error.HResult.ToString("X8") + ".";
                    await Send(channel, new TunReply(false, message, observation, diagnostic.Description + " " + diagnostic.Stages + " · " + diagnostic.StartupReport), boot.Token);
                }
            }
            catch { }
            return 1;
        }
        finally
        {
            capture?.Dispose();
            bool engineStopped=false;
            try
            {
                if (engine != null)
                {
                    try { if (console != null) engine.RequestGracefulStop(console.Signal); }
                    finally { engine.Dispose(); }
                    engineStopped=true;
                }
                else if (launchedByWorker && Volatile.Read(ref tunPid)==0) engineStopped=true;
                else if (launchedByWorker && Volatile.Read(ref tunPid)>0)
                {
                    try { using var child=Process.GetProcessById(Volatile.Read(ref tunPid)); engineStopped=child.HasExited; }
                    catch (ArgumentException) { engineStopped=true; }
                }
            }
            catch { engineStopped=false; }
            finally
            {
                try { referenceEngine?.Dispose(); } catch { }
                try { console?.Dispose(); } catch { }
            }
            if (record != null && launchedByWorker)
            {
                // Do not rely on an expired boot token: rollback is bounded and independent.
                // Only the verified, persisted session device may be removed, after its core exits.
                string? reason=null;
                bool clean=false;
                try
                {
                    var persisted=LocalData.Read<TunRecovery>(LocalData.TunRecovery);
                    if (persisted==null || !SamePlan(record,persisted) || !persisted.DeviceLaunchAttempted ||
                        !string.Equals(persisted.PnpInstanceId,record.PnpInstanceId,StringComparison.OrdinalIgnoreCase))
                        reason="session-recovery-record-mismatch";
                    else if (!engineStopped) reason="owned-core-exit-unconfirmed";
                    else
                    {
                        clean=await TunWindows.WaitClean(persisted, TimeSpan.FromSeconds(2));
                        if (!clean) clean=await TunWindows.Recover(persisted, code=>reason=code);
                    }
                }
                catch { reason="pnp-cleanup-unconfirmed"; }
                var saved=LocalData.Read<TunRecovery>(LocalData.TunRecovery);
                if (saved!=null && SamePlan(record,saved) &&
                    saved.DeviceLaunchAttempted && string.Equals(saved.PnpInstanceId,record.PnpInstanceId,StringComparison.OrdinalIgnoreCase))
                    LocalData.Save(LocalData.TunRecovery,saved with { CleanupFailure = clean ? null : reason??"pnp-cleanup-unconfirmed", CoreExitConfirmed = engineStopped });
            }
        }

        void RememberInstance()
        {
            if (record==null || record.PnpInstanceId!=null || !launchedByWorker) return;
            var instance=TunWindows.CapturePnpInstance(record);
            if(instance==null) return;
            try
            {
                var saved=LocalData.Read<TunRecovery>(LocalData.TunRecovery);
                if(saved==null || !SamePlan(record,saved) || !saved.DeviceLaunchAttempted || saved.PnpInstanceId!=null) return;
                var updated=saved with { PnpInstanceId=instance };
                LocalData.Save(LocalData.TunRecovery,updated);
                record=updated; // only use the ID after the protected record was committed
            }
            catch { /* fail closed; readiness refuses if the identity could not be saved */ }
        }
    }

    private static TunControlEndpoint PrivateControl(int port) => new(port, "pomogator",
        Convert.ToHexString(RandomNumberGenerator.GetBytes(24)), TunConfig.InternetProbe, 443);

    private static async Task Send<T>(Stream socket, T message, CancellationToken token)
    {
        var data = JsonSerializer.SerializeToUtf8Bytes(message);
        try
        {
            if (data.Length > 8192) throw new IOException();
            var header = new byte[4];
            BinaryPrimitives.WriteInt32LittleEndian(header, data.Length);
            await socket.WriteAsync(header, token);
            await socket.WriteAsync(data, token);
            await socket.FlushAsync(token);
        }
        finally { System.Security.Cryptography.CryptographicOperations.ZeroMemory(data); }
    }

    private static async Task<T> Read<T>(Stream socket, CancellationToken token)
    {
        var header = new byte[4];
        await socket.ReadExactlyAsync(header, token);
        var length = BinaryPrimitives.ReadInt32LittleEndian(header);
        if (length is < 1 or > 8192) throw new IOException();
        var data = new byte[length];
        try
        {
            await socket.ReadExactlyAsync(data, token);
            return JsonSerializer.Deserialize<T>(data) ?? throw new IOException();
        }
        finally { System.Security.Cryptography.CryptographicOperations.ZeroMemory(data); }
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetNamedPipeClientProcessId(SafePipeHandle pipe, out int id);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetNamedPipeServerProcessId(SafePipeHandle pipe, out int id);
}


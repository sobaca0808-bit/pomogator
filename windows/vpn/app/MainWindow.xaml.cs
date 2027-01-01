using System.Collections.ObjectModel;
using System.ComponentModel;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Runtime.InteropServices;
using System.Text;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Media.Animation;
using System.Windows.Threading;
using Microsoft.Win32;

namespace Pomogator.Vpn;

public partial class MainWindow : Window
{
    internal readonly ObservableCollection<Profile> ProfilesList = new();
    internal readonly ConnectionState Connection = new();
    internal TrayIcon? Tray { get; private set; }
    internal bool StartInTray { get; init; }

    private readonly SystemProxy proxy = new();
    private readonly DispatcherTimer timer = new() { Interval = TimeSpan.FromSeconds(1) };
    private readonly Queue<string> journal = new();
    private HealthPolicy healthPolicy = new();
    private TunSession? tun;
    private TunObservation? tunObservation;
    private TunChecks? tunChecks;
    private string? tunStage, tunEngineNote, tunEnd;
    private long nextPeerCheck;
    private string? peerHost;
    private bool peerDnsMismatch;
    private bool startingTun, exampleWindow;
    private long exampleDeadline;
    private string tunStatus = "TUN: выключен.";
    private string ipStatus = "Внешний IP: ожидает проверки.";
    private Xray? core;
    private int checkPort;
    private int? socksPort;
    private Phase? rendered;
    private CancellationTokenSource? operation;
    private CancellationTokenSource? health;
    private DateTimeOffset? lastCheck;
    private long nextHealthCheck;
    private bool busy, storageReady, closeRequested, verifying, manualVerification, measuring;

    // Assembly version comes from PomogatorVpn.csproj; all visible/report labels share it.
    private static readonly string ProductLabel = "ПОМОГАТОР VPN " + typeof(MainWindow).Assembly.GetName().Version!.ToString(3);

    public MainWindow()
    {
        InitializeComponent();
        Title = ProductLabel + " · TAP / Wintun · VLESS";
        VersionText.Text = "Версия " + typeof(MainWindow).Assembly.GetName().Version!.ToString(3);
        Servers.ItemsSource = ProfilesList;
        Connection.Changed += Render;
        Loaded += Ready;
        Closing += ClosingWindow;
        Closed += (_, _) => Tray?.Dispose();
        StateChanged += (_, _) => { if (WindowState == WindowState.Minimized && Tray != null) Hide(); };
        SourceInitialized += (_, _) => UseDarkTitle();
        timer.Tick += Monitor;
    }

    private void Ready(object sender, RoutedEventArgs e)
    {
        if (Tray != null) return;
        AddLog(ProductLabel);
        Tray = new TrayIcon(() => Dispatcher.BeginInvoke(ShowFromTray),
            () => Dispatcher.BeginInvoke(async () => await StopFromUi()), () => Dispatcher.BeginInvoke(Close));
        try
        {
            foreach (var profile in LocalData.Read<Profile[]>(LocalData.Profiles) ?? []) ProfilesList.Add(profile);
            storageReady = true;
            if (ProfilesList.Count != 0) Servers.SelectedIndex = 0;
        }
        catch { ReportProblem("Не удалось расшифровать список серверов. Существующий файл сохранён."); }
        // Opening the UI (including autostart in tray) must not apply any proxy
        // recovery or refresh. Recovery is an explicit, separate user action.
        if (proxy.HasRecovery)
            AddLog("Сохранена запись предыдущего прокси. При запуске настройки не менялись. Для проверки выберите «Восстановить прокси».");
        if (File.Exists(LocalData.TunRecovery))
            AddLog("Сохранена запись предыдущего TUN. Проверка выполняется при выборе TUN и подключении или по кнопке восстановления.");
        try { LaunchWithWindows.IsChecked = Startup.Enabled; }
        catch { AddLog("Windows не позволила прочитать настройку автозапуска."); }
        timer.Start();
        Render();
        if (closeRequested) { Close(); return; }
        if (RecoveryBlocked)
            Detail.Text = "Выберите нужный режим в настройках и нажмите «Подключиться». Проверка восстановления выполняется только для затронутого режима.";
        if (StartInTray) Hide();
    }

    private void LogStaleRecovery(StaleTunReview review)
    {
        switch(review.State)
        {
            case StaleTunState.Missing: return;
            case StaleTunState.AlreadyClean:
                AddLog("TUN_RECOVERY ARCHIVED_ALREADY_CLEAN · Следы собственного сеанса не найдены; запись сохранена в защищённом архиве.");
                break;
            case StaleTunState.OwnedResidual:
                AddLog("TUN_RECOVERY OWNED_RESIDUAL · Для удаления только собственного устройства нажмите «Восстановить TUN».");
                break;
            default:
                AddLog("TUN_RECOVERY UNKNOWN · Принадлежность устройства или отсутствие собственных маршрутов не подтверждены. Запись сохранена. "+review.Code);
                break;
        }
    }

    internal void ShowFromTray()
    {
        Show();
        if (WindowState == WindowState.Minimized) WindowState = WindowState.Normal;
        Activate();
    }

    private void UseDarkTitle()
    {
        var handle = new WindowInteropHelper(this).Handle;
        int dark = 1;
        if (DwmSetWindowAttribute(handle, 20, ref dark, sizeof(int)) != 0)
            DwmSetWindowAttribute(handle, 19, ref dark, sizeof(int));
    }

    [DllImport("dwmapi.dll")]
    private static extern int DwmSetWindowAttribute(IntPtr hwnd, int option, ref int value, int bytes);

    private void OverviewSizeChanged(object sender, SizeChangedEventArgs e)
    {
        if (ServersPanel == null) return;
        var stack = e.NewSize.Width < 720;
        Grid.SetColumn(ServersPanel, stack ? 0 : 1);
        Grid.SetRow(ServersPanel, stack ? 1 : 0);
        Overview.ColumnDefinitions[1].Width = stack ? new GridLength(0) : new GridLength(1, GridUnitType.Star);
        Hero.Margin = stack ? new Thickness(0, 0, 0, 14) : new Thickness(0, 0, 14, 0);
    }

    private void SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (!IsLoaded) return;
        LatencyText.Text = Servers.SelectedItem is Profile item && TunEgress.UsesQuic(item) ? "Для HTTP/3 проверяется исходящий маршрут UDP." : "Задержка измеряется по TCP до сервера.";
        if (!busy && Connection.Phase == Phase.Disconnected && Servers.SelectedItem != null)
            Detail.Text = "Нажмите круглую кнопку, чтобы подключиться.";
        Render();
    }

    private void ModeChanged(object sender, RoutedEventArgs e) { if (IsLoaded) Render(); }
    private void SettingsClick(object sender, RoutedEventArgs e) =>
        SettingsPanel.Visibility = SettingsPanel.Visibility == Visibility.Visible ? Visibility.Collapsed : Visibility.Visible;

    private void StartupClick(object sender, RoutedEventArgs e)
    {
        var enable = LaunchWithWindows.IsChecked == true;
        try
        {
            Startup.Enabled = enable;
            AddLog(enable ? "Автозапуск приложения в трее включён." : "Автозапуск приложения выключен.");
        }
        catch
        {
            LaunchWithWindows.IsChecked = !enable;
            ReportProblem("Не удалось изменить автозапуск. Проверьте разрешения Windows.");
        }
    }

    private SharingState sharing;
    private bool AutoTun => SharingProbe.PreferTunnel(TunWindows.SupportsWindows, sharing);
    private bool WantsTun => TunMode.IsChecked == true || AutoMode.IsChecked == true && AutoTun;
    private bool WantsSystem => SystemMode.IsChecked == true || AutoMode.IsChecked == true && !AutoTun;
    private string? beforeIp;

    // A previous mode's journal must never block a read-only loopback proxy.
    // TUN still requires both network recovery records to be cleared, and a
    // system proxy must not overwrite an unresolved proxy transaction.
    private bool unrecordedTun, unrecordedProxy;
    private bool TunRecoveryPending => File.Exists(LocalData.TunRecovery) || unrecordedTun;
    private bool ProxyRecoveryPending => proxy.HasRecovery || unrecordedProxy;
    private bool RecoveryBlocked => ProxyRecoveryPending || TunRecoveryPending;
    private bool NeedsRecovery(bool system, bool tunnel) =>
        (system || tunnel) && ProxyRecoveryPending || tunnel && TunRecoveryPending;
    private bool SelectedModeNeedsRecovery => AutoMode.IsChecked == true ? RecoveryBlocked : NeedsRecovery(WantsSystem,WantsTun);

    private async Task<bool> PrepareSelectedMode(bool system, bool tunnel)
    {
        if (!NeedsRecovery(system,tunnel))
        {
            if(RecoveryBlocked) AddLog("MODE_RECOVERY_INDEPENDENT · Запись другого режима сохранена; выполняются проверки выбранного режима.");
            Connection.ConfirmRecovery();
            return true;
        }
        if(labRunning) return false; // diagnostic experiments retain their stricter clean-network prerequisite
        if ((system || tunnel) && unrecordedProxy || tunnel && unrecordedTun)
        {
            ReportProblem("Восстановление исходной сети не подтверждено и запись отсутствует. Выбранный режим не запущен. Локальный прокси доступен отдельно.");
            return false;
        }
        // RepairAsync handles one record, with existing exact ownership checks
        // and explicit confirmation for any write. Do not retry indefinitely.
        if ((system || tunnel) && proxy.HasRecovery)
        {
            AddLog("MODE_RECOVERY_PRECHECK · Системный прокси.");
            await RepairAsync(new RoutedEventArgs());
            if(closeRequested || proxy.HasRecovery)return false;
        }
        if(tunnel && File.Exists(LocalData.TunRecovery))
        {
            AddLog("MODE_RECOVERY_PRECHECK · TUN.");
            await RepairAsync(new RoutedEventArgs());
            if(closeRequested || File.Exists(LocalData.TunRecovery))return false;
        }
        if(NeedsRecovery(system,tunnel))return false;
        Connection.ConfirmRecovery();
        AddLog("MODE_RECOVERY_READY · Проверка выбранного режима продолжается.");
        return true;
    }
    private bool repaired;
    private bool systemCheckFailed;
    private bool tunBaselinePassed;
    private async void RepairClick(object sender, RoutedEventArgs e) => await RepairAsync(e);

    private async Task RepairAsync(RoutedEventArgs e)
    {
        if (busy || verifying || closeRequested || exampleWindow) return;
        if (Connection.Active)
        {
            await CheckRunningConnection(true);
            if (Connection.Phase != Phase.Unstable || closeRequested) return;
            if (MessageBox.Show(this, "Проверка не прошла. Перезапустить сеанс? В перерыве возможен прямой доступ в интернет.",
                Title, MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No) != MessageBoxResult.Yes) return;
            await StopFromUi();
        }
        if (closeRequested || busy || Connection.Active) return;
        if((unrecordedTun || unrecordedProxy) && !proxy.HasRecovery && !File.Exists(LocalData.TunRecovery))
        {
            ReportProblem("Запись восстановления отсутствует. Проверьте исходную сеть вручную и перезапустите приложение.");
            return;
        }
        if (repaired && !proxy.HasRecovery && !File.Exists(LocalData.TunRecovery))
        {
            ReportProblem("Автовосстановление уже выполнялось. Сохраните отчёт или выберите другой режим вручную.");
            return;
        }
        if (proxy.HasRecovery)
        {
            if (MessageBox.Show(this,
                "Проверить и восстановить только подтверждённые настройки собственного предыдущего сеанса? Подключение VPN не будет запускаться.",
                Title, MessageBoxButton.YesNo, MessageBoxImage.Question, MessageBoxResult.No) != MessageBoxResult.Yes) return;
            if (RestoreProxy(true))
            {
                Detail.Text = "Проверка восстановления прокси завершена. Для VPN нажмите «Подключиться» отдельно.";
                if(!proxy.HasRecovery && !File.Exists(LocalData.TunRecovery))Connection.ConfirmRecovery();
            }
            Render();
            return;
        }
        if (File.Exists(LocalData.TunRecovery))
        {
            busy = true;
            Render();
            try
            {
                var review=await StaleTunRecovery.Review(LocalData.TunRecovery,true);
                if(review.State!=StaleTunState.OwnedResidual || review.Record==null)
                {
                    LogStaleRecovery(review);
                    Detail.Text = review.State==StaleTunState.AlreadyClean && !File.Exists(LocalData.TunRecovery)
                        ? "Восстановление TUN подтверждено. Теперь можно подключиться."
                        : "Проверка TUN не завершена. Запись сохранена. Причина: "+review.Code+". Экспортируйте журнал.";
                    return;
                }
                if(MessageBox.Show(this,
                    "Подтверждено собственное устройство предыдущего сеанса. Удалить только его? VPN не будет запускаться.",
                    Title,MessageBoxButton.YesNo,MessageBoxImage.Question,MessageBoxResult.No)!=MessageBoxResult.Yes)
                { AddLog("TUN_RECOVERY USER_DECLINED · Запись сохранена."); return; }
                using var previous=new TunSession(review.Record);
                await previous.RestoreAsync(CancellationToken.None);
                AddLog("TUN_RECOVERY ARCHIVED_AFTER_EXACT_REMOVE · Восстановление собственного устройства подтверждено.");
            }
            catch(Exception error){ReportProblem(Explain(error));}
            finally
            {
                busy=false;
                if(!proxy.HasRecovery && !File.Exists(LocalData.TunRecovery))Connection.ConfirmRecovery();
                Render();if(closeRequested)Close();
            }
            return; // A recovery action never refreshes proxy settings or starts a VPN.
        }
        try
        {
            if (WantsSystem || AutoMode.IsChecked == true)
            {
                if (SystemProxy.AnyInUse()) { ReportProblem("Прокси занят другим клиентом. Его настройки сохранены."); return; }
                WinInet.Refresh();
                var scope = RasProxyScope.Active();
                if (WinInet.ReadEffective().InUse || new WinInet(scope).Read().InUse)
                { ReportProblem("После обновления Windows обнаружен действующий прокси. Запись отменена."); return; }
                AddLog("Исправление · обновлён кэш WinINet, проверены LAN, RAS и действующий прокси.");
            }
            if (TunMode.IsChecked == true && TunWindows.OtherVpn()) { ReportProblem("Другой VPN активен. Его настройки сохранены."); return; }
            if (Servers.SelectedItem == null) { Render(); return; }
            repaired = true;
            AddLog("Исправление · повторный выбор маршрута и свободных портов с полной проверкой.");
            ConnectClick(Repair, e);
        }
        catch (Exception error) { ReportProblem(Explain(error)); }
    }

    private void Render()
    {
        var phase = Connection.Phase;
        var pending = !Connection.Active && phase is (Phase.Disconnected or Phase.Error or Phase.RecoveryPending) && SelectedModeNeedsRecovery;
        var presentationPhase = pending ? Phase.RecoveryPending : phase == Phase.RecoveryPending ? Phase.Disconnected : phase;
        if (rendered != presentationPhase)
        {
            var state = StatusPresentation.For(presentationPhase);
            var brush = new SolidColorBrush((Color)ColorConverter.ConvertFromString(state.Color));
            Status.Text = state.Label;
            Status.Foreground = StatusGlyph.Foreground = brush;
            StatusGlyph.Text = state.Glyph;
            Connect.BorderBrush = Pulse.Stroke = brush;
            Pulse.BeginAnimation(OpacityProperty, null);
            Pulse.Opacity = phase == Phase.Disconnected ? .45 : .85;
            if (phase == Phase.Connecting && SystemParameters.ClientAreaAnimation)
                Pulse.BeginAnimation(OpacityProperty, new DoubleAnimation(.25, .9, TimeSpan.FromMilliseconds(850)) {
                    AutoReverse = true, RepeatBehavior = RepeatBehavior.Forever
                });
            Tray?.Set(presentationPhase);
            rendered = presentationPhase;
        }

        var connected = Connection.Active;
        var editable = !labRunning && !busy && !connected && phase != Phase.Disconnecting;
        var selected = Servers.SelectedItem as Profile;
        ActionLabel.Text = phase switch {
            Phase.Connecting => "Отменить", Phase.Connected or Phase.Unstable => "Отключиться",
            Phase.Disconnecting => "Отключение…", Phase.Error => "Повторить попытку",
            _ => "Подключиться"
        };
        AutomationProperties.SetName(Connect, ActionLabel.Text);
        Connect.IsEnabled = (phase == Phase.Connecting && operation != null) || connected || editable && selected != null;
        RasLab.IsEnabled = FilterLab.IsEnabled = editable && selected != null && !RecoveryBlocked;
        Servers.IsEnabled = Modes.IsEnabled = UseWintun.IsEnabled = DiagnosticWindow.IsEnabled = editable;
        // Mode selection is not a network operation. The connection gate remains mandatory.
        SystemMode.IsEnabled = editable;
        TunMode.IsEnabled = editable && TunWindows.SupportsWindows;
        Connect.ToolTip = pending ? "При подключении программа проверит запись восстановления выбранного режима." : null;
        ModeHint.Text = connected || phase is Phase.Connecting or Phase.Disconnecting
            ? "Для смены режима сначала отключите VPN."
            : pending ? "При подключении программа проверит восстановление выбранного режима."
            : RecoveryBlocked ? "Запись другого режима сохранена. Выбранный режим проверяется отдельно."
            : !TunWindows.SupportsWindows ? "Для TUN нужна Windows 10 22H2 x64 или новее." : "";


        Paste.IsEnabled = Import.IsEnabled = Subscribe.IsEnabled = editable && storageReady;
        Rename.IsEnabled = Remove.IsEnabled = Paste.IsEnabled && selected != null;
        Latency.IsEnabled = selected != null && !measuring && !busy;
        Repair.Content = !connected && proxy.HasRecovery ? "Восстановить прокси" : !connected && File.Exists(LocalData.TunRecovery) ? "Восстановить TUN" : pending ? "Проверить восстановление" : "Исправить автоматически";
        Repair.IsEnabled = !exampleWindow && !labRunning && (selected != null || RecoveryBlocked) && !busy && !verifying && (editable || connected);
        Verify.IsEnabled = connected && !manualVerification && !exampleWindow;
        SelectedServer.Text = selected?.DisplayName ?? "Выберите сервер";
        EmptyServers.Visibility = ProfilesList.Count == 0 ? Visibility.Visible : Visibility.Collapsed;

        var mode = connected ? Connection.SystemProxy : WantsSystem;
        var modeText = tun != null || startingTun || !connected && WantsTun ? "VPN-туннель TUN" :
            mode ? "Системный прокси Windows" : "Локальный прокси";
        if (editable && AutoMode.IsChecked == true && !proxy.HasRecovery && !File.Exists(LocalData.TunRecovery))
            ModeHint.Text = "Авто проверит общий доступ ICS перед подключением. При ошибке режим не меняется.";
        if (editable && AutoMode.IsChecked == true) modeText = "Авто · выбор при подключении";
        var protocol = selected == null ? "" : "VLESS · " + Transport(selected.Transport) +
            (selected.Security == "none" ? " (тестовый)" : " · " + selected.Security.ToUpperInvariant()) + "  |  ";
        ConnectionMeta.Text = protocol + modeText + (Connection.ConnectedAt is { } active
            ? "  |  " + Uptime(DateTimeOffset.Now - active) : "");
        CoreCheck.Text = CheckText("Xray", Check.Xray);
        ProxyCheck.Text = CheckText("Локальный прокси", Check.Proxy);
        TrafficCheck.Text = exampleWindow ? "example.com: HTTPS и поток TUN подтверждены; исходные проверки см. в журнале." : tunBaselinePassed && (tun != null || tunEnd != null || startingTun)
            ? "HTTPS через VLESS до TUN: ✓  ·  " + CheckText("HTTPS через TUN", Check.Https)
            : CheckText("HTTPS через VLESS", Check.Https);
        SystemCheck.Text = "Системный прокси: " + (systemCheckFailed ? "проверка не пройдена" : Connection.SystemProxy ? "включён" : proxy.Active || proxy.HasRecovery ? "требует проверки" : "не управляется ПОМОГАТОР");
        TunCheck.Text = tun == null && !startingTun && TunRecoveryPending ? "TUN: сохранена запись восстановления; другие режимы проверяются отдельно." : tunStatus;
        ExternalCheck.Text = ipStatus;
        CheckedAt.Text = (lastCheck ?? Connection.ConnectedAt) is { } stamp ? "Последняя проверка: " + stamp.ToLocalTime().ToString("HH:mm:ss") : "Проверок ещё не было.";
    }

    private static string Uptime(TimeSpan span) => $"{(long)span.TotalHours:00}:{span.Minutes:00}:{span.Seconds:00}";

    private static string Transport(string name) => name switch {
        "raw" => "TCP", "ws" => "WebSocket", "grpc" => "gRPC", "xhttp" => "XHTTP", "httpupgrade" => "HTTPUpgrade", _ => name
    };

    private string CheckText(string label, Check check) => label + ": " + (Connection.Result(check) switch {
        CheckResult.Passed => "✓ пройдено", CheckResult.Failed => "! сбой", _ => "— ожидает"
    });

    private bool labRunning, labCancelled, labClean;
    private void CompareNative(int port)
    {
        var before=new WinInet().Read();
        var plan=proxy.BeginNativeComparison(port,core!.ProcessId,AddLog);
        var process=new System.Diagnostics.ProcessStartInfo(Path.Combine(Environment.SystemDirectory,"rundll32.exe"))
            {UseShellExecute=false};
        process.ArgumentList.Add(Path.Combine(Environment.SystemDirectory,"shell32.dll")+",Control_RunDLL");
        process.ArgumentList.Add(Path.Combine(Environment.SystemDirectory,"inetcpl.cpl")+",,4");
        using var panel=System.Diagnostics.Process.Start(process);
        var confirmed=MessageBox.Show(this,
            $"В окне «Свойства браузера» выберите «Подключения» и «{plan.Connection}». Нажмите «Настройка» для этого подключения. Не меняйте LAN и данные входа.\n\nЗапишите исходные значения для возврата. Включите прокси для этого подключения. Адрес 127.0.0.1, порт {port}. Сохраните оба окна Windows кнопками ОК.\n\nТолько затем нажмите ОК здесь. Если нужного подключения нет, закройте окна без сохранения и нажмите «Отмена».",
            Title,MessageBoxButton.OKCancel,MessageBoxImage.Information,MessageBoxResult.Cancel);
        var saved=new WinInet(plan.Connection).Read();
        var sameLan=new WinInet().Read()==before;
        AddLog($"Сравнение PPPoE · окно Windows · адрес {saved.Server==plan.Applied.Server} · флаги {saved.Flags} · LAN без изменений {sameLan} · эффективный прокси {WinInet.ReadEffective()==plan.Applied}");
        if(confirmed!=MessageBoxResult.OK || saved!=plan.Applied || !sameLan || proxy.ScopeChanged)
            throw new VpnError("Штатная запись активного PPPoE не подтверждена или опыт отменён.");
    }

    private async void LabClick(object sender, RoutedEventArgs e)
    {
        if (labRunning || busy || Connection.Active || Servers.SelectedItem is not Profile profile) return;
        if (TunEgress.UsesQuic(profile)) { ReportProblem("Эксперимент требует профиль TCP."); return; }
        bool native=sender==RasLab;
        if(native && MessageBox.Show(this,"Отдельный опыт на активном PPPoE. Программа проверит запись выключенного адреса и вернёт исходное значение. Затем вам понадобится временно включить локальный прокси через окно Windows и подтвердить сохранение. Закройте приложения с чувствительным трафиком. При отказе отката потребуется вернуть исходные значения в этом окне. Продолжить?",
            Title,MessageBoxButton.YesNo,MessageBoxImage.Warning,MessageBoxResult.No)!=MessageBoxResult.Yes)return;
        if (!native && MessageBox.Show(this, "Диагностика займёт несколько минут. Будут по очереди проверены локальный прокси, настройки LAN и PPPoE (включая резервную запись в реестр текущего пользователя), затем TUN с запросом UAC. После отключения проверяется обычный HTTPS без прокси. Для одной пробы 1.1.1.1:443 Packet Monitor временно запишет первые 54 байта пакетов, включая возможное начало данных. В отчёт попадут только признаки TCP и коды событий. Не запускайте другие записи PktMon во время проверки. Между проверками и до установки всех фильтров возможен прямой интернет. DNS клиентов ICS может прерваться. Закройте приложения с чувствительным трафиком. В конце программа отключится и предложит сохранить отчёт. Начать?",
            Title, MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No) != MessageBoxResult.Yes) return;
        var original = new[] { AutoMode, SystemMode, LocalMode, TunMode }.FirstOrDefault(m => m.IsChecked == true) ?? AutoMode;
        labRunning = true;
        labCancelled = false;
        labClean = true;
        try
        {
            foreach (var mode in (native ? new[]{SystemMode} : new[] { LocalMode, SystemMode, TunMode }))
            {
                if (labCancelled || closeRequested || proxy.HasRecovery || File.Exists(LocalData.TunRecovery)) break;
                var originalRas = RasProxyScope.Active();
                var originalLan = new WinInet().Read();
                var originalEntry = new WinInet(originalRas).Read();
                var originalEffective = WinInet.ReadEffective();
                mode.IsChecked = true;
                AddLog("Эксперимент · " + mode.Content);
                if(native && originalRas==null){AddLog("Сравнение отменено · нет активного PPPoE.");break;}
                await ConnectAsync(sender);
                if (closeRequested) return;
                AddLog("Проверка · " + Status.Text + " · " + TrafficCheck.Text + " · " + SystemCheck.Text);
                if (Connection.Active) await StopFromUi();
                if (closeRequested) return;
                if (mode!=LocalMode)
                {
                    bool exact=originalRas==RasProxyScope.Active() && originalLan==new WinInet().Read() &&
                        originalEntry==new WinInet(originalRas).Read() && originalEffective==WinInet.ReadEffective();
                    AddLog($"После {mode.Content} · исходные LAN, RAS и действующий прокси совпали {exact}");
                    if(native && (!exact || proxy.HasRecovery))
                        MessageBox.Show(this,"Возврат настроек не подтверждён. Откройте «Свойства браузера» → «Подключения» и верните исходные параметры прокси выбранного PPPoE. Затем запустите программу повторно.",Title,MessageBoxButton.OK,MessageBoxImage.Warning);
                    if (!exact || !labClean) {AddLog("Проверка прервана. Исходная сеть не подтверждена."); break;}
                }
                if (!closeRequested && !labCancelled && mode!=LocalMode && !proxy.HasRecovery &&
                    !File.Exists(LocalData.TunRecovery) && !SystemProxy.AnyInUse() && !TunWindows.OtherVpn())
                {
                    using var deadline=new CancellationTokenSource(TimeSpan.FromSeconds(14));
                    using var normal=new HttpClient(new HttpClientHandler { UseProxy=false, AllowAutoRedirect=false, UseCookies=false });
                    try
                    {
                        var elapsed=await InternetHealth.ProbeAsync(normal,deadline.Token);
                        AddLog($"После {mode.Content} · обычный HTTPS без прокси " + (elapsed.HasValue?"подтверждён":"не подтверждён"));
                    }
                    catch (Exception) { AddLog("После отключения обычный HTTPS не подтверждён."); }
                }
                if (closeRequested) return;
                if (proxy.HasRecovery || File.Exists(LocalData.TunRecovery))
                { AddLog("Проверка прервана: требуется восстановление."); break; }
            }
        }
        catch (Exception error) { if (!closeRequested) ReportProblem(Explain(error)); }
        finally
        {
            if (!closeRequested && Connection.Active) Stop(false);
            labRunning = false;
            if (!closeRequested) { original.IsChecked = true; Render(); }
        }
        if (!closeRequested)
        {
            Detail.Text = "Эксперимент завершён. Подключение выключено. Результаты — в журнале.";
            ExportClick(sender, e);
        }
    }

    private async void ConnectClick(object sender, RoutedEventArgs e)
    {
        if (labRunning) labCancelled = true;
        await ConnectAsync(sender);
    }

    private async Task ConnectAsync(object sender)
    {
        if (Connection.Phase == Phase.Connecting)
        {
            Connection.BeginStop();
            operation?.Cancel();
            return;
        }
        if (Connection.Active) { await StopFromUi(); return; }
        if (busy || Servers.SelectedItem is not Profile profile) return;
        if (sender != Repair) repaired = false;

        if (AutoMode.IsChecked == true || TunMode.IsChecked == true)
        {
            busy = true;
            Render();
            try
            {
                sharing = await Task.Run(SharingProbe.Read).WaitAsync(TimeSpan.FromSeconds(3));
            }
            catch (Exception) { sharing = SharingState.Unknown; }
            finally { busy = false; Render(); }
            if (closeRequested) { Close(); return; }
            AddLog(sharing switch {
                SharingState.Active => "ICS включена. Настройки раздачи не меняются.",
                SharingState.Off => "Общий доступ ICS не обнаружен.",
                _ => "Windows не подтвердила состояние ICS."
            });
        }
        var systemMode = WantsSystem;
        var tunMode = WantsTun;
        if (!await PrepareSelectedMode(systemMode,tunMode))
        {
            if(!closeRequested) { AddLog("MODE_RECOVERY_BLOCKED · Выбранный режим не запущен; другие режимы доступны отдельно."); Render(); }
            return;
        }
        if(closeRequested)return;
        if (!labRunning && systemMode && MessageBox.Show(this,
            (AutoMode.IsChecked != true ? "" : sharing == SharingState.Active ?
                "Обнаружена раздача ICS. Выбран прокси только для совместимых программ ПК. Телефон не защищён этим режимом. " :
                sharing == SharingState.Unknown ? "Состояние ICS неизвестно. Авто предлагает прокси только для совместимых программ ПК. " : "") +
            "Включить системный прокси после проверки VLESS? При PPPoE прокси задаётся для LAN текущего пользователя и активного подключения. При отказе WinINet возможна временная запись в реестр текущего пользователя. Исходные параметры сохраняются для восстановления.",
            Title, MessageBoxButton.YesNo, MessageBoxImage.Question, MessageBoxResult.No) != MessageBoxResult.Yes) return;
        bool lab = tunMode && labRunning;
        bool confirmTun = true;
#if TUN_AB_UI
        confirmTun = !TunAbFixture.Active; // Only the isolated UI runner, never the field build.
#endif
        if (confirmTun && !lab && tunMode && MessageBox.Show(this,
            "Запустить TUN с правами администратора? Выбранный драйвер создаст временный интерфейс, маршруты IPv4 и DNS на этом интерфейсе. " +
            "IPv6 будет блокироваться до завершения. Для TUN весь публичный трафик идёт через выбранный VLESS. " +
            "Прямые правила полного профиля применяются в режимах прокси. Во время сеанса могут быть недоступны DNS-запросы через ICS.",
            Title, MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No) != MessageBoxResult.Yes) return;
        using var source = new CancellationTokenSource();
        operation = source;
        busy = true;
        lastCheck = null;
        startingTun = tunMode;
        systemCheckFailed = tunBaselinePassed = false;
        tunObservation = null;
        tunChecks = null;
        exampleWindow = false;
        tunStage = tunMode ? "подготовка и поиск рабочего маршрута" : null;
        tunEngineNote = tunEnd = null;
        ipStatus = "Внешний IP: ожидает проверки.";
        tunStatus = tunMode ? "TUN: подготовка." : "TUN: выключен.";
        healthPolicy = new HealthPolicy();
        Connection.Begin();
        Check? stage = null;
        bool applyingSystem = false;
        try
        {
            Detail.Text = "Проверка TCP-порта VPN-сервера…";
            IPAddress? peer = null;
            TunRecovery? recovery = null;
            if (tunMode)
            {
                if (!TunWindows.SupportsWindows)
                    throw new VpnError("Для этого режима нужна Windows 10 22H2 x64 или новее.");
                if (TunWindows.OtherVpn() || SystemProxy.AnyInUse())
                    throw new VpnError("Обнаружен другой VPN, UBoost или активный системный прокси. Выберите локальный прокси или завершите другой клиент самостоятельно.");
                if(UseWintun.IsChecked!=true)
                {
                    tunStage="проверка и подготовка драйвера TAP-Windows6";
                    Detail.Text="Проверяем подписанный драйвер TAP-Windows6…";
                    if(!await TapDriverSetup.EnsureAsync(()=>MessageBox.Show(this,
                        "Драйвер TAP-Windows6 отсутствует. Установить официальный подписанный пакет OpenVPN 2.7.10 из комплекта? " +
                        "Будут установлены TAP, необходимый tapctl и компонент OpenVPN с его службой. " +
                        "Профили VPN и настройки защиты не меняются. Запрос Windows на права администратора обязателен. " +
                        "При отказе туннель не запускается; Wintun остаётся резервом.",
                        Title,MessageBoxButton.YesNo,MessageBoxImage.Question,MessageBoxResult.No)==MessageBoxResult.Yes,AddLog,source.Token))
                    {
                        source.Cancel();
                        source.Token.ThrowIfCancellationRequested();
                    }
                    if(TunWindows.OtherVpn() || SystemProxy.AnyInUse())
                        throw new VpnError("После подготовки TAP обнаружено другое активное VPN-подключение или прокси. TUN не запущен.");
                }
                LogSecurityContext();
            }

            beforeIp = null;
            if ((systemMode || tunMode) && !SystemProxy.AnyInUse() && !TunWindows.OtherVpn())
            {
                using var baseline = new HttpClient(new HttpClientHandler { UseProxy = false, AllowAutoRedirect = false, UseCookies = false });
                Detail.Text = "Проверяем внешний IP до подключения…";
                beforeIp = await InternetHealth.ExternalIpAsync(baseline, source.Token);
            }
            var executable = tunMode ? TunConfig.Executable : "xray.exe";
            var path = Path.Combine(AppContext.BaseDirectory, executable);
            if (!File.Exists(path)) throw new VpnError($"В комплекте отсутствует {executable}. Распакуйте архив полностью.");
            int port = 0;
            TunProbe? baselineProbe = null;
            if (tunMode)
            {
                tunStage = "проверка IPv4 сервера и HTTPS через VLESS до TUN";
                Detail.Text = "Проверка HTTPS через VLESS до запуска TUN…";
                using (var direct = new HttpClient(new HttpClientHandler { UseProxy = false, AllowAutoRedirect = false, UseCookies = false }))
                {
                    var ordinary = await InternetHealth.ProbeAsync(direct, source.Token);
                    AddLog(ordinary.HasValue ? "Обычный HTTPS до TUN доступен, системный прокси выключен для пробы." :
                        "Обычный HTTPS до TUN не подтверждён.");
                }
                VerifiedPeer verified;
                try
                {
                    try { verified = await TunPeerSelection.Open(profile, path, AddLog, source.Token); }
                    catch (NoVerifiedPeer first) when (!labRunning && ProfilesList.Count == 2 && !source.IsCancellationRequested)
                    {
                        AddLog(first.Message);
                        var reserve = ProfilesList.First(p => !ReferenceEquals(p, profile));
                        if (MessageBox.Show(this, $"Проверить другой сохранённый профиль «{reserve.DisplayName}» и использовать его при успешном HTTPS?",
                            Title, MessageBoxButton.YesNo, MessageBoxImage.Question, MessageBoxResult.No) != MessageBoxResult.Yes) throw;
                        verified = await TunPeerSelection.Open(reserve, path, AddLog, source.Token);
                        profile = reserve;
                        Servers.SelectedItem = reserve;
                    }
                }
                catch (NoVerifiedPeer error) { throw new VpnError(error.Message, error.FailedCheck); }
                core = verified.Core;
                recovery = verified.Recovery with { UseTap=UseWintun.IsChecked!=true };
                peer = verified.Address;
                baselineProbe = verified.Baseline;
                tunBaselinePassed = verified.Baseline.Success;
                checkPort = port = core.Port;
                socksPort = null;
                LatencyText.Text = "Сервер выбран по проверенному HTTPS через VLESS.";
            }
            else
            {
                var latency = await Xray.CheckServerAsync(profile, source.Token);
                LatencyText.Text = TunEgress.UsesQuic(profile) ? "Маршрут UDP выбран." :
                    $"Задержка TCP до сервера: {Math.Round(latency.TotalMilliseconds)} мс.";
                stage = Check.Xray;
                Detail.Text = "Запуск Xray…";
                core = await Xray.StartWithPortsAsync(path, () =>
                {
                    port = Xray.FreePort();
                    checkPort = profile.Full == null ? port : DistinctPort(port);
                    socksPort = profile.Full?.SocksTag != null ? DistinctPort(port, checkPort) : null;
                    return (XrayConfig.Create(profile, port, checkPort, socksPort), port,
                        new int?[] { checkPort, socksPort }.OfType<int>().Distinct().ToArray());
                }, source.Token, WindowsLifetime.Attach, WindowsLifetime.OwnsLoopback);
            }
            Connection.Record(Check.Xray, CheckResult.Passed);
            AddLog("Процесс Xray запущен.");
            Connection.Record(Check.Proxy, CheckResult.Passed);
            AddLog("Локальные порты принадлежат Xray и принимают подключения.");

            stage = null;
            TimeSpan result;
            TunProbe? example = null;
            if (recovery != null)
            {
                tunStage = "запуск TUN и подтверждение параметров Windows";
                Detail.Text = "Ожидание интерфейса, IPv4-адреса, маршрутов и DNS TUN…";
                tun = new TunSession(recovery);
#if TUN_AB_UI
                if(TunAbFixture.Active) abRecord=recovery;
#endif
                try { await tun.StartAsync(profile, source.Token, lab); recovery=tun.Record; }
                finally
                {
                    tunEngineNote = tun.EngineNote;
                    if (tunEngineNote != null) AddLog(tunEngineNote);
                    tunObservation = tun.Observation ?? new TunObservation(TunWindows.ExpectedGuid(recovery), TunConfig.Adapter(recovery.Id),
                        Uplink: recovery.Before.Uplink, ExpectedDns: recovery.InstalledDns, ErrorCode: "TUN_NO_SNAPSHOT");
                }
                tunStatus = "TUN: параметры виртуального интерфейса подтверждены.";
                AddLog(tunStatus);
                tunStage = "проверка DNS и HTTPS";
                Detail.Text = "Сравниваем HTTPS через TUN и локальный вход того же Xray…";
                tunChecks = await TunConnectivity.Run(tun, source.Token, core, baselineProbe);
                Connection.Record(Check.Https, tunChecks.Https.Success ? CheckResult.Passed : CheckResult.Failed);
                foreach (var line in tunChecks.Lines()) AddLog(line);
                if (!tunChecks.Success)
                {
                    tunStage = tunChecks.FailedStage;
                    if (lab) throw new VpnError(tunChecks.Failure);
                    AddLog("Исходные проверки не прошли: " + tunChecks.Failure);
                }
                // Compare both topologies using the same actual tuple proof,
                // even if the old aggregate HTTPS checks passed.
                if (!lab)
                {
                    tunStage = "однократный HTTPS example.com через TUN";
                    Detail.Text = "Один дополнительный HTTPS example.com через TUN…";
                    example = await TunExampleProbe.Run(tun, source.Token, AddLog);
                    AddLog(example.Line("Дополнительная проба"));
                    if (!example.Success)
                        throw new VpnError((tunChecks.Success ? "" : tunChecks.Failure + " · ") + example.Outcome);
                }
                tunStage = "повторное подтверждение интерфейса и маршрутов после проверки трафика";
                var finalObservation = TunWindows.Observe(recovery);
                if (finalObservation.Failure is { } readinessFailure)
                {
                    tunObservation = finalObservation with { WaitedMilliseconds = tunObservation?.WaitedMilliseconds ?? 0 };
                    throw new VpnError(readinessFailure);
                }
                if (!TunWindows.Same(recovery.Before, TunWindows.Capture(peer!)))
                    throw new VpnError("Состояние исходного интерфейса изменилось во время проверки TUN.");
                tunStatus = example != null ? "TUN: отдельный HTTPS example.com подтверждён на TUN; прежние проверки см. в журнале." :
                    "TUN: интерфейс, маршруты, системный DNS и HTTPS через TUN подтверждены. IPv6 блокируется.";
                peerHost = profile.Host;
                peerDnsMismatch = false;
                nextPeerCheck = Environment.TickCount64 + 120000;
                result = TimeSpan.FromMilliseconds(example?.Milliseconds ?? tunChecks.Https.Milliseconds);
            }
            else
            {
                stage = Check.Https;
                Detail.Text = "Контрольные HTTPS-запросы через выбранный VLESS…";
                using var http = NetworkProbeClient();
                result = await InternetHealth.ProbeAsync(http, source.Token, AddLog) ??
                    throw new VpnError("Контрольные адреса не ответили через выбранный VLESS. Доступ не подтверждён.");
            }
            lastCheck = DateTimeOffset.Now;
            Connection.Record(Check.Https, CheckResult.Passed);
            AddLog(example == null ? $"HTTPS через выбранный VLESS подтверждён за {Math.Round(result.TotalMilliseconds)} мс." :
                "EXAMPLE · контрольный HTTPS подтверждён; исходные проверки остаются в журнале.");

            stage = Check.Xray;
            source.Token.ThrowIfCancellationRequested();
            if (!core.Running)
            {
                if (tunMode) tunEngineNote = BridgeExit(core.ExitCode);
                throw new VpnError("Xray завершился после проверки.");
            }
            if (tun is { Running: false } closedTun)
            {
                tunEngineNote = await closedTun.ReadEngineStop();
                throw new VpnError("Помощник TUN завершился после проверки трафика.");
            }
            if (tunMode) tunStage = "проверки запуска завершены";
            stage = null;
            if (systemMode)
            {
                applyingSystem = true;
                Detail.Text = "Применяем и проверяем настройки WinINet…";
                if(sender==RasLab) CompareNative(checkPort);
                else
                {
                    var ownerPid = core.ProcessId;
                    await Task.Run(() => proxy.Enable(checkPort, ownerPid, line => Dispatcher.Invoke(() => AddLog(line))));
                }
                source.Token.ThrowIfCancellationRequested();
                if (proxy.ScopeChanged) throw new VpnError("PPPoE изменилось во время применения прокси.");
                Detail.Text = "Проверяем HTTPS через системный прокси Windows…";
                await SystemProxy.CheckIndependent(checkPort,core.ProcessId,AddLog,source.Token);
                await SystemProxy.VerifyAsync(checkPort, source.Token);
                source.Token.ThrowIfCancellationRequested();
                if (proxy.ScopeChanged || proxy.ReleaseIfChanged(AddLog))
                    throw new VpnError("Windows изменила параметры после HTTPS-проверки.");
                AddLog("Windows подтвердила адрес системного прокси. HTTPS проверен через выбранный прокси. Настройки Chrome проверяются отдельно.");
            }
            health = new CancellationTokenSource();
            // Diagnostic mode retains the proven 60-second field-test behavior.
            // Longer use is explicit and requires all old DNS/HTTPS checks as well
            // as the independent packet-confirmed example.com probe.
            exampleWindow = UseDiagnosticWindow(example is { Success:true },tunChecks?.Success==true,
                DiagnosticWindow.IsChecked!=false);
            if(example is { Success:true } && !exampleWindow)
                AddLog("TUN_CONTINUOUS · исходные проверки и example.com подтверждены; штатный контроль сети активен.");
            else if(example is { Success:true } && DiagnosticWindow.IsChecked==false)
                AddLog("TUN_CONTINUOUS_DENIED · исходные проверки не все пройдены; только диагностическое окно.");
            exampleDeadline = Environment.TickCount64 + TunExampleProbe.WindowSeconds * 1000L;
            ScheduleHealth(exampleWindow ? null : healthPolicy.Observe(true));
            Connection.Confirm(lastCheck.Value, systemMode);
            repaired = false;
            Detail.Text = exampleWindow ? "Диагностическое окно: 60 секунд, один контроль внешнего IP. Можно отключиться штатно." :
                tunMode ? "IPv4 идёт через туннель. IPv6 в этом сеансе блокируется." :
                $"HTTP 127.0.0.1:{port}" + (socksPort is { } sock ? $"   ·   SOCKS 127.0.0.1:{sock}" : "");
            if (exampleWindow) { AddLog("EXAMPLE_WINDOW 60 секунд; один контроль IP, затем штатная остановка."); _ = CheckExampleExternalIp(core, health.Token); }
            else if (labRunning) await CheckExternalIp(core, health.Token);
            else _ = CheckExternalIp(core, health.Token);
        }
        catch (Exception) when (source.IsCancellationRequested)
        {
            if (tunMode) tunEnd = "подключение отменено пользователем";
            Stop(false);
            AddLog("Подключение отменено.");
        }
        catch (Exception error)
        {
            if (applyingSystem) systemCheckFailed = true;
            else if (((error as VpnError)?.FailedCheck ?? stage) is { } failed) Connection.Record(failed, CheckResult.Failed);
            lastCheck = DateTimeOffset.Now;
            if (tunMode)
            {
                if (tun is { } session && !session.Running)
                    tunEngineNote = await session.ReadEngineStop() ?? tunEngineNote;
                tunEnd = Explain(error);
            }
            Stop(true, Explain(error));
        }
        finally
        {
            operation = null;
            startingTun = false;
            busy = false;
            Render();
            if (closeRequested) Close();
        }
    }

#if TUN_AB_UI
    private TunRecovery? abRecord;
    private bool abRuntimeFaultArmed, abRuntimeFaultMonitor;
    // Fault injection only in the isolated stand. The field client contains no such path.
    private async Task<bool> AbCrashActiveEngine()
    {
        if(!TunAbFixture.Active || TunAbFixture.RollbackMode!="active-fault" ||
            Environment.GetEnvironmentVariable("GITHUB_ACTIONS")!="true" ||
            Environment.GetEnvironmentVariable("RUNNER_ENVIRONMENT")!="github-hosted" ||
            Connection.Phase!=Phase.Connected || tun is not { Running:true } session ||
            tunObservation is not { Ready:true } seen || seen.Index<=0 || session.EnginePid<=0)
        {
            AddLog("AB_RUNTIME_FAULT_PREREQUISITES_UNKNOWN");
            return false;
        }
        try
        {
            using var child=System.Diagnostics.Process.GetProcessById(session.EnginePid);
            var expected=Path.Combine(AppContext.BaseDirectory,TunConfig.Executable);
            if(child.HasExited || !string.Equals(child.MainModule?.FileName,expected,StringComparison.OrdinalIgnoreCase) ||
                !session.Running || session.Observation?.Index!=seen.Index)
                throw new InvalidOperationException("Owned engine unconfirmed");
            AddLog($"AB_RUNTIME_FAULT_BEGIN connected=True exact_image=True if={seen.Index} pid={session.EnginePid}");
            abRuntimeFaultArmed=true;
            child.Kill(entireProcessTree:false);
            using(var limit=new CancellationTokenSource(TimeSpan.FromSeconds(5)))
                await child.WaitForExitAsync(limit.Token);
            if(!child.HasExited)throw new InvalidOperationException("Owned engine exit unconfirmed");
            AddLog("AB_RUNTIME_FAULT_EXIT expected=True confirmed=True");
            var until=Environment.TickCount64+25000;
            while((Connection.Active||tun!=null) && Environment.TickCount64<until)
                await Task.Delay(100);
            bool autoRestored=abRuntimeFaultMonitor&&!Connection.Active&&tun==null;
            AddLog($"AB_RUNTIME_FAULT_AUTO_RESTORED {autoRestored}");
            return autoRestored;
        }
        catch(Exception e)
        {
            AddLog("AB_RUNTIME_FAULT_UNKNOWN "+e.GetType().Name);
            return false;
        }
        finally { abRuntimeFaultArmed=false; }
    }
    internal async Task<bool> RunAbUi(Profile profile,bool direct,string report)
    {
        if(!TunAbFixture.Active || !IsVisible || Connection.Active || busy || proxy.HasRecovery || File.Exists(LocalData.TunRecovery))
            throw new InvalidOperationException("UI fixture not clean/visible");
        TunAbFixture.Direct=direct;
        abRecord=null;
        abRuntimeFaultArmed=abRuntimeFaultMonitor=false;
        ProfilesList.Clear();
        ProfilesList.Add(profile);
        Servers.SelectedIndex=0;
        TunMode.IsChecked=true;
        UseWintun.IsChecked=Environment.GetEnvironmentVariable("PMT_AB_WINTUN_FALLBACK")=="1";
        journal.Clear();
        AddLog("AB UI "+(direct?"B":"A")+" · окно открыто; режим TUN; старт штатного ConnectAsync");
        var before=TunWindows.Capture(IPAddress.Parse(profile.Host));
        await ConnectAsync(Connect);
        var state=Connection.Phase;
        var proof=journal.Any(x=>x.Contains(UseWintun.IsChecked==true?"EXAMPLE_WINTUN_CONFIRMED":"EXAMPLE_TAP_CONFIRMED") && x.Contains("body_bytes=1265")) && journal.Any(x=>x.Contains("EXAMPLE_PATH MATCH")) &&
            journal.Any(x=>x.Contains("EXAMPLE_PEER ") && x.Contains("scope_confirmed=True"));
        var recovery=abRecord;
        bool controlledFault=TunAbFixture.RollbackMode=="fault";
        bool faultConfirmed=direct && journal.Any(x=>x.Contains("helper=stand-fault-confirmed")) &&
            journal.Any(x=>x.Contains("STAND_CONTROLLED_XRAY_EXIT_AFTER_WINTUN"));
        bool topology=journal.Any(x=>x.Contains(direct?"TUN B · напрямую":"TUN A · VLESS через loopback")) || faultConfirmed;
        AddLog("AB_TOPOLOGY "+(topology?"MATCH":"UNKNOWN"));
        bool passed=controlledFault ? faultConfirmed && state!=Phase.Connected && !proof :
            state==Phase.Connected && proof && topology;
        AddLog($"AB_CONTROLLED_FAULT expected={controlledFault} confirmed={faultConfirmed}");
        AddLog($"AB_UI {state} proof={proof} status={Status.Text}");
        try {
            if(!controlledFault && passed)
            {
                bool independent=false;
                try { independent=await TunAbFixture.Independent(tunObservation?.Index??0,AddLog); }
                catch(Exception e) { AddLog("AB_INDEPENDENT_ERROR "+e.GetType().Name); }
                AddLog($"AB_INDEPENDENT_HTTPS {independent}");
                passed &= independent;
                if(TunAbFixture.Wfp004) passed &= await TunAbFixture.WfpRead(tunObservation?.Index??0,AddLog);
                if(TunAbFixture.RollbackMode=="active-fault" && passed) passed &= await AbCrashActiveEngine();
            }
            if(Connection.Active)await StopFromUi();
        }
        finally {
            recovery=abRecord??recovery;
            bool? adapter=null,baseline=null;
            try { if(recovery!=null)adapter=TunWindows.Clean(recovery); } catch{}
            try { baseline=TunWindows.MatchesBaseline(before,TunWindows.Capture(IPAddress.Parse(profile.Host))); } catch{}
            bool recoveryAbsent=!File.Exists(LocalData.TunRecovery);
            var clean=adapter==true && recoveryAbsent && baseline==true;
            AddLog($"AB_AUTO_WINTUN_REMOVED {adapter?.ToString()??"UNKNOWN"}");
            AddLog($"AB_AUTO_BASELINE_MATCH {baseline?.ToString()??"UNKNOWN"}");
            AddLog($"AB_AUTO_RECOVERY_RECORD_ABSENT {recoveryAbsent}");
            AddLog($"AB_RESTORE {clean} phase={Connection.Phase}");
            bool captured=recovery!=null && TunWindows.SessionInstance(recovery,recovery.PnpInstanceId) && recovery.DeviceLaunchAttempted;
            AddLog($"AB_SESSION_PNP_SAVED {captured}");
            if(recovery?.CleanupFailure!=null)AddLog("AB_CLEANUP_FAILURE "+recovery.CleanupFailure);
            bool repeat=false,foreignRejected=false,missingRejected=false;
            if(clean && captured && recovery!=null)
            {
                string? code=null;
                repeat=await TunWindows.Recover(recovery,c=>code=c) && code=="already-clean" && TunWindows.Clean(recovery);
                code=null;
                var foreign=Environment.GetEnvironmentVariable("PMT_AB_FOREIGN_PNP");
                if(TunWindows.IsWintunInstance(foreign) && !TunWindows.SameInstance(recovery.PnpInstanceId,foreign))
                    foreignRejected=!await TunWindows.Recover(recovery with { PnpInstanceId=foreign },c=>code=c) &&
                        code is "session-pnp-ownership-mismatch" or "session-pnp-id-unknown";
                code=null;
                missingRejected=!await TunWindows.Recover(recovery with { PnpInstanceId=null },c=>code=c) &&
                    code=="session-pnp-id-unknown";
            }
            AddLog($"AB_REPEAT_CLEAN_NOOP {repeat}");
            AddLog($"AB_FOREIGN_ID_REJECTED {foreignRejected}");
            AddLog($"AB_MISSING_ID_REJECTED {missingRejected}");
            bool ordinary=false;
            try {
                using var http=new HttpClient(new HttpClientHandler{UseProxy=false,AllowAutoRedirect=false,UseCookies=false});
                using var timeout=new CancellationTokenSource(TimeSpan.FromSeconds(10));
                ordinary=await InternetHealth.ProbeAsync(http,timeout.Token)!=null;
            }catch{}
            AddLog($"AB_ORDINARY_HTTPS {ordinary}");
            File.WriteAllLines(report,journal,Encoding.UTF8);
            if(!clean||!ordinary)AddLog("AB_CLEANUP_OR_HTTPS_NOT_CONFIRMED");
            File.WriteAllLines(report,journal,Encoding.UTF8);
            passed &= clean && ordinary && captured && repeat && foreignRejected && missingRejected;
        }
        if(!topology)return false;
        return passed;
    }
#endif

    private static int DistinctPort(params int[] reserved)
    {
        for (var i = 0; i < 10; i++)
        {
            var port = Xray.FreePort();
            if (!reserved.Contains(port)) return port;
        }
        throw new VpnError("Не удалось выделить отдельные локальные порты. Повторите подключение.");
    }

    internal static bool UseDiagnosticWindow(bool examplePassed,bool initialChecksPassed,bool diagnosticRequested) =>
        examplePassed && (diagnosticRequested || !initialChecksPassed);

    private async Task StopFromUi()
    {
        if (!Connection.Active) return;
        Connection.BeginStop();
        await Dispatcher.Yield(DispatcherPriority.Background);
        if (Connection.Phase == Phase.Disconnecting) Stop(false);
    }

    private void Stop(bool failed, string? reason = null)
    {
        bool warn = failed && Connection.Active;
        exampleWindow = false;
        Connection.BeginStop();
        health?.Cancel();
        health?.Dispose();
        health = null;
        var restored = RestoreProxy();
        if (tun != null && tunEnd == null)
            tunEnd = reason ?? "штатная остановка по запросу пользователя";
        var routeRestored = FinishTun();
        if(!restored && !proxy.HasRecovery) unrecordedProxy=true;
        if(!routeRestored && !File.Exists(LocalData.TunRecovery)) unrecordedTun=true;
        if(labRunning) labClean &= restored && routeRestored;
        try { core?.Dispose(); }
        catch (Exception error)
        {
            failed = true;
            AddLog("Ошибка остановки ядра. Код " + Code(error) + ".");
        }
        core = null;
        var detail = reason ?? (failed ? "Сеанс завершён с ошибкой." : "Сеанс завершён.");
        if (!restored) detail += " Восстановление системного прокси ожидает повторной проверки.";
        if (!routeRestored) detail += " Восстановление TUN ожидает повторной проверки.";
        ipStatus = "Внешний IP: сеанс завершён.";
        Connection.End(failed, recoveryPending: !restored || !routeRestored);
        Detail.Text = detail;
        AddLog(detail);
        #if TUN_AB_UI
        // Only the expected test fault suppresses the modal dialog on disposable CI.
        // Production still displays the original warning.
        if(warn && !closeRequested && abRuntimeFaultArmed && abRuntimeFaultMonitor)
            AddLog("AB_EXPECTED_RUNTIME_WARNING (stand modal only suppressed)");
        else
#endif
        if (warn && !closeRequested)
        {
            ShowFromTray();
            MessageBox.Show(this, detail + " Защита не подтверждена. Возможен прямой выход в интернет.",
                Title, MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    private bool FinishTun()
    {
        if (tun is not { } active) return true;
        tun = null;
        var record = active.Record;
        try
        {
            active.Dispose();
            // The UI's pinned preflight Xray is independent of the helper.
            // Close it before checking that every old core has stopped.
            // The helper has already joined and performed its own rollback.
            core?.Dispose();
            core = null;
            record=active.SavedRecovery(); // includes the exact PnP ID committed by the helper
#if TUN_AB_UI
            if (TunAbFixture.Active) abRecord=record;
#endif
            // The helper has exited. Do not equate its earlier PnP result with
            // the final Windows state, and never delete the record before proving rollback.
            if (File.Exists(LocalData.TunRecovery))
            {
                // Stop already joins the helper synchronously. Run the existing
                // asynchronous read-only inspector off the dispatcher to avoid deadlock.
                var review=Task.Run(()=>StaleTunRecovery.ReviewCompletedSession(LocalData.TunRecovery,record))
                    .GetAwaiter().GetResult();
                if(review.State!=StaleTunState.AlreadyClean || review.ArchivePath==null)
                {
                    tunStatus = "TUN: восстановление не подтверждено. Запись сохранена.";
                    AddLog(tunStatus+" TUN_STOP_VERIFY "+review.Code);
                    return false;
                }
                AddLog("TUN_STOP_VERIFY ARCHIVED_ALREADY_CLEAN · Точное устройство, маршруты и исходный DNS проверены; запись сохранена в защищённом архиве.");
            }
            else
            {
                // SavedRecovery rejects a disappeared armed record. This is the
                // early-failure, never-armed path only.
                if (!TunWindows.Clean(record) ||
                    !TunWindows.MatchesBaseline(record.Before,TunWindows.Capture(IPAddress.Parse(record.Peer))))
                {
                    tunStatus="TUN: исходная сеть не подтверждена после остановки.";
                    AddLog(tunStatus);
                    return false;
                }
            }
            tunStatus="TUN: интерфейс и собственные маршруты удалены. Исходные маршруты и DNS подтверждены.";
            AddLog(tunStatus);
            return true;
        }
        catch (Exception error)
        {
            tunStatus = "Проверка восстановления TUN не завершена. Код " + Code(error) + ".";
            AddLog(tunStatus);
            return false;
        }
    }

    private HttpClient NetworkProbeClient() => tun is { } active ? TunWindows.Http(active.Record.Id) : Xray.ThroughProxy(checkPort);

    private void ScheduleHealth(TimeSpan? delay) =>
        nextHealthCheck = delay is { } interval ? Environment.TickCount64 + (long)interval.TotalMilliseconds : long.MaxValue;

    private async Task CheckExampleExternalIp(Xray process, CancellationToken token)
    {
        try
        {
            if (tun is not { } active) return;
            using var routed = TunWindows.Http(active.Record.Id);
            var ip = await InternetHealth.ExternalIpAsync(routed, token);
            if (token.IsCancellationRequested || core != process || !exampleWindow) return;
            ipStatus = ip == null ? "Внешний IP: контроль недоступен." :
                "Внешний IP: " + ip + (beforeIp == null ? "" : ip == beforeIp ? " · совпадает с исходным" : " · отличается от исходного");
            AddLog("EXAMPLE_IP · " + (ip == null ? "UNKNOWN · сервис недоступен" : beforeIp == null ? "получен · нет исходного IP" :
                ip == beforeIp ? "совпадает с исходным" : "отличается от исходного") + " · отдельный запрос, без пакетного подтверждения");
            Render();
        }
        catch (Exception error) { if (!token.IsCancellationRequested) AddLog("EXAMPLE_IP UNKNOWN · " + Code(error)); }
    }

    private async Task CheckExternalIp(Xray process, CancellationToken token)
    {
        try
        {
            var tunneling = tun != null;
            using var routed = Connection.SystemProxy ? SystemProxy.Client(checkPort) : NetworkProbeClient();
            using var proxied = tunneling ? Xray.ThroughProxy(checkPort) : null;
            var routedQuery = InternetHealth.ExternalIpAsync(routed, token);
            var comparable = proxied != null ? await InternetHealth.ExternalIpAsync(proxied, token) : null;
            var ip = await routedQuery;
            if (token.IsCancellationRequested || core != process) return;
            ipStatus = ip == null ? "Внешний IP: сервис проверки недоступен." :
                "Внешний IP: " + ip + (comparable == null ? "" : comparable == ip
                    ? " · совпадает с проверкой через локальный VLESS."
                    : " · результат через локальный VLESS отличается.");
            if (labRunning) AddLog("IP · " + (ip == null ? "недоступен" : beforeIp == null ? "получен" :
                beforeIp == ip ? "совпадает с исходным" : "отличается от исходного"));
            if (beforeIp != null) ipStatus += " До подключения: " + beforeIp + (ip == beforeIp ? " · IP не изменился." : "");
            Render();
        }
        catch (Exception) { } // Optional; never leak request details or change the session state here.
    }

    private bool RestoreProxy(bool fromDisk = false)
    {
        if (!fromDisk && !proxy.Active) return true;
        try
        {
            var result = proxy.Restore(fromDisk, AddLog);
            AddLog(result switch {
                RestoreResult.Restored => "Исходный системный прокси восстановлен.",
                RestoreResult.ChangedElsewhere => "Системный прокси изменён извне. Текущие настройки сохранены.",
                _ => "Системный прокси уже в исходном состоянии."
            });
            return true;
        }
        catch (Exception error)
        {
            AddLog("Восстановление прокси не подтверждено. Запись сохранена. Код " + Code(error) + ".");
            return false;
        }
    }

    private async void Monitor(object? sender, EventArgs e)
    {
        if (!Connection.Active || core == null) return;
        if (exampleWindow && Environment.TickCount64 >= exampleDeadline)
        {
            Stop(false, "Диагностическое окно завершено. Штатное отключение.");
            return;
        }
        if (!core.Running)
        {
            if (tun != null)
            {
                tunStage = "контроль работы Xray";
                tunEngineNote = BridgeExit(core.ExitCode);
            }
            Connection.Record(Check.Xray, CheckResult.Failed);
            lastCheck = DateTimeOffset.Now;
            Stop(true, "Процесс Xray завершился. Повторите подключение.");
            return;
        }
        try
        {
            if (tun is { } active)
            {
                var found = TunWindows.Observe(active.Record);
                if (!active.Running || !found.Ready ||
                    !TunWindows.Same(active.Record.Before, TunWindows.Capture(IPAddress.Parse(active.Record.Peer))))
                {
                    tunObservation = found with { WaitedMilliseconds = tunObservation?.WaitedMilliseconds ?? 0 };
                    var helperStopped = !active.Running;
                    tunStage = helperStopped ? "контроль работы Xray TUN" : "контроль интерфейса, DNS и маршрутов";
                    if (helperStopped)
                    {
                        var reason = await active.ReadEngineStop();
                        if (tun != active) return;
                        tunEngineNote = reason;
                    }
                    #if TUN_AB_UI
                    if(abRuntimeFaultArmed && TunAbFixture.Active && TunAbFixture.RollbackMode=="active-fault")
                    {
                        abRuntimeFaultMonitor=true;
                        AddLog($"AB_RUNTIME_FAULT_MONITOR True helperStopped={helperStopped} ready={found.Ready}");
                    }
#endif
                    Stop(true, (helperStopped ? "Помощник TUN завершился." :
                        found.Failure ?? "Состояние исходного интерфейса изменилось.") + " Повторите подключение.");
                    return;
                }
            }
            if (proxy.ScopeChanged)
            {
                Stop(true, "Активное подключение Windows изменилось. Подключитесь заново для проверки системного прокси.");
                return;
            }
            if (proxy.ReleaseIfChanged(AddLog))
            {
                Stop(true, "Системный прокси изменён другой программой. Её настройки сохранены.");
                return;
            }
        }
        catch (Exception error)
        {
            Stop(true, "Не удалось проверить сетевые параметры. Код " + Code(error) + ".");
            return;
        }
        Render();
        if (Environment.TickCount64 >= nextHealthCheck) await CheckRunningConnection(false);
    }

    private async void VerifyClick(object sender, RoutedEventArgs e)
    {
        DiagnosticsPanel.IsExpanded = true;
        await CheckRunningConnection(true);
    }

    // A DNS answer is not proof that the currently pinned and authenticated
    // VLESS transport has changed. Existing per-second interface/route guards
    // remain mandatory. Never change a live route or pinned endpoint here.
    internal static bool PeerDnsRequiresReconnect(bool dnsMismatch, bool authenticatedHttps, int consecutiveFailures) =>
        dnsMismatch && !authenticatedHttps && consecutiveFailures >= 3;

    private async Task CheckRunningConnection(bool manual)
    {
        if (exampleWindow || verifying || core is not { } process || health == null || !Connection.Active) return;
        var token = health.Token;
        var port = checkPort;
        var socks = socksPort;
        var failedStage = Check.Xray;
        verifying = true;
        manualVerification = manual;
        if (manual) Verify.Content = "Проверяется…";
        Render();
        try
        {
            if (!process.Running) throw new VpnError("Процесс Xray завершился.");
            failedStage = Check.Proxy;
            if (!await process.IsProxyReadyAsync(process.Port, token) ||
                port != process.Port && !await process.IsProxyReadyAsync(port, token) ||
                socks is { } optional && !await process.IsProxyReadyAsync(optional, token))
                throw new VpnError("Локальный прокси перестал отвечать.");
            if (tun is { } active && Environment.TickCount64 >= nextPeerCheck)
            {
                nextPeerCheck = Environment.TickCount64 + 120000;
                using var lookup = CancellationTokenSource.CreateLinkedTokenSource(token);
                lookup.CancelAfter(TimeSpan.FromSeconds(3));
                try
                {
                    var addresses = await Dns.GetHostAddressesAsync(peerHost!, AddressFamily.InterNetwork, lookup.Token);
                    if (token.IsCancellationRequested || core != process) return;
                    if (addresses.Length != 0)
                    {
                        var moved = !addresses.Any(address => address.Equals(IPAddress.Parse(active.Record.Peer)));
                        if (moved && !peerDnsMismatch)
                            AddLog("TUN_PEER_DNS_ROTATION · DNS не вернул закреплённый IPv4. Проверяется действующий закреплённый канал VLESS; маршрут и фильтры не меняются.");
                        if (!moved && peerDnsMismatch)
                            AddLog("TUN_PEER_DNS_MATCH · DNS вновь вернул закреплённый IPv4.");
                        peerDnsMismatch = moved;
                    }
                }
                catch (Exception error) when (error is SocketException or OperationCanceledException)
                { }
            }
            failedStage = Check.Https;
            if (token.IsCancellationRequested || core != process) return;
            if (manual && healthPolicy.ConsecutiveFailures == 3) healthPolicy = new HealthPolicy();
            TimeSpan? result;
            bool? tunHttps = null;
            string? tunFailure = null;
            if (tun is { } session)
            {
                var latest = await TunConnectivity.Run(session, token);
                if (token.IsCancellationRequested || core != process) return;
                tunChecks = latest;
                tunHttps = latest.Https.Success;
                result = latest.Success ? TimeSpan.FromMilliseconds(latest.Https.Milliseconds) : null;
                if (!latest.Success) tunFailure = latest.Failure;
                if (manual || !latest.Success)
                    foreach (var line in latest.Lines()) AddLog(line);
            }
            else
            {
                using var http = Connection.SystemProxy ? SystemProxy.Client(checkPort) : NetworkProbeClient();
                result = await InternetHealth.ProbeAsync(http, token);
            }
            if (token.IsCancellationRequested || core != process) return;
            lastCheck = DateTimeOffset.Now;
            var next = healthPolicy.Observe(result.HasValue);
            if (tun != null && PeerDnsRequiresReconnect(peerDnsMismatch, tunHttps == true, healthPolicy.ConsecutiveFailures))
            {
                Stop(true, "DNS сервера изменился, и HTTPS через закреплённый VLESS не подтверждён повторными проверками. Подключитесь снова для безопасного обновления маршрута.");
                return;
            }
            ScheduleHealth(next ?? TimeSpan.FromMinutes(1));
            var wasUnstable = Connection.Phase == Phase.Unstable;
            Connection.ReportHealth(result.HasValue, tunHttps);
            if (result is { } latency)
            {
                if (manual || wasUnstable) AddLog($"HTTPS через VLESS снова подтверждён за {Math.Round(latency.TotalMilliseconds)} мс.");
                if (manual || wasUnstable) _ = CheckExternalIp(process, token);
                if (wasUnstable) Detail.Text = tun != null ? "Доступ через туннель снова подтверждён." :
                    $"HTTP 127.0.0.1:{process.Port}" + (socksPort is { } optionalSocks ? $"   ·   SOCKS 127.0.0.1:{optionalSocks}" : "");
            }
            else
            {
                var failure = tunFailure ?? "Контрольные адреса недоступны.";
                Detail.Text = next == null ? failure + " Сеанс активен. Повтор через минуту." :
                    failure + $" Повтор через {next.Value.TotalSeconds:0} с.";
                AddLog(Detail.Text);
            }
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { }
        catch (Exception error)
        {
            if (token.IsCancellationRequested || core != process) return;
            if (Connection.SystemProxy && failedStage == Check.Https) systemCheckFailed = true;
            else Connection.Record(failedStage, CheckResult.Failed);
            lastCheck = DateTimeOffset.Now;
            Stop(true, Explain(error) + " Повторите подключение.");
        }
        finally
        {
            verifying = false;
            manualVerification = false;
            if (manual) Verify.Content = "Проверить соединение";
            if (!closeRequested) Render();
        }
    }

    private void ClosingWindow(object? sender, CancelEventArgs e)
    {
        if (busy)
        {
            e.Cancel = true;
            closeRequested = true;
            operation?.Cancel();
            return;
        }
        closeRequested = true;
        timer.Stop();
        if (core != null || proxy.Active || tun != null) Stop(false);
    }

    private void PasteClick(object sender, RoutedEventArgs e)
    {
        try { ImportText(Clipboard.GetText()); }
        catch (Exception error) { ImportError(error); }
    }

    private async void ImportClick(object sender, RoutedEventArgs e)
    {
        var dialog = new OpenFileDialog { Filter = "Профили VLESS (*.txt;*.vless;*.json)|*.txt;*.vless;*.json|Все файлы|*.*" };
        if (dialog.ShowDialog(this) != true) return;
        await ImportAsync(async token =>
        {
            await using var file = File.OpenRead(dialog.FileName);
            return await Profiles.ReadListAsync(file, token);
        });
    }

    private async void SubscribeClick(object sender, RoutedEventArgs e)
    {
        var field = new PasswordBox { Margin = new Thickness(0, 8, 0, 12) };
        var button = new Button { Content = "Загрузить", IsDefault = true };
        var dialog = Dialog("Импорт подписки", "Вставьте HTTPS-адрес подписки.", field, button);
        button.Click += (_, _) => dialog.DialogResult = true;
        dialog.Loaded += (_, _) => field.Focus();
        if (dialog.ShowDialog() != true) return;
        var address = field.Password.Trim();
        field.Clear();
        if (!Uri.TryCreate(address, UriKind.Absolute, out var uri) || !Subscriptions.IsHttps(uri))
        {
            ReportProblem("Нужен URL HTTPS без имени пользователя, пароля и фрагмента.");
            return;
        }
        await ImportAsync(async token =>
        {
            using var handler = new HttpClientHandler { UseProxy = false, AllowAutoRedirect = false,
                UseCookies = false, UseDefaultCredentials = false, MaxResponseHeadersLength = 32 };
            using var http = new HttpClient(handler);
            return await Subscriptions.DownloadAsync(http, uri, token);
        });
    }

    private async Task ImportAsync(Func<CancellationToken, Task<string>> load)
    {
        busy = true;
        Render();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(12));
        try
        {
            var content = await load(timeout.Token);
            if (!closeRequested) ImportText(content);
        }
        catch (Exception error) { ImportError(error); }
        finally
        {
            busy = false;
            Render();
            if (closeRequested) Close();
        }
    }

    private void ImportText(string text)
    {
        var json = Profiles.IsXrayJson(text);
        var keepRouting = false;
        if (json)
        {
            var full = new Button { Content = "Полный профиль", Margin = new Thickness(0, 9, 0, 6) };
            var simple = new Button { Content = "Упрощённый профиль" };
            var dialog = Dialog("Импорт JSON Xray",
                "Полный профиль сохраняет совместимые DNS, маршруты и исходящие подключения. " +
                "Упрощённый переносит только выбранный VLESS-сервер. Индивидуальные правила применяться не будут.",
                full, simple);
            full.Click += (_, _) => { keepRouting = true; dialog.DialogResult = true; };
            simple.Click += (_, _) => dialog.DialogResult = true;
            if (dialog.ShowDialog() != true) return;
        }
        var added = Profiles.ParseList(text, keepRouting);
        if (ProfilesList.Count + added.Count > Profiles.MaxProfiles) throw new VpnError("Можно сохранить до 100 профилей.");
        LocalData.Save(LocalData.Profiles, ProfilesList.Concat(added).ToArray());
        foreach (var profile in added) ProfilesList.Add(profile);
        Servers.SelectedItem = added[0];
        AddLog("Импортировано профилей: " + added.Count + (json ? keepRouting ? " (полный JSON)." : " (упрощённый JSON)." : "."));
        Detail.Text = json && !keepRouting ? "Сохранён VLESS-сервер. DNS и правила из файла опущены." : "Профили сохранены с защитой DPAPI.";
        Render();
    }

    private Window Dialog(string title, string description, params Control[] controls)
    {
        var panel = new StackPanel { Margin = new Thickness(17) };
        panel.Children.Add(new TextBlock { Text = description, TextWrapping = TextWrapping.Wrap });
        foreach (var control in controls) panel.Children.Add(control);
        return new Window { Owner = this, Title = title, Width = 465, SizeToContent = SizeToContent.Height,
            ResizeMode = ResizeMode.NoResize, WindowStartupLocation = WindowStartupLocation.CenterOwner,
            Background = Background, Foreground = Foreground, Content = panel };
    }

    private void RenameClick(object sender, RoutedEventArgs e)
    {
        if (Servers.SelectedItem is not Profile profile) return;
        var field = new TextBox { Text = profile.DisplayName, MaxLength = 100, Margin = new Thickness(0, 9, 0, 9) };
        var accept = new Button { Content = "Сохранить", IsDefault = true };
        var dialog = Dialog("Переименование", "Введите новое имя сервера.", field, accept);
        accept.Click += (_, _) => dialog.DialogResult = true;
        dialog.Loaded += (_, _) => { field.Focus(); field.SelectAll(); };
        if (dialog.ShowDialog() != true) return;
        var name = field.Text.Trim();
        if (Profiles.SafeName(name, "") == "" || name.Any(char.IsControl))
        {
            ReportProblem("Введите короткое название без ключей и ссылок.");
            return;
        }
        var index = Servers.SelectedIndex;
        var renamed = profile with { Name = name };
        try
        {
            var saved = ProfilesList.ToArray();
            saved[index] = renamed;
            LocalData.Save(LocalData.Profiles, saved);
            ProfilesList[index] = renamed;
            Servers.SelectedIndex = index;
            AddLog("Имя сервера сохранено.");
        }
        catch { ReportProblem("Не удалось сохранить имя сервера."); }
    }

    private void RemoveClick(object sender, RoutedEventArgs e)
    {
        if (Servers.SelectedItem is not Profile profile) return;
        try
        {
            var remaining = ProfilesList.ToList();
            remaining.Remove(profile);
            LocalData.Save(LocalData.Profiles, remaining.ToArray());
            ProfilesList.Remove(profile);
            if (ProfilesList.Count != 0) Servers.SelectedIndex = 0;
            AddLog("Профиль удалён.");
        }
        catch { ReportProblem("Не удалось сохранить список серверов."); }
        Render();
    }

    private async void LatencyClick(object sender, RoutedEventArgs e)
    {
        if (measuring || Servers.SelectedItem is not Profile profile) return;
        measuring = true;
        LatencyText.Text = TunEgress.UsesQuic(profile) ? "Проверка маршрута UDP…" : "Измерение времени TCP-соединения…";
        Render();
        try
        {
            var latency = await Xray.CheckServerAsync(profile, CancellationToken.None);
            if (ReferenceEquals(Servers.SelectedItem, profile))
                LatencyText.Text = TunEgress.UsesQuic(profile) ? "Маршрут UDP найден. Доступность подтвердит HTTPS через профиль." : $"Задержка TCP до сервера: {Math.Round(latency.TotalMilliseconds)} мс.";
        }
        catch (Exception error)
        {
            if (ReferenceEquals(Servers.SelectedItem, profile)) LatencyText.Text = Explain(error);
        }
        finally
        {
            measuring = false;
            if (!closeRequested) Render();
        }
    }

    private void ImportError(Exception error) => ReportProblem(error switch {
        VpnError => error.Message, OperationCanceledException => "Импорт остановлен по тайм-ауту.",
        HttpRequestException => "Не удалось получить подписку по HTTPS. Проверьте сеть и сертификат поставщика.",
        _ => "Не удалось прочитать или сохранить профили. Код " + Code(error) + "."
    });

    private void ReportProblem(string message)
    {
        Detail.Text = message;
        AddLog(message);
    }

    internal void AddLog(string message)
    {
        if (journal.Count >= 500) journal.Dequeue();
        journal.Enqueue(DateTimeOffset.Now.ToString("yyyy-MM-dd HH:mm:ss zzz") + " " + message);
        LogBox.Text = string.Join(Environment.NewLine, journal);
        LogBox.ScrollToEnd();
    }

    private void LogSecurityContext()
    {
        bool present = false;
        try
        {
            foreach (var name in new[] { "avp", "avpui" })
                foreach (var process in System.Diagnostics.Process.GetProcessesByName(name))
                    using (process) { present = true; }
            AddLog("Касперский · процессы avp/avpui " + (present ? "обнаружены" : "не обнаружены") +
                ". Состояние защиты указывает владелец в протоколе испытаний.");
        }
        catch (Exception error) when (error is InvalidOperationException or Win32Exception)
        { AddLog("Сведения о процессах Касперского недоступны."); }
        AddLog("TUN · Xray 26.11.9, выбранный TAP или Wintun, IPv4. Состояние расширения U-Boost проверяется в браузере.");
    }

    private void ExportClick(object sender, RoutedEventArgs e)
    {
        var dialog = new SaveFileDialog { FileName = "pomogator-vpn-diagnostics", Filter = "Текст (*.txt)|*.txt" };
        if (dialog.ShowDialog(this) != true) return;
        try
        {
            var header = new[] { ProductLabel, Status.Text, CoreCheck.Text, ProxyCheck.Text, TrafficCheck.Text,
                SystemCheck.Text, TunCheck.Text, CheckedAt.Text, "" };
            var observations = tunObservation?.Lines() ?? Enumerable.Empty<string>();
            var probes = tunChecks?.Lines() ?? Enumerable.Empty<string>();
            var stages = new[] { tunStage == null ? null : "Этап TUN: " + tunStage,
                tunEnd == null ? null : "Остановка TUN: " + tunEnd, tunEngineNote }.OfType<string>();
            File.WriteAllLines(dialog.FileName, header.Concat(stages).Concat(observations).Concat(probes).Append("").Concat(journal), Encoding.UTF8);
        }
        catch { ReportProblem("Не удалось сохранить отчёт. Проверьте доступ к выбранной папке."); }
    }

    private static string BridgeExit(int? exitCode) => exitCode is { } code ?
        $"Xray для VLESS завершился с кодом {code}. Причина завершения ядром не подтверждена." :
        "Xray для VLESS завершился. Код выхода недоступен.";

    private static string Explain(Exception error) => error is VpnError ? error.Message
        : "Windows или ядро отклонили операцию. Код " + Code(error) + ".";
    private static string Code(Exception error) => "0x" + error.HResult.ToString("X8");
}


param([string]$Exe,[string]$Fixture)
$ErrorActionPreference='Stop'
Add-Type -AssemblyName UIAutomationClient
Add-Type -AssemblyName UIAutomationTypes
$AE=[System.Windows.Automation.AutomationElement]
$desc=[System.Windows.Automation.TreeScope]::Descendants
function ById($main,[string]$id){$main.FindFirst($desc,[System.Windows.Automation.PropertyCondition]::new($AE::AutomationIdProperty,$id))}
function Wait-Until($check,[string]$message){
  $deadline=(Get-Date).AddSeconds(90)
  do { $r=&$check; if($r){return $r}; Start-Sleep -Milliseconds 500 }while((Get-Date) -lt $deadline)
  throw $message
}
function Scroll-Top($main){
  $scroll=ById $main 'ContentScroll'
  if(!$scroll){throw 'Main ScrollViewer missing'}
  $pattern=$scroll.GetCurrentPattern([System.Windows.Automation.ScrollPattern]::Pattern)
  if($pattern.Current.VerticallyScrollable){$pattern.SetScrollPercent(-1,0);Start-Sleep -Milliseconds 250}
}
function Invoke-Control($el){
  if(!$el -or !$el.Current.IsEnabled){throw 'Control disabled or missing'}
  $id=$el.Current.AutomationId
  $targetRuntimeId=($el.GetRuntimeId() -join ',')
  try{$point=$el.GetClickablePoint()}catch {
    Write-Host "Target $id is outside viewport; scrolling to top and rechecking"
    Scroll-Top $main
    $point=$el.GetClickablePoint()
  }
  $hit=$AE::FromPoint($point)
  $walker=[System.Windows.Automation.TreeWalker]::RawViewWalker
  $matched=$false
  while($hit){if((($hit.GetRuntimeId() -join ',') -eq $targetRuntimeId)){$matched=$true;break};$hit=$walker.GetParent($hit)}
  if(!$matched){throw "Physical target obscured: $($el.Current.AutomationId)"}
  if(![TunConfirmationWindows]::MouseClick($proc.MainWindowHandle,[uint32]$proc.Id,[int]$point.X,[int]$point.Y)){throw "Physical mouse click failed: $($el.Current.AutomationId)"}
  Write-Host "PHYSICAL_MOUSE $id at $($point.X),$($point.Y)"
}
$root=Join-Path $env:LOCALAPPDATA 'PomogatorVpn'
$record=Join-Path $root 'tun-recovery.dpapi'
$profile=Join-Path $root 'profiles.dpapi'
$fixture=(Resolve-Path $Fixture).Path
$exe=(Resolve-Path $Exe).Path
function Seed([string]$mode){& dotnet $fixture $mode;if($LASTEXITCODE -ne 0){throw 'Fixture failed'}}
function Launch {
  $script:proc=Start-Process $exe -WorkingDirectory (Split-Path $exe) -PassThru
  $w=Wait-Until {$proc.Refresh();if($proc.HasExited){throw 'Application exited'};$hwnd=$proc.MainWindowHandle;if($hwnd -ne [IntPtr]::Zero){try{return $AE::FromHandle($hwnd)}catch [System.ArgumentException]{}}} 'No main window'
  [TunConfirmationWindows]::ShowWindow($proc.MainWindowHandle,3) | Out-Null
  Start-Sleep -Milliseconds 500
  return $w
}
Add-Type @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;
public static class TunConfirmationWindows {
    private delegate bool Callback(IntPtr h, IntPtr p);
    [DllImport("user32.dll")] private static extern bool EnumWindows(Callback callback, IntPtr data);
    [DllImport("user32.dll")] private static extern bool EnumChildWindows(IntPtr parent, Callback callback, IntPtr data);
    [DllImport("user32.dll")] private static extern bool IsWindowVisible(IntPtr h);
    [DllImport("user32.dll")] private static extern uint GetWindowThreadProcessId(IntPtr h,out uint pid);
    [DllImport("user32.dll",CharSet=CharSet.Unicode)] private static extern int GetWindowText(IntPtr h,StringBuilder s,int n);
    [DllImport("user32.dll",CharSet=CharSet.Unicode)] private static extern int GetClassName(IntPtr h,StringBuilder s,int n);
    [DllImport("user32.dll")] public static extern IntPtr GetDlgItem(IntPtr h,int id);
    [DllImport("user32.dll")] private static extern bool IsWindowEnabled(IntPtr h);
    [DllImport("user32.dll",SetLastError=true)] private static extern IntPtr SendMessageTimeout(IntPtr h,uint msg,IntPtr wp,IntPtr lp,uint flags,uint ms,out IntPtr result);
    [StructLayout(LayoutKind.Sequential)] private struct POINT {public int X,Y;}
    [DllImport("user32.dll")] private static extern bool SetForegroundWindow(IntPtr h);
    [DllImport("user32.dll")] private static extern IntPtr GetForegroundWindow();
    [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr h,int command);
    [DllImport("user32.dll")] private static extern IntPtr WindowFromPoint(POINT p);
    [DllImport("user32.dll")] private static extern bool SetCursorPos(int x,int y);
    [DllImport("user32.dll")] private static extern void mouse_event(uint flags,uint x,uint y,uint data,UIntPtr extra);
    public static bool MouseClick(IntPtr main,uint expected,int x,int y) {
        SetForegroundWindow(main);
        System.Threading.Thread.Sleep(150);
        uint pid;
        GetWindowThreadProcessId(GetForegroundWindow(),out pid);
        if(pid!=expected)return false;
        GetWindowThreadProcessId(WindowFromPoint(new POINT{X=x,Y=y}),out pid);
        if(pid!=expected || !SetCursorPos(x,y))return false;
        mouse_event(2,0,0,0,UIntPtr.Zero);
        System.Threading.Thread.Sleep(80);
        mouse_event(4,0,0,0,UIntPtr.Zero);
        return true;
    }
    [StructLayout(LayoutKind.Sequential)] private struct RECT {public int Left,Top,Right,Bottom;}
    [DllImport("user32.dll")] private static extern bool GetWindowRect(IntPtr h,out RECT rect);
    public static bool ClickDialog(IntPtr dialog,IntPtr h,uint pid){
        RECT r;
        return IsWindowEnabled(h) && GetWindowRect(h,out r) &&
            MouseClick(dialog,pid,(r.Left+r.Right)/2,(r.Top+r.Bottom)/2);
    }
    public static string Text(IntPtr h){var s=new StringBuilder(4096);GetWindowText(h,s,s.Capacity);return s.ToString();}
    public static string Class(IntPtr h){var s=new StringBuilder(256);GetClassName(h,s,s.Capacity);return s.ToString();}
    public static IntPtr[] Windows(uint pid){
        var a=new List<IntPtr>();EnumWindows((h,p)=>{uint owner;GetWindowThreadProcessId(h,out owner);if(owner==pid && IsWindowVisible(h))a.Add(h);return true;},IntPtr.Zero);return a.ToArray();
    }
    public static string[] Children(IntPtr h){
        var a=new List<string>();EnumChildWindows(h,(c,p)=>{a.Add(Text(c));return true;},IntPtr.Zero);return a.ToArray();
    }
}
'@
function Close-App {
  if(!$proc.CloseMainWindow()){throw 'Close rejected'}
  if(!$proc.WaitForExit(20000)){throw 'App did not close normally'}
  if(@(Get-Process xray,xray-tun -ErrorAction SilentlyContinue | Where-Object {$_.Id -ne $server.Id}).Count){throw 'Unexpected client engine remains'}
}
function Select-Mode($main,[string]$id){
  Scroll-Top $main
  $radio=Wait-Until {$r=ById $main $id;if($r -and $r.Current.IsEnabled){$r}} "Mode unavailable: $id"
  Invoke-Control $radio
  Start-Sleep -Milliseconds 300
  if(!$radio.GetCurrentPattern([System.Windows.Automation.SelectionItemPattern]::Pattern).Current.IsSelected){throw "Mode did not select: $id"}
}
function Select-Profile($main,[int]$index){
  Scroll-Top $main
  $list=ById $main 'Servers'
  $items=$list.FindAll($desc,[System.Windows.Automation.PropertyCondition]::new($AE::ControlTypeProperty,[System.Windows.Automation.ControlType]::ListItem))
  if($items.Count -ne 2){throw 'Two fixture profiles expected'}
  Invoke-Control $items[$index]
  Start-Sleep -Milliseconds 300
}
function Journal($main){
  $p=$main.FindFirst($desc,[System.Windows.Automation.PropertyCondition]::new($AE::NameProperty,'Результаты проверок и журнал'))
  if($p){$p.GetCurrentPattern([System.Windows.Automation.ExpandCollapsePattern]::Pattern).Expand()}
  $j=$main.FindFirst($desc,[System.Windows.Automation.PropertyCondition]::new($AE::NameProperty,'Журнал событий'))
  $value=''
  if($j){$value=$j.GetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern).Current.Value}
  if($p){$p.GetCurrentPattern([System.Windows.Automation.ExpandCollapsePattern]::Pattern).Collapse()}
  Scroll-Top $main
  return $value
}
function Button($main){
  Wait-Until {$b=ById $main 'Connect';if($b -and $b.Current.IsEnabled){$b}} 'Connect button disabled'
}
function Wait-Label($main,[string]$label){
  Wait-Until {$b=ById $main 'Connect';if($b -and $b.Current.IsEnabled -and $b.Current.Name -eq $label){$b}} "Expected Connect label: $label"
}
function Confirm-Mode([string]$text,[int]$id,[string]$buttonText){
  $dialog=Wait-Until {
    foreach($h in [TunConfirmationWindows]::Windows([uint32]$proc.Id)){
      if([TunConfirmationWindows]::Class($h) -ne '#32770'){continue}
      $labels=[TunConfirmationWindows]::Children($h)
      if(@($labels | Where-Object {$_.Contains($text)}).Count -eq 1){return $h}
      if($labels.Count){throw "Unexpected modal: $([TunConfirmationWindows]::Text($h))"}
    }
  } "Expected confirmation: $text"
  $handle=[TunConfirmationWindows]::GetDlgItem($dialog,$id)
  if($handle -eq [IntPtr]::Zero -or [TunConfirmationWindows]::Class($handle) -ne 'Button' -or [TunConfirmationWindows]::Text($handle) -notmatch $buttonText){throw 'Verified confirmation button missing'}
  if(![TunConfirmationWindows]::ClickDialog($dialog,$handle,[uint32]$proc.Id)){throw 'Native confirmation click failed'}
  Wait-Until {if([TunConfirmationWindows]::Windows([uint32]$proc.Id) -notcontains $dialog){$true}} 'Confirmation did not close' | Out-Null
}
if($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted'){throw 'Disposable runner only'}
# Two explicit synthetic profiles: one real local VLESS server and one unbound port.
# The good server forwards normally; it does not simulate or intercept HTTPS.
$cfg=Join-Path (Get-Location) 'fixture-vless-server.json'
@{log=@{loglevel='warning'};inbounds=@(@{listen='127.0.0.1';port=43185;protocol='vless';settings=@{clients=@(@{id='11111111-2222-4333-8444-555555555555'});decryption='none'}});outbounds=@(@{protocol='freedom';settings=@{}})} | ConvertTo-Json -Depth 10 | ForEach-Object {[IO.File]::WriteAllText($cfg,$_,[Text.UTF8Encoding]::new($false))}
$server=Start-Process (Join-Path (Split-Path $exe) 'xray.exe') -ArgumentList @('run','-config',$cfg) -PassThru -WindowStyle Hidden -RedirectStandardOutput delivery-report/fixture-server-out.txt -RedirectStandardError delivery-report/fixture-server-err.txt
try {
  Wait-Until { $server.Refresh();if($server.HasExited){throw 'Fixture server exited'};if(@(Get-NetTCPConnection -LocalPort 43185 -State Listen -ErrorAction SilentlyContinue | Where-Object {$_.OwningProcess -eq $server.Id}).Count -eq 1){$true} } 'Fixture server not listening' | Out-Null
  if(@(Get-NetTCPConnection -LocalPort 43186 -State Listen -ErrorAction SilentlyContinue).Count){throw 'Negative fixture port in use'}
  Seed unknown
  $unknown=(Get-FileHash $record).Hash
  $profiles=(Get-FileHash $profile).Hash
  $main=Launch
  $button=Wait-Label $main 'Подключиться'
  Invoke-Control (ById $main 'SettingsToggle')
  Select-Mode $main 'TunMode'
  $diag=ById $main 'DiagnosticWindow';if($diag.GetCurrentPattern([System.Windows.Automation.TogglePattern]::Pattern).Current.ToggleState -ne [System.Windows.Automation.ToggleState]::Off){throw 'Diagnostic mode unexpectedly enabled by default'}
  Invoke-Control $button
  Wait-Until {$j=Journal $main;if($j -match 'MODE_RECOVERY_BLOCKED' -and $j -match 'TUN_RECOVERY UNKNOWN'){$j}} 'TUN did not retain unknown record' | Set-Content delivery-report/mode-tun-unknown.txt -Encoding UTF8
  if((Get-FileHash $record).Hash -ne $unknown){throw 'Unknown record modified'}
  if(@(Get-Process xray,xray-tun -ErrorAction SilentlyContinue | Where-Object {$_.Id -ne $server.Id}).Count){throw 'Unexpected TUN engine launch'}
  Write-Host 'PASS TUN unknown record blocked, regular Connect button remains'
  Select-Mode $main 'LocalMode'
  Select-Profile $main 1
  Invoke-Control (Button $main)
  Wait-Label $main 'Повторить попытку' | Out-Null
  if((Journal $main) -notmatch 'MODE_RECOVERY_INDEPENDENT'){throw 'Local negative profile did not start its own check'}
  Write-Host 'PASS second synthetic VLESS profile independently refused on closed port'
  Select-Profile $main 0
  Invoke-Control (Button $main)
  Wait-Label $main 'Отключиться' | Out-Null
  $j=Journal $main
  if($j -notmatch 'HTTPS через выбранный VLESS подтверждён'){throw 'Positive profile HTTPS not verified'}
  $j | Set-Content delivery-report/mode-local.txt -Encoding UTF8
  Invoke-Control (Button $main)
  Wait-Label $main 'Подключиться' | Out-Null
  if((Get-FileHash $record).Hash -ne $unknown -or (Test-Path (Join-Path $root 'proxy-recovery.dpapi'))){throw 'Local session mutated recovery files'}
  Write-Host 'PASS first synthetic VLESS profile local proxy actual HTTPS and stop, TUN record unchanged'
  Invoke-Control (Button $main)
  Wait-Label $main 'Отключиться' | Out-Null
  Invoke-Control (Button $main)
  Wait-Label $main 'Подключиться' | Out-Null
  if((Get-FileHash $record).Hash -ne $unknown){throw 'Local reconnect changed TUN record'}
  Write-Host 'PASS local physical reconnect and disconnect'
  Select-Mode $main 'SystemMode' 
  Invoke-Control (Button $main)
  Confirm-Mode 'Включить системный прокси после проверки VLESS?' 6 '^(?:&?Yes|&?Да)$'
  Wait-Label $main 'Отключиться' | Out-Null
  $j=Journal $main
  if($j -notmatch 'Windows подтвердила адрес системного прокси' -or $j -notmatch 'WindowsProbe · HTTPS 200'){throw 'Independent system proxy HTTPS not verified'}
  Invoke-Control (Button $main)
  Wait-Label $main 'Подключиться' | Out-Null
  $j=Journal $main
  if($j -notmatch 'Исходный системный прокси восстановлен' -and $j -notmatch 'Системный прокси уже в исходном состоянии'){throw 'System proxy restoration not verified'}
  $j | Set-Content delivery-report/mode-system.txt -Encoding UTF8
  if((Get-FileHash $record).Hash -ne $unknown -or (Test-Path (Join-Path $root 'proxy-recovery.dpapi'))){throw 'System session recovery files changed unexpectedly'}
  Write-Host 'PASS actual system proxy HTTPS and restoration; unrelated TUN record retained'
  Invoke-Control (Button $main)
  Confirm-Mode 'Включить системный прокси после проверки VLESS?' 6 '^(?:&?Yes|&?Да)$'
  Wait-Label $main 'Отключиться' | Out-Null
  Invoke-Control (Button $main)
  Wait-Label $main 'Подключиться' | Out-Null
  if((Get-FileHash $record).Hash -ne $unknown -or (Test-Path (Join-Path $root 'proxy-recovery.dpapi'))){throw 'System repeat recovery failed'}
  Write-Host 'PASS system physical reconnect and disconnect'
  Close-App
  Seed clean
  $clean=(Get-FileHash $record).Hash
  $main=Launch
  $button=Wait-Label $main 'Подключиться'
  if(!(Test-Path $record)){throw 'Startup unexpectedly archived record before user selected mode'}
  Invoke-Control (ById $main 'SettingsToggle')
  Select-Mode $main 'TunMode'
  Invoke-Control $button
  Confirm-Mode 'Запустить TUN с правами администратора?' 7 '^(?:&?No|&?Нет)$'
  if(Test-Path $record){throw 'Clean TUN record not archived'}
  $archives=@(Get-ChildItem "$record.restored-*")
  if(!($archives|Where-Object {(Get-FileHash $_.FullName).Hash -eq $clean})){throw 'Original archive not retained'}
  if((Get-FileHash $profile).Hash -ne $profiles){throw 'Profile data changed'}
  Invoke-Control (Button $main)
  Confirm-Mode 'Запустить TUN с правами администратора?' 6 '^(?:&?Yes|&?Да)$'
  Confirm-Mode 'Проверить другой сохранённый профиль' 7 '^(?:&?No|&?Нет)$'
  Wait-Label $main 'Повторить попытку' | Out-Null
  if((Journal $main) -notmatch 'Нет подходящих IPv4-адресов сервера'){throw 'Loopback TUN rejection not recorded'}
  Write-Host 'PASS physical TUN retry reached actual preflight; loopback peer safely refused'
  $wintun=ById $main 'UseWintun'
  Invoke-Control $wintun
  Start-Sleep -Milliseconds 300
  if($wintun.GetCurrentPattern([System.Windows.Automation.TogglePattern]::Pattern).Current.ToggleState -ne [System.Windows.Automation.ToggleState]::On){throw 'Wintun toggle did not select'}
  Invoke-Control (Button $main)
  Confirm-Mode 'Запустить TUN с правами администратора?' 6 '^(?:&?Yes|&?Да)$'
  Confirm-Mode 'Проверить другой сохранённый профиль' 7 '^(?:&?No|&?Нет)$'
  Wait-Label $main 'Повторить попытку' | Out-Null
  Invoke-Control $wintun
  Write-Host 'PASS physical Wintun selection reached real preflight and refused loopback'
  Select-Mode $main 'AutoMode'
  Invoke-Control (Button $main)
  # Auto chooses a mode based on the real ICS state; decline the known app
  # confirmation rather than allowing changes outside this fixture.
  $autoConfirm=Wait-Until {
    foreach($h in [TunConfirmationWindows]::Windows([uint32]$proc.Id)){
      if([TunConfirmationWindows]::Class($h) -ne '#32770'){continue}
      $labels=[TunConfirmationWindows]::Children($h)
      if(@($labels | Where-Object {$_ -like '*Запустить TUN с правами администратора?*'}).Count -eq 1){return 'tun'}
      if(@($labels | Where-Object {$_ -like '*Включить системный прокси после проверки VLESS?*'}).Count -eq 1){return 'proxy'}
      if($labels.Count){throw 'Unexpected auto modal'}
    }
  } 'Auto did not select either mode'
  if($autoConfirm -eq 'tun'){Confirm-Mode 'Запустить TUN с правами администратора?' 7 '^(?:&?No|&?Нет)$'}
  else{Confirm-Mode 'Включить системный прокси после проверки VLESS?' 7 '^(?:&?No|&?Нет)$'}
  Write-Host "PASS physical auto selection reached $autoConfirm confirmation" 
  (Journal $main) | Set-Content delivery-report/mode-tun-clean.txt -Encoding UTF8
  Close-App
  Write-Host 'PASS clean TUN record automatically archived in same Connect action, normal confirmation reached and declined'
} catch {
  if($main -and $main.Current.IsEnabled){(Journal $main) | Set-Content delivery-report/mode-failure.txt -Encoding UTF8}
  throw
} finally {
  if(!$server.HasExited){Stop-Process -Id $server.Id; $server.WaitForExit(10000) | Out-Null}
}


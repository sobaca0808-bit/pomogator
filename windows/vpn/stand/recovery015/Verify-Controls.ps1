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
function Invoke-Control($el){if(!$el -or !$el.Current.IsEnabled){throw 'Control disabled or missing'};$el.GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern).Invoke()}
$root=Join-Path $env:LOCALAPPDATA 'PomogatorVpn'
$record=Join-Path $root 'tun-recovery.dpapi'
$profile=Join-Path $root 'profiles.dpapi'
$fixture=(Resolve-Path $Fixture).Path
$exe=(Resolve-Path $Exe).Path
function Seed([string]$mode){& dotnet $fixture $mode;if($LASTEXITCODE -ne 0){throw 'Fixture failed'}}
function Launch {
  $script:proc=Start-Process $exe -WorkingDirectory (Split-Path $exe) -PassThru
  Wait-Until {$proc.Refresh();if($proc.HasExited){throw 'Application exited'};$hwnd=$proc.MainWindowHandle;if($hwnd -ne [IntPtr]::Zero){try{return $AE::FromHandle($hwnd)}catch [System.ArgumentException]{}}} 'No main window'
}
function Close-App {
  if(!$proc.CloseMainWindow()){throw 'Close rejected'}
  if(!$proc.WaitForExit(15000)){throw 'App did not close normally'}
  if(@(Get-Process xray,xray-tun -ErrorAction SilentlyContinue).Count){throw 'Unexpected engine launch'}
}
function Select-Tun($main){
  Invoke-Control (ById $main 'SettingsToggle')
  $radio=Wait-Until {$r=ById $main 'TunMode';if($r -and $r.Current.IsEnabled){$r}} 'TUN unavailable'
  $radio.GetCurrentPattern([System.Windows.Automation.SelectionItemPattern]::Pattern).Select()
  if(!$radio.GetCurrentPattern([System.Windows.Automation.SelectionItemPattern]::Pattern).Current.IsSelected){throw 'TUN did not select'}
}
Seed unknown
$unknown=(Get-FileHash $record).Hash
$profiles=(Get-FileHash $profile).Hash
$main=Launch
$button=Wait-Until {$b=ById $main 'Connect';if($b -and $b.Current.IsEnabled -and $b.Current.Name -eq 'Проверить восстановление TUN'){$b}} 'Recovery action not enabled'
Select-Tun $main
Invoke-Control $button
Start-Sleep -Seconds 2
$panel=$main.FindFirst($desc,[System.Windows.Automation.PropertyCondition]::new($AE::NameProperty,'Результаты проверок и журнал'))
$panel.GetCurrentPattern([System.Windows.Automation.ExpandCollapsePattern]::Pattern).Expand()
$journal=Wait-Until {$j=$main.FindFirst($desc,[System.Windows.Automation.PropertyCondition]::new($AE::NameProperty,'Журнал событий'));if($j){$v=$j.GetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern).Current.Value;if($v -match 'RECOVERY_BUTTON' -and ([regex]::Matches($v,'TUN_RECOVERY UNKNOWN')).Count -ge 2){$v}}} 'Recovery click did not perform a check'
$journal | Set-Content delivery-report/recovery-ui-unknown.txt -Encoding UTF8
if((Get-FileHash $record).Hash -ne $unknown){throw 'Unknown record modified'}
Close-App
Write-Host 'PASS actual UI unknown record: TUN selected; recovery click checked; record retained; no VPN'
Seed clean
$clean=(Get-FileHash $record).Hash
$main=Launch
$button=Wait-Until {$b=ById $main 'Connect';if($b -and $b.Current.IsEnabled -and $b.Current.Name -eq 'Подключиться' -and !(Test-Path $record)){$b}} 'Clean record did not unblock normal connection'
$archives=@(Get-ChildItem "$record.restored-*")
if(!($archives|Where-Object {(Get-FileHash $_.FullName).Hash -eq $clean})){throw 'Original archive not retained'}
Select-Tun $main
Invoke-Control $button
# WPF MessageBox is a native owned HWND: UIA RootElement.Children can omit it.
# Enumerate only windows owned by our verified process, and require the exact TUN
# text and native No button before declining. Never handle a security prompt.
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
    public static bool Decline(IntPtr h){IntPtr result;return IsWindowEnabled(h) && SendMessageTimeout(h,0x00F5,IntPtr.Zero,IntPtr.Zero,2,5000,out result)!=IntPtr.Zero;}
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
try {
  $dialog=Wait-Until {
    $proc.Refresh()
    if($proc.HasExited){throw 'Application exited before TUN confirmation'}
    foreach($h in [TunConfirmationWindows]::Windows([uint32]$proc.Id)){
      if([TunConfirmationWindows]::Class($h) -ne '#32770'){continue}
      $labels=[TunConfirmationWindows]::Children($h)
      if(@($labels | Where-Object {$_ -like 'Запустить TUN с правами администратора?*'}).Count -eq 1){return $h}
      if($labels.Count){throw "Unexpected modal: $([TunConfirmationWindows]::Text($h))"}
    }
  } 'Normal TUN connection did not reach expected confirmation'
  $noHandle=[TunConfirmationWindows]::GetDlgItem($dialog,7)
  if($noHandle -eq [IntPtr]::Zero -or [TunConfirmationWindows]::Class($noHandle) -ne 'Button' -or [TunConfirmationWindows]::Text($noHandle) -notmatch '^(?:&?No|&?Нет)$'){throw 'Verified No button missing'}
  if(![TunConfirmationWindows]::Decline($noHandle)){throw 'Native No click failed'}
  Wait-Until {if([TunConfirmationWindows]::Windows([uint32]$proc.Id) -notcontains $dialog){$true}} 'TUN confirmation did not close' | Out-Null
} catch {
  foreach($h in [TunConfirmationWindows]::Windows([uint32]$proc.Id)){
    Write-Host "APP_WINDOW handle=$h class=$([TunConfirmationWindows]::Class($h)) title=$([TunConfirmationWindows]::Text($h))"
    [TunConfirmationWindows]::Children($h) | ForEach-Object {Write-Host "CHILD $_"}
  }
  if($main.Current.IsEnabled){
    $panel=$main.FindFirst($desc,[System.Windows.Automation.PropertyCondition]::new($AE::NameProperty,'Результаты проверок и журнал'))
    if($panel){$panel.GetCurrentPattern([System.Windows.Automation.ExpandCollapsePattern]::Pattern).Expand()}
    $j=$main.FindFirst($desc,[System.Windows.Automation.PropertyCondition]::new($AE::NameProperty,'Журнал событий'))
    if($j){$j.GetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern).Current.Value | Set-Content delivery-report/recovery-ui-clean-failure.txt -Encoding UTF8}
  }
  throw
}
Start-Sleep -Seconds 1
if((Get-FileHash $profile).Hash -ne $profiles -or (Test-Path $record)){throw 'Unexpected user data mutation'}
Close-App
Write-Host 'PASS actual UI clean record: archive retained, TUN selected, connect opened confirmation, declined; no network changes'

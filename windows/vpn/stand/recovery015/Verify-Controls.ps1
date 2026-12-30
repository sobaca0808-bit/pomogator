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
$dialog=Wait-Until {
  $windows=$AE::RootElement.FindAll([System.Windows.Automation.TreeScope]::Children,[System.Windows.Automation.PropertyCondition]::new($AE::ProcessIdProperty,$proc.Id))
  foreach($w in $windows){
    if($w.Current.NativeWindowHandle -eq $main.Current.NativeWindowHandle){continue}
    $label=$w.FindAll($desc,[System.Windows.Automation.PropertyCondition]::new($AE::ControlTypeProperty,[System.Windows.Automation.ControlType]::Text))
    foreach($l in $label){if($l.Current.Name -like 'Запустить TUN с правами администратора?*'){return $w}}
  }
} 'Normal TUN connection did not reach expected confirmation'
$no=ById $dialog '7'
if(!$no){throw 'No button missing'}
Invoke-Control $no
Start-Sleep -Seconds 1
if((Get-FileHash $profile).Hash -ne $profiles -or (Test-Path $record)){throw 'Unexpected user data mutation'}
Close-App
Write-Host 'PASS actual UI clean record: archive retained, TUN selected, connect opened confirmation, declined; no network changes'

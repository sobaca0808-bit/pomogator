$ErrorActionPreference = 'Stop'
$root = Join-Path $env:RUNNER_TEMP 'SM007-manual'
$evidence = Join-Path $env:GITHUB_WORKSPACE 'manual-evidence'
New-Item $evidence -ItemType Directory -Force | Out-Null
$protocol=Join-Path $evidence 'protocol.txt'
function Note([string]$s){ Write-Host $s; Add-Content -Encoding UTF8 $protocol $s }
function Wintun { @([Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() | Where-Object Name -like 'PmtVpn-*').Count }
function Proc([string]$name,[string]$path){ @(Get-Process -Name $name -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq $path }) }
function WaitFor([scriptblock]$test,[int]$seconds){$end=(Get-Date).AddSeconds($seconds);do{$x=&$test;if($x){return $x};Start-Sleep -Milliseconds 150}while((Get-Date) -lt $end); return $null}
$zip = Join-Path $env:GITHUB_WORKSPACE 'downloaded\Pomogator-QPC-007-win-x64.zip'
$hash = (Get-FileHash $zip -Algorithm SHA256).Hash.ToLowerInvariant()
Note "INNER_ZIP SHA256=$hash"
if ($hash -ne '3daff9ed169dff3afc07aadfd282639ef7d48b4b0520a3f0baa8b0be80e1bbff'){throw 'Original inner ZIP hash mismatch'}
Expand-Archive -LiteralPath $zip -DestinationPath $root
$start = Join-Path $root 'START.cmd'
if (!(Test-Path $start)){throw 'START.cmd is missing at archive root'}
Note "EXTRACTED=$(@(Get-ChildItem $root -File -Recurse).Count) files; source commit=$((Get-Content (Join-Path $root 'commit.txt') -Raw).Trim())"
$vpnpath=Join-Path $root 'VPN\PomogatorVpn.exe'
$obspath=Join-Path $root 'Observer007.exe'
$results=Join-Path $root 'RESULTS'
$initialWintun=Wintun
Note "INITIAL_WINTUN=$initialWintun"
if ($initialWintun -ne 0 -or (Get-Process PomogatorVpn,Observer007 -ErrorAction SilentlyContinue)){throw 'Bench not idle'}
$filtersBefore = (pktmon filter list | Out-String).Trim()
$statusBefore = (pktmon status | Out-String).Trim()
Note "PRE_PKT_FILTERS=$filtersBefore"
Note "PRE_PKT_STATUS=$statusBefore"
$policy=Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
Note "UAC EnableLUA=$($policy.EnableLUA) ConsentPromptBehaviorAdmin=$($policy.ConsentPromptBehaviorAdmin) PromptOnSecureDesktop=$($policy.PromptOnSecureDesktop)"
Note "TEST_SESSION=$([Diagnostics.Process]::GetCurrentProcess().SessionId); INTERACTIVE=$([Environment]::UserInteractive); current token=$((whoami /groups | Select-String 'S-1-16-\d+').Matches.Value)"
if (![Environment]::UserInteractive -or [Diagnostics.Process]::GetCurrentProcess().SessionId -eq 0){
  Note 'MANUAL_UNAVAILABLE: no interactive user session'; exit 0
}
Add-Type -AssemblyName UIAutomationClient,UIAutomationTypes
Add-Type @'
using System;
using System.Runtime.InteropServices;
public static class ManualInput {
 [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr h);
 [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr h,int cmd);
 [DllImport("user32.dll")] public static extern bool SetCursorPos(int x,int y);
 [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
 [DllImport("user32.dll")] public static extern void mouse_event(uint flags,uint x,uint y,uint data,UIntPtr extra);
 [DllImport("kernel32.dll")] static extern bool FreeConsole();
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool AttachConsole(uint pid);
 [DllImport("kernel32.dll")] static extern uint GetConsoleProcessList(uint[] p,uint count);
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern IntPtr CreateFile(string n,uint a,uint s,IntPtr sa,uint d,uint f,IntPtr t);
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool CloseHandle(IntPtr h);
 [StructLayout(LayoutKind.Explicit,Size=20)] struct InputRecord {
  [FieldOffset(0)] public ushort Type; [FieldOffset(4)] public int Down;
  [FieldOffset(8)] public ushort Repeat; [FieldOffset(10)] public ushort Key;
  [FieldOffset(12)] public ushort Scan; [FieldOffset(14)] public ushort Char;
  [FieldOffset(16)] public uint State;
 }
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool WriteConsoleInputW(IntPtr h,InputRecord[] r,uint n,out uint w);
 public static string Escape(uint pid) {
  FreeConsole();
  if(!AttachConsole(pid)) return "ATTACH_FAILED "+Marshal.GetLastWin32Error();
  try {
   uint[] ids=new uint[64]; uint count=GetConsoleProcessList(ids,64);
   if(count==0||count>64||Array.IndexOf(ids,pid)<0)return "CONSOLE_OWNER_UNKNOWN";
   var input=CreateFile("CONIN$",0xC0000000,3,IntPtr.Zero,3,0,IntPtr.Zero);
   if(input==new IntPtr(-1))return "CONIN_FAILED "+Marshal.GetLastWin32Error();
   try {
    uint written; var keys=new [] {new InputRecord{Type=1,Down=1,Repeat=1,Key=27,Scan=1,Char=27},new InputRecord{Type=1,Down=0,Repeat=1,Key=27,Scan=1,Char=27}};
    return WriteConsoleInputW(input,keys,2,out written)&&written==2?"ESC_WRITTEN":"ESC_FAILED";
   }finally{CloseHandle(input);}
  }finally{FreeConsole();}
 }
}
'@
Start-Process explorer.exe -ArgumentList ('"'+$root+'"')
$shell=New-Object -ComObject Shell.Application
$window=WaitFor { @($shell.Windows() | Where-Object { try{ $_.Document.Folder.Self.Path -eq $root }catch{$false} }) | Select-Object -First 1 } 15
if (!$window){Note 'MANUAL_UNAVAILABLE: Explorer did not expose exact extracted folder';exit 0}
$handle=[IntPtr]([long]$window.HWND)
Note "EXPLORER_FOLDER_CONFIRMED HWND=$handle"
[void][ManualInput]::ShowWindow($handle,9)
[void][ManualInput]::SetForegroundWindow($handle)
Start-Sleep -Milliseconds 500
$el=[System.Windows.Automation.AutomationElement]::FromHandle($handle)
$items=@($el.FindAll([System.Windows.Automation.TreeScope]::Descendants, [System.Windows.Automation.PropertyCondition]::new([System.Windows.Automation.AutomationElement]::ControlTypeProperty,[System.Windows.Automation.ControlType]::ListItem)) | Where-Object { $_.Current.Name -in @('START','START.cmd') })
$verified=@($window.Document.Folder.Items() | Where-Object {$_.Path -eq $start})
if($items.Count -ne 1 -or $verified.Count -ne 1){Note "MANUAL_UNAVAILABLE: START.cmd Explorer item ambiguous/missing, UI=$($items.Count) path=$($verified.Count)";exit 0}
$node=$items[0]
try { $node.GetCurrentPattern([System.Windows.Automation.ScrollItemPattern]::Pattern).ScrollIntoView() }catch{}
$rect=$node.Current.BoundingRectangle
if($rect.IsEmpty -or $rect.Width -le 0 -or $rect.Height -le 0 -or [ManualInput]::GetForegroundWindow() -ne $handle){
 Note 'MANUAL_UNAVAILABLE: Explorer item not visible/foreground';exit 0
}
[void][ManualInput]::SetCursorPos([int]($rect.X+$rect.Width/2),[int]($rect.Y+$rect.Height/2))
1..2 | ForEach-Object { [ManualInput]::mouse_event(2,0,0,0,[UIntPtr]::Zero);[ManualInput]::mouse_event(4,0,0,0,[UIntPtr]::Zero);Start-Sleep -Milliseconds 75 }
Note 'EXPLORER_DOUBLE_CLICK_SENT (mouse input to the visible START.cmd item; not direct script invocation)'
$script:consentSeen=$false
$vpn=WaitFor { if(Get-Process consent -ErrorAction SilentlyContinue){$script:consentSeen=$true}; Proc PomogatorVpn $vpnpath | Select-Object -First 1 } 15
if(!$vpn){Note 'MANUAL_UNAVAILABLE: bundled VPN did not start after Explorer click';exit 0}
Note "BUNDLED_VPN_PID=$($vpn.Id) PATH_MATCH=True"
$obs=WaitFor { if(Get-Process consent -ErrorAction SilentlyContinue){$script:consentSeen=$true}; Proc Observer007 $obspath | Select-Object -First 1 } 20
Note "CONSENT_PROCESS_OBSERVED=$script:consentSeen (not proof of visible UAC dialog or user approval)"
if(!$obs){Note 'MANUAL_UNAVAILABLE: Observer did not start; no UAC bypass attempted';exit 0}
Note "BUNDLED_OBSERVER_PID=$($obs.Id) PATH_MATCH=True"
try {
  $null=$obs.Handle
  $hwnd=WaitFor { $vpn.Refresh();if($vpn.MainWindowHandle -ne [IntPtr]::Zero){$vpn.MainWindowHandle} } 15
  if(!$hwnd){throw 'VPN window unavailable'}
  $gui=[System.Windows.Automation.AutomationElement]::FromHandle($hwnd)
  function FindId([string]$id){$gui.FindFirst([System.Windows.Automation.TreeScope]::Descendants,[System.Windows.Automation.PropertyCondition]::new([System.Windows.Automation.AutomationElement]::AutomationIdProperty,$id))}
  $mode=WaitFor {FindId 'TunMode'} 5
  if(!$mode){
    $settings=FindId 'SettingsButton'
    if(!$settings){$settings=@($gui.FindAll([System.Windows.Automation.TreeScope]::Descendants,[System.Windows.Automation.PropertyCondition]::new([System.Windows.Automation.AutomationElement]::ControlTypeProperty,[System.Windows.Automation.ControlType]::Button)) | Where-Object {$_.Current.Name -like '*Настройки*'}) | Select-Object -First 1}
    if($settings){$settings.GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern).Invoke();$mode=WaitFor {FindId 'TunMode'} 5}
  }
  if(!$mode){throw 'TunMode not visible'}
  $radio=$mode.GetCurrentPattern([System.Windows.Automation.SelectionItemPattern]::Pattern);$radio.Select();if(!(WaitFor {if($radio.Current.IsSelected){1}} 5)){throw 'TUN selection could not be verified'}
  $diag=WaitFor {FindId 'DiagnosticsPanel'} 5
  if(!$diag){throw 'DiagnosticsPanel not visible'}
  $expand=$diag.GetCurrentPattern([System.Windows.Automation.ExpandCollapsePattern]::Pattern)
  if($expand.Current.ExpandCollapseState -ne [System.Windows.Automation.ExpandCollapseState]::Expanded){$expand.Expand()}
  Note 'TUN_MODE_SELECTED; DIAGNOSTICS_EXPANDED; CONNECT_NOT_CLICKED'
  $report=WaitFor { Get-ChildItem $results -File -Filter 'TUN-007-*.txt' -ErrorAction SilentlyContinue | Select-Object -First 1 } 10
  if(!$report){throw 'No report file'}
  Note "RESULT_FILE=$($report.Name)"
  $ready=WaitFor { if((Get-Content $report.FullName -Raw -Encoding UTF8) -match 'ГОТОВО ·'){1} } 25
  if(!$ready){throw 'Observer did not reach ready marker'}
  Note 'READY_CONFIRMED'
  if((Wintun) -ne 0){throw 'Unexpected Wintun; no connection requested'}
} catch {Note "MANUAL_INCOMPLETE: $($_.Exception.Message)"}
finally {
  if(!$obs.HasExited){
    $esc=[ManualInput]::Escape([uint32]$obs.Id)
    Note "CANCEL=$esc"
    if(!$obs.WaitForExit(90000)){Note 'OBSERVER_EXIT_UNCONFIRMED; no forced kill'}
  }
  if($obs.HasExited){Note "OBSERVER_EXIT_CODE=$($obs.ExitCode)"}
  Start-Sleep -Seconds 2
  $files=@(Get-ChildItem $results -File -Filter 'TUN-007-*.txt' -ErrorAction SilentlyContinue)
  foreach($file in $files){
    Copy-Item $file.FullName $evidence
    $log=Get-Content $file.FullName -Raw -Encoding UTF8
    Note "REPORT=$($file.Name) ARMED=$($log.Contains('ARMED ')) READY=$($log.Contains('ГОТОВО ·')) STOP_OK=$($log.Contains('STOP_OK ·')) RAW_REMOVED=$($log.Contains('RAW_REMOVED ·')) CANCELLED=$($log.Contains('ОТМЕНА ·')) ROUTE_OR_OWNER=$($log -match 'ROUTE_READY|OWNER pid=')"
  }
  Note "POST_WINTUN=$(Wintun); FILTERS_UNCHANGED=$(((pktmon filter list | Out-String).Trim()) -eq $filtersBefore); STATUS_UNCHANGED=$(((pktmon status | Out-String).Trim()) -eq $statusBefore)"
  Note "OBSERVER_PROCESSES_REMAINING=$(@(Proc Observer007 $obspath).Count)"
  if(!$vpn.HasExited){[void]$vpn.CloseMainWindow();[void]$vpn.WaitForExit(5000)}
  Note "VPN_EXITED=$($vpn.HasExited); ZIP_UNCHANGED=$(((Get-FileHash $zip -Algorithm SHA256).Hash.ToLowerInvariant()) -eq $hash)"
}

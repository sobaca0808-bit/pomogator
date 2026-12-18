$ErrorActionPreference = 'Stop'
$root = Join-Path $env:RUNNER_TEMP 'SM008-crash'
$evidence = Join-Path $env:GITHUB_WORKSPACE 'crash-evidence'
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
  Note 'STAND_UNAVAILABLE: no interactive user session'; exit 2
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

Add-Type @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
public static class TraceSnapshot008 {
 [DllImport("advapi32.dll",CharSet=CharSet.Unicode)] static extern uint QueryAllTracesW([In,Out] IntPtr[] entries,uint count,out uint used);
 public class Entry { public string Name {get;set;} public string Path {get;set;} }
 public static Entry[] Read(){
  var slots=new IntPtr[256];
  try{
   for(int i=0;i<slots.Length;i++){
    slots[i]=Marshal.AllocHGlobal(16384);
    Marshal.Copy(new byte[16384],0,slots[i],16384);
    Marshal.WriteInt32(slots[i],0,16384);
    Marshal.WriteInt32(slots[i],112,8192);
    Marshal.WriteInt32(slots[i],116,128);
   }
   uint n; uint rc=QueryAllTracesW(slots,(uint)slots.Length,out n);
   if(rc!=0 || n>slots.Length)throw new Exception("QueryAllTracesW: "+rc);
   var entries=new List<Entry>();
   for(int i=0;i<n;i++){
    var s=slots[i]; int no=Marshal.ReadInt32(s,116), po=Marshal.ReadInt32(s,112);
    string name=no>=120 && no<16384? Marshal.PtrToStringUni(IntPtr.Add(s,no)):"";
    string path=po>=120 && po<16384? Marshal.PtrToStringUni(IntPtr.Add(s,po)):"";
    entries.Add(new Entry{Name=name,Path=path});
   }
   return entries.ToArray();
  }finally{foreach(var p in slots)if(p!=IntPtr.Zero)Marshal.FreeHGlobal(p);}
 }
}
'@
function NetworkState {
 $state=[ordered]@{
  Adapters=@(Get-NetAdapter -IncludeHidden | Sort-Object InterfaceIndex | Select-Object InterfaceIndex,InterfaceGuid,Status)
  Routes=@(Get-NetRoute -PolicyStore ActiveStore | Sort-Object AddressFamily,DestinationPrefix,InterfaceIndex,NextHop,RouteMetric | Select-Object AddressFamily,DestinationPrefix,InterfaceIndex,NextHop,RouteMetric,Protocol,PolicyStore)
  DNS=@(Get-DnsClientServerAddress | Sort-Object InterfaceIndex,AddressFamily | Select-Object InterfaceIndex,AddressFamily,ServerAddresses)
  IP=@(Get-NetIPAddress | Sort-Object InterfaceIndex,AddressFamily,IPAddress | Select-Object InterfaceIndex,AddressFamily,IPAddress,PrefixLength,PrefixOrigin,SuffixOrigin)
  IPInterfaces=@(Get-NetIPInterface | Sort-Object InterfaceIndex,AddressFamily | Select-Object InterfaceIndex,AddressFamily,Forwarding,Dhcp,InterfaceMetric)
  Proxy=(Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' | Select-Object ProxyEnable,ProxyServer,ProxyOverride,AutoConfigURL,AutoDetect)
  ICS=(Get-Service SharedAccess | Select-Object Status,StartType)
 }
 return ($state | ConvertTo-Json -Compress -Depth 7)
}
function TraceSignature($entries){return (@($entries | ForEach-Object {$_.Name+'|'+$_.Path} | Sort-Object) -join "\n")}
function Assert([bool]$condition,[string]$message){if(!$condition){throw $message}}
$initialTraces=@([TraceSnapshot008]::Read())
$initialNet=NetworkState
Note "INITIAL_ETW_COUNT=$($initialTraces.Count); NETWORK_BASELINE_RECORDED=True"
if($filtersBefore -notmatch 'None' -or $statusBefore -notmatch 'not running' -or @($initialTraces | Where-Object Name -in @('PktMon','NetshTrace','NetTrace')).Count -ne 0){
 Note 'STOP: initial packet monitor not empty, no observation started'; exit 2
}

Start-Process explorer.exe -ArgumentList ('"'+$root+'"')
$shell=New-Object -ComObject Shell.Application
$window=WaitFor { @($shell.Windows() | Where-Object { try{ $_.Document.Folder.Self.Path -eq $root }catch{$false} }) | Select-Object -First 1 } 15
if (!$window){Note 'STAND_UNAVAILABLE: Explorer did not expose exact extracted folder';exit 2}
$handle=[IntPtr]([long]$window.HWND)
Note "EXPLORER_FOLDER_CONFIRMED HWND=$handle"
[void][ManualInput]::ShowWindow($handle,9)
[void][ManualInput]::SetForegroundWindow($handle)
Start-Sleep -Milliseconds 500
$el=[System.Windows.Automation.AutomationElement]::FromHandle($handle)
$items=@($el.FindAll([System.Windows.Automation.TreeScope]::Descendants, [System.Windows.Automation.PropertyCondition]::new([System.Windows.Automation.AutomationElement]::ControlTypeProperty,[System.Windows.Automation.ControlType]::ListItem)) | Where-Object { $_.Current.Name -in @('START','START.cmd') })
$verified=@($window.Document.Folder.Items() | Where-Object {$_.Path -eq $start})
if($items.Count -ne 1 -or $verified.Count -ne 1){Note "STAND_UNAVAILABLE: START.cmd Explorer item ambiguous/missing, UI=$($items.Count) path=$($verified.Count)";exit 2}
$node=$items[0]
try { $node.GetCurrentPattern([System.Windows.Automation.ScrollItemPattern]::Pattern).ScrollIntoView() }catch{}
$rect=$node.Current.BoundingRectangle
if($rect.IsEmpty -or $rect.Width -le 0 -or $rect.Height -le 0 -or [ManualInput]::GetForegroundWindow() -ne $handle){
 Note 'STAND_UNAVAILABLE: Explorer item not visible/foreground';exit 2
}
[void][ManualInput]::SetCursorPos([int]($rect.X+$rect.Width/2),[int]($rect.Y+$rect.Height/2))
1..2 | ForEach-Object { [ManualInput]::mouse_event(2,0,0,0,[UIntPtr]::Zero);[ManualInput]::mouse_event(4,0,0,0,[UIntPtr]::Zero);Start-Sleep -Milliseconds 75 }
Note 'EXPLORER_DOUBLE_CLICK_SENT (mouse input to the visible START.cmd item; not direct script invocation)'
$script:consentSeen=$false
$vpn=WaitFor { if(Get-Process consent -ErrorAction SilentlyContinue){$script:consentSeen=$true}; Proc PomogatorVpn $vpnpath | Select-Object -First 1 } 15
if(!$vpn){Note 'STAND_UNAVAILABLE: bundled VPN did not start after Explorer click';exit 2}
Note "BUNDLED_VPN_PID=$($vpn.Id) PATH_MATCH=True"
$obs=WaitFor { if(Get-Process consent -ErrorAction SilentlyContinue){$script:consentSeen=$true}; Proc Observer007 $obspath | Select-Object -First 1 } 20
Note "CONSENT_PROCESS_OBSERVED=$script:consentSeen (not proof of visible UAC dialog or user approval)"
if(!$obs){Note 'STAND_UNAVAILABLE: Observer did not start; no UAC bypass attempted';exit 2}
Note "BUNDLED_OBSERVER_PID=$($obs.Id) PATH_MATCH=True"

$injected=$false
$pass=$false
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


  # The observed processes are exact kit binaries. Validate guard args and relationship
  # before forcibly terminating only the main PID, never its process tree.
  $all=@(Get-CimInstance Win32_Process -Filter "Name='Observer007.exe'" | Where-Object {$_.ExecutablePath -eq $obspath})
  $guardRows=@($all | Where-Object {$_.CommandLine -match '\bguard\s+([0-9a-f]{32})\s+(\d+)\s+(\d+)\s*$'})
  $probeRows=@($all | Where-Object {$_.CommandLine -match '\bprobe\s*$'})
  Assert ($all.Count -eq 3 -and $guardRows.Count -eq 1 -and $probeRows.Count -eq 1) 'Expected exactly main + probe + guard'
  $guardRow=$guardRows[0];$probeRow=$probeRows[0]
  $m=[regex]::Match($guardRow.CommandLine,'\bguard\s+([0-9a-f]{32})\s+(\d+)\s+(\d+)\s*$')
  $id=$m.Groups[1].Value
  Assert ([int]$m.Groups[2].Value -eq $obs.Id -and [int]$m.Groups[3].Value -eq $probeRow.ProcessId -and $guardRow.ParentProcessId -eq $obs.Id -and $probeRow.ParentProcessId -eq $obs.Id) 'Guard or probe process relationship mismatch'
  Assert ($report.Name -eq ("TUN-007-"+$id.Substring(0,10)+".txt")) 'Report does not belong to guard session'
  $guard=Get-Process -Id $guardRow.ProcessId; $probe=Get-Process -Id $probeRow.ProcessId
  $null=$guard.Handle; $null=$probe.Handle
  $dir=Join-Path $env:LOCALAPPDATA ("SintezMery-007\Traces\"+$id)
  $raw=Join-Path $dir 'p.etl'
  $tag="SM7"+$id.Substring(0,10)
  $guardLocal=Join-Path $dir 'guard.local'; $closed=Join-Path $dir 'closed'
  Assert (!(Test-Path $guardLocal) -and !(Test-Path $closed)) 'Unexpected prior cleanup markers'
  Assert ((Test-Path (Join-Path $dir 'baseline.txt')) -and (Test-Path (Join-Path $dir 'owner.txt')) -and (Test-Path $raw)) 'Own capture files not present'
  $activeFilters=(pktmon filter list | Out-String).Trim()
  $activeStatus=(pktmon status | Out-String).Trim()
  $activeTraces=@([TraceSnapshot008]::Read())
  $own=@($activeTraces | Where-Object {$_.Path -eq $raw})
  $matchingSessionNames=@($own | ForEach-Object {$_.Name}) -join ','
  Note "ACTIVE_DIAGNOSTIC exact_etl_path_matches=$($own.Count); matching_session_names=$matchingSessionNames; filter_tag_present=$($activeFilters.Contains($tag)); status_differs_from_idle=$($activeStatus -ne $statusBefore)"
  Note "ACTIVE_PKT_FILTERS=$activeFilters"
  Note "ACTIVE_PKT_STATUS=$activeStatus"
  Assert ($own.Count -eq 1 -and $activeFilters.Contains($tag) -and $activeStatus -ne $statusBefore) 'Active own PktMon session not independently verified by path, tag and changed status'
  Assert ($activeFilters -eq (Get-Content (Join-Path $dir 'owner.txt') -Raw).Trim()) 'Active filter != own filter record'
  Note "ACTIVE_OWN_CAPTURE=True; session=$id; guard=$($guard.Id); probe=$($probe.Id); main=$($obs.Id); filter=$tag; ETL_EXISTS=True"
  Note "ACTIVE_PKT_STATUS=$activeStatus"
  $netAtCrash=NetworkState
  $vpn.Refresh()
  $statusNode=FindId 'Status'
  $vpnStatus=if($statusNode){$statusNode.Current.Name}else{'UNAVAILABLE'}
  $journal=(FindId 'LogBox').GetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern).Current.Value
  Note "VPN_STATUS_BEFORE=$vpnStatus; VPN_PID=$($vpn.Id); VPN_ALIVE=$(!$vpn.HasExited)"
  Assert (!$obs.HasExited -and !$guard.HasExited -and !$probe.HasExited -and !$vpn.HasExited -and (Wintun) -eq 0) 'Processes or network changed before injection'
  Assert ((Get-Content $report.FullName -Raw -Encoding UTF8) -notmatch 'ROUTE_READY|OWNER pid=|STOP_OK') 'Unexpected connection or early observer exit'
  $timer=[Diagnostics.Stopwatch]::StartNew()
  $crashUtc=[DateTime]::UtcNow.ToString('O')
  Note "TERMINATE_MAIN_ONLY pid=$($obs.Id) utc=$crashUtc (Process.Kill, no process-tree termination)"
  $obs.Kill()
  $injected=$true
  Assert ($obs.WaitForExit(5000)) 'Main process did not terminate'
  $mainMs=$timer.Elapsed.TotalMilliseconds
  Note "MAIN_EXITED=True elapsed_ms=$mainMs exit_code=$($obs.ExitCode)"
  $guardWasAlive=!$guard.HasExited
  Note "GUARD_ALIVE_AFTER_MAIN_EXIT=$guardWasAlive"
  # Wait without issuing pktmon stop/filter commands, without touching raw files,
  # and without sending anything to the child/guard or clicking VPN.
  $probeMs=$null;$guardMs=$null;$markerMs=$null
  do{
    if($null -eq $probeMs -and $probe.HasExited){$probeMs=[math]::Round($timer.Elapsed.TotalMilliseconds,1)}
    if($null -eq $markerMs -and (Test-Path $guardLocal)){$markerMs=[math]::Round($timer.Elapsed.TotalMilliseconds,1)}
    if($null -eq $guardMs -and $guard.HasExited){$guardMs=[math]::Round($timer.Elapsed.TotalMilliseconds,1)}
    if($null -ne $probeMs -and $null -ne $guardMs -and $null -ne $markerMs){break}
    Start-Sleep -Milliseconds 50
  }while($timer.Elapsed.TotalSeconds -lt 25)
  $marker=if(Test-Path $guardLocal){(Get-Content $guardLocal -Raw).Trim()}else{'ABSENT'}
  Note "GUARD_LOCAL=$marker; marker_observed_ms=$markerMs; GUARD_EXITED=$($guard.HasExited); guard_exit_observed_ms=$guardMs"
  Note "PROBE_EXITED=$($probe.HasExited); probe_exit_observed_ms=$probeMs; probe_exit_code=$(if($probe.HasExited){$probe.ExitCode}else{'UNKNOWN'})"
  Note "NORMAL_CLOSED_MARKER_EXISTS=$(Test-Path $closed)"
  $postTraces=@([TraceSnapshot008]::Read())
  $ownGone=@($postTraces | Where-Object {$_.Path -eq $raw -or $_.Name -eq $own[0].Name}).Count -eq 0
  $rawLeft=@(Get-ChildItem $dir -File -Recurse | Where-Object {$_.Extension -in @('.etl','.pcap','.pcapng') -or $_.Name -eq 'components.local.json'})
  $rawGone=!(Test-Path $raw) -and $rawLeft.Count -eq 0
  $filterRestored=((pktmon filter list | Out-String).Trim()) -eq $filtersBefore
  $statusRestored=((pktmon status | Out-String).Trim()) -eq $statusBefore
  $foreignAtCrash=@($activeTraces | Where-Object {$_.Path -ne $raw});$foreignSame=(TraceSignature $foreignAtCrash) -eq (TraceSignature $postTraces);$foreignInitialSame=(TraceSignature $initialTraces) -eq (TraceSignature $postTraces)
  $foreignBefore=@($foreignAtCrash | ForEach-Object {$_.Name})
  $foreignAfter=@($postTraces | ForEach-Object {$_.Name})
  $delta=@(Compare-Object $foreignBefore $foreignAfter)
  Note "OWN_ETW_GONE=$ownGone; RAW_GONE=$rawGone; RAW_FILES_REMAINING=$($rawLeft.Count); FILTERS_RESTORED=$filterRestored; PKTMON_STATUS_RESTORED=$statusRestored"
  Note "FOREIGN_ETW_IDENTITIES_UNCHANGED=$foreignSame; pre_crash=$($foreignAtCrash.Count); after=$($postTraces.Count); name_delta_count=$($delta.Count); initial_match=$foreignInitialSame"
  $netAfter=NetworkState
  $netSame=$netAtCrash -ceq $netAfter
  $initialNetSame=$initialNet -ceq $netAfter
  $vpn.Refresh()
  $afterStatus=if(!$vpn.HasExited -and (FindId 'Status')){(FindId 'Status').Current.Name}else{'UNAVAILABLE'}
  $afterJournal=if(!$vpn.HasExited){(FindId 'LogBox').GetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern).Current.Value}else{'UNAVAILABLE'}
  $vpnSame=!$vpn.HasExited -and $vpnStatus -ne 'UNAVAILABLE' -and $vpnStatus -eq $afterStatus -and $journal -ceq $afterJournal
  $remaining=@(Proc Observer007 $obspath).Count
  $noTun=(Wintun) -eq 0
  Note "NETWORK_UNCHANGED_DURING_GUARD=$netSame; NETWORK_INITIAL_MATCH=$initialNetSame; WINTUN_ABSENT=$noTun"
  Note "VPN_SAME_PID_ALIVE=$(!$vpn.HasExited); STATUS_AFTER=$afterStatus; VPN_STATUS_AND_JOURNAL_UNCHANGED=$vpnSame"
  Note "OBSERVER_PROCESSES_REMAINING=$remaining; ZIP_UNCHANGED=$(((Get-FileHash $zip -Algorithm SHA256).Hash.ToLowerInvariant()) -eq $hash)"
  $pass=($marker -eq 'checked' -and $guardWasAlive -and $guard.HasExited -and $probe.HasExited -and !(Test-Path $closed) -and $ownGone -and $rawGone -and $filterRestored -and $statusRestored -and $foreignSame -and $netSame -and $initialNetSame -and $noTun -and $vpnSame -and $remaining -eq 0)
  Note "CRASH_ACCEPTANCE=$pass"
  if(!$pass){throw 'Crash acceptance criteria not all proven'}
} catch {
  Note "FAIL_OR_UNCONFIRMED: $($_.Exception.Message)"
  $pass=$false
} finally {
  if(!$injected -and $obs -and !$obs.HasExited){
    Note "SAFE_ABORT_BEFORE_INJECTION: $([ManualInput]::Escape([uint32]$obs.Id))"
    if(!$obs.WaitForExit(90000)){Note 'Abort observer exit unconfirmed'}
  }
  foreach($file in @(Get-ChildItem $results -File -Filter 'TUN-007-*.txt' -ErrorAction SilentlyContinue)){
    Copy-Item $file.FullName $evidence
    $log=Get-Content $file.FullName -Raw -Encoding UTF8
    Note "REPORT=$($file.Name) ARMED=$($log.Contains('ARMED ')) READY=$($log.Contains('ГОТОВО ·')) NORMAL_STOP=$($log.Contains('STOP_OK ·')) ROUTE_OR_OWNER=$($log -match 'ROUTE_READY|OWNER pid=')"
  }
  # Only after evidence is recorded, close the idle bundled VPN normally.
  if($vpn -and !$vpn.HasExited){[void]$vpn.CloseMainWindow();[void]$vpn.WaitForExit(5000)}
  Note "BENCH_VPN_CLOSED_AFTER_OBSERVATIONS=$($vpn.HasExited)"
}
if(!$pass){exit 2}

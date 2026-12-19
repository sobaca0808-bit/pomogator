$ErrorActionPreference='Stop'
$root=Join-Path $env:RUNNER_TEMP ('SM010-'+[guid]::NewGuid().ToString('N'))
$evidence=Join-Path $env:GITHUB_WORKSPACE 'evidence'
New-Item $root,$evidence -ItemType Directory -Force | Out-Null
$protocol=Join-Path $evidence 'protocol.txt'
function Note([string]$s){Write-Host $s;Add-Content -Encoding UTF8 $protocol $s}
function Native([string]$exe,[string[]]$arguments){
 $result=& $exe @arguments 2>&1 | Out-String
 if($LASTEXITCODE -ne 0){throw "$exe exit=$LASTEXITCODE $result"}
 return $result.Trim()
}
$os=Get-CimInstance Win32_OperatingSystem
Note "OS=$($os.Caption) version=$($os.Version) build=$($os.BuildNumber); admin=$(([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator))"
Note 'Exact unpacked 007 VPN, temporary stock Wintun; no observer rebuild, no PktMon changes, no audit changes. Controlled synthetic TCP target.'
$auditBefore=@{}
foreach($sub in @('Filtering Platform Connection','Filtering Platform Packet Drop')){
 try{$auditBefore[$sub]=Native 'auditpol.exe' @('/get',"/subcategory:$sub");Note "AUDIT_BEFORE $sub : $($auditBefore[$sub])"}catch{Note "AUDIT_QUERY_UNAVAILABLE $sub : $($_.Exception.Message)"}
}
$providerNames=@('Microsoft-Windows-TCPIP','Microsoft-Windows-Winsock-AFD','Microsoft-Windows-WFP')
$list=Native 'logman.exe' @('query','providers')
$pf=Join-Path $root 'providers.txt';$providerMap=Join-Path $root 'provider-map.txt'
foreach($provider in $providerNames){
 $line=@($list -split "\r?\n" | Where-Object {$_ -match ('^\s*'+[regex]::Escape($provider)+'\s+(\{[0-9A-Fa-f-]{36}\})')})
 if($line.Count -ne 1){Note "PROVIDER_UNAVAILABLE $provider";continue}
 $guid=[regex]::Match($line[0],'\{[0-9A-Fa-f-]{36}\}').Value
 Add-Content -Encoding ASCII $pf "$guid 0xffffffffffffffff 0x5"
 Add-Content -Encoding ASCII $providerMap "$provider|$guid"
 Note "PROVIDER_FOUND $provider $guid"
 try{Native 'logman.exe' @('query','providers',$provider) | Set-Content -Encoding UTF8 (Join-Path $evidence "$provider-keywords.txt")}catch{Note "PROVIDER_KEYWORD_QUERY_UNAVAILABLE $provider"}
}
if(!(Test-Path $pf)){throw 'No selected providers available'}
Add-Type @'
using System;
using System.Runtime.InteropServices;
public static class OwnTrace010 {
 [DllImport("advapi32.dll",CharSet=CharSet.Unicode)] static extern uint ControlTraceW(ulong handle,string name,IntPtr properties,uint code);
 public class Result { public uint Error,Clock,EventsLost,LogBuffersLost,RealTimeBuffersLost; public string File,Name; }
 public static Result Read(string name,uint code){
  var m=Marshal.AllocHGlobal(16384);
  try{
   Marshal.Copy(new byte[16384],0,m,16384);
   Marshal.WriteInt32(m,0,16384);Marshal.WriteInt32(m,112,8192);Marshal.WriteInt32(m,116,128);
   uint rc=ControlTraceW(0,name,m,code);
   int f=Marshal.ReadInt32(m,112),n=Marshal.ReadInt32(m,116);
   return new Result{Error=rc,Clock=(uint)Marshal.ReadInt32(m,40),EventsLost=(uint)Marshal.ReadInt32(m,88),LogBuffersLost=(uint)Marshal.ReadInt32(m,96),RealTimeBuffersLost=(uint)Marshal.ReadInt32(m,100),File=f>0&&f<16384?Marshal.PtrToStringUni(IntPtr.Add(m,f)):"",Name=n>0&&n<16384?Marshal.PtrToStringUni(IntPtr.Add(m,n)):""};
  }finally{Marshal.FreeHGlobal(m);}
 }
}
'@
$session='SM010-'+[guid]::NewGuid().ToString('N')
$etl=Join-Path $root 'own.etl'
$controls=Join-Path $evidence 'controls.json'
$events=Join-Path $evidence 'events.txt'
$exe=Join-Path $env:GITHUB_WORKSPACE 'WintunBench010\bin\Release\net8.0-windows\WintunBench010.exe'
$started=$false;$stopped=$false;$controlExit=999;$decodeExit=999
try{
 $startUtc=(Get-Date).ToUniversalTime()
 Note (Native 'logman.exe' @('create','trace',$session,'-pf',$pf,'-o',$etl,'-ct','perf','-nb','64','256','-bs','64','-f','bin','-ets'))
 $started=$true
 $state=[OwnTrace010]::Read($session,0)
 Note "TRACE_QUERY rc=$($state.Error) clock=$($state.Clock) name_match=$($state.Name -eq $session) file_match=$($state.File -eq $etl)"
 if($state.Error -ne 0 -or $state.Clock -ne 1 -or $state.Name -ne $session -or $state.File -ne $etl){throw 'ETW own session or QPC clock not independently verified'}
 Note (Native 'logman.exe' @('query',$session,'-ets'))
 & $exe lab
 $controlExit=$LASTEXITCODE
 Note "CONTROL_EXIT=$controlExit"
 $endUtc=(Get-Date).ToUniversalTime()
 $state=[OwnTrace010]::Read($session,0)
 Note "PRESTOP_COUNTERS rc=$($state.Error) EventsLost=$($state.EventsLost) LogBuffersLost=$($state.LogBuffersLost) RealTimeBuffersLost=$($state.RealTimeBuffersLost)"
 if($state.Error -ne 0 -or $state.File -ne $etl -or $state.Name -ne $session){throw 'Unexpected trace identity; no stop of unknown session'}
 $final=[OwnTrace010]::Read($session,1)
 Note "FINAL_STOP rc=$($final.Error) EventsLost=$($final.EventsLost) LogBuffersLost=$($final.LogBuffersLost) RealTimeBuffersLost=$($final.RealTimeBuffersLost)"
 if($final.Error -ne 0){throw 'ETW stop failed'}
 $stopped=$true
 $check=[OwnTrace010]::Read($session,0)
 Note "TRACE_ABSENT_AFTER_STOP=$($check.Error -eq 4201) query_rc=$($check.Error)"
 if($check.Error -eq 0){throw 'Own trace still running'}
 if(!(Test-Path $controls) -or !(Test-Path $etl)){throw 'Control/ETL file missing'}
 Note "ETL_FILE_BYTES=$((Get-Item $etl).Length)"
 & $exe decode $etl $controls (Join-Path $evidence 'peer.json') $providerMap $events
 $decodeExit=$LASTEXITCODE
 Note "DECODE_EXIT=$decodeExit"
 # Read security audit only, with unchanged policy. Retain only fixture-matched IDs/fields.
 $data=Get-Content $controls -Raw | ConvertFrom-Json
 $pidValues=@($data.Flows[0].Pid,$data.PeerPid)
 $ports=@($data.Flows | ForEach-Object {$_.LocalPort})+@($data.Flows[0].RemotePort)
 try{
   $auditEvents=@(Get-WinEvent -FilterHashtable @{LogName='Security';Id=@(5152,5153,5156,5157,5158,5159);StartTime=$startUtc;EndTime=$endUtc.AddSeconds(1)} -ErrorAction Stop)
   $count=0
   foreach($ev in $auditEvents){
    $x=[xml]$ev.ToXml();$fields=@{}
    foreach($d in @($x.Event.EventData.Data)){$fields[[string]$d.Name]=[string]$d.'#text'}
    $matchPort=($ports -contains [int]($fields['SourcePort'] -as [int])) -or ($ports -contains [int]($fields['DestPort'] -as [int]))
    $matchAddr=($fields['SourceAddress'] -eq '203.0.113.77' -or $fields['DestAddress'] -eq '203.0.113.77')
    $matchPid=$false
    try{$p=$fields['ProcessID'];$pn=if($p -match '^0x'){[Convert]::ToInt64($p.Substring(2),16)}else{[long]$p};$matchPid=$pidValues -contains $pn}catch{}
    if(($matchPort -and $matchAddr) -or ($matchPid -and $matchPort)){
       $count++
       Note "SECURITY_AUDIT id=$($ev.Id) UTC=$($ev.TimeCreated.ToUniversalTime().ToString('O')) process=$($fields['ProcessID']) src=$($fields['SourceAddress']):$($fields['SourcePort']) dst=$($fields['DestAddress']):$($fields['DestPort']) FilterRTID=$($fields['FilterRTID']) LayerName=$($fields['LayerName'])"
    }
   }
   Note "SECURITY_AUDIT_MATCHED=$count (UTC only, not raw QPC)"
 }catch{
   if($_.FullyQualifiedErrorId -like '*NoMatchingEventsFound*'){Note 'SECURITY_AUDIT_MATCHED=0 (no selected audit events in control window)'}else{Note "SECURITY_AUDIT_QUERY_UNAVAILABLE $($_.FullyQualifiedErrorId)"}
 }
}finally{
 if($started -and !$stopped){
  $own=[OwnTrace010]::Read($session,0)
  if($own.Error -eq 0 -and $own.Name -eq $session -and $own.File -eq $etl){
   try{Note (Native 'logman.exe' @('stop',$session,'-ets'));$stopped=$true}catch{Note "FALLBACK_STOP_UNCONFIRMED $($_.Exception.Message)"}
  }else{Note "FALLBACK_NO_STOP rc=$($own.Error) (identity not confirmed)"}
 }
 foreach($sub in $auditBefore.Keys){
  try{$after=Native 'auditpol.exe' @('/get',"/subcategory:$sub");Note "AUDIT_UNCHANGED $sub = $($after -eq $auditBefore[$sub])"}catch{Note "AUDIT_POST_QUERY_UNAVAILABLE $sub"}
 }
 if(Test-Path $etl){try{Remove-Item -LiteralPath $etl -Force;Note "RAW_ETL_REMOVED=$(!(Test-Path $etl))"}catch{Note 'RAW_ETL_REMOVAL_UNCONFIRMED'}}
}
if($controlExit -ne 0 -or $decodeExit -ne 0 -or !$stopped){exit 2}

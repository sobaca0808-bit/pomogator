$ErrorActionPreference='Stop'
$root=(Get-Location).Path
$out=Join-Path $root 'delivery-report'
$start=[DateTime]::Parse((Get-Content (Join-Path $out 'protected-start.txt') -Raw)).ToLocalTime()
$zip=Join-Path $root 'candidate/PomogatorVpn-0.4.8-B-rollback-win-x64.zip'
$expanded=Join-Path $root 'candidate-expanded'
$sha='9528bd2d0a456b00834f6ccfae95557ff669aa12636ed0c7f6763366b76e838c'
Start-Transcript -Path (Join-Path $out 'defender-full.log') -Force
function Gate {
 $m=Get-MpComputerStatus;$p=Get-MpPreference
 if(!$m.AntivirusEnabled -or !$m.RealTimeProtectionEnabled -or !$m.AMServiceEnabled -or !$m.OnAccessProtectionEnabled -or $p.DisableArchiveScanning -or !$p.DisableAutoExclusions -or $p.DisableRealtimeMonitoring -or $p.PUAProtection -ne 1){throw 'Protection not active'}
 foreach($name in @('ExclusionPath','ExclusionExtension','ExclusionProcess','ExclusionIpAddress')){if(@($p.$name|Where-Object {$_}).Count){throw "Exclusions still present: $name"}}
}
try {
 Gate
 if((Get-FileHash $zip -Algorithm SHA256).Hash.ToLowerInvariant() -ne $sha){throw 'Original inner ZIP absent or SHA-256 mismatch'}
 $items=@(Get-ChildItem (Join-Path $env:ProgramData 'Microsoft/Windows Defender/Platform') -Directory | Sort-Object Name -Descending)
 $mpcmd=Join-Path $items[0].FullName 'MpCmdRun.exe'
 if(!(Test-Path $mpcmd)){throw 'Defender command unavailable'}
 function Scan([string]$name,[string]$path){
   Gate
   $begin=Get-Date
   Write-Host "SCAN_BEGIN $name"
   $native=$PSNativeCommandUseErrorActionPreference
   $PSNativeCommandUseErrorActionPreference=$false
   $lines=@(& $mpcmd -Scan -ScanType 3 -File $path 2>&1 | ForEach-Object {"$_"})
   $rc=$LASTEXITCODE
   $PSNativeCommandUseErrorActionPreference=$native
   $lines | Set-Content (Join-Path $out "defender-$name.txt")
   $lines|Write-Host
   if($rc -ne 0 -or ($lines -join ' ') -match '(?i)skipped|failed|error|detected threats|found [1-9]'){throw "Defender failed/skipped/detected: $name rc=$rc"}
   if(($lines -join ' ') -notmatch 'found no threats'){throw 'No explicit clean completion'}
   Start-Sleep -Seconds 2
   $events=@(Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Windows Defender/Operational';StartTime=$begin;Id=@(1000,1001,1002,1005,1116,1117,1118,1119)} -ErrorAction SilentlyContinue)
   $events|Select Id,TimeCreated,Message|ConvertTo-Json -Depth 4|Set-Content (Join-Path $out "defender-events-$name.json")
   if(!($events|Where-Object Id -eq 1000) -or !($events|Where-Object Id -eq 1001) -or ($events|Where-Object {$_.Id -in @(1002,1005,1116,1117,1118,1119)})){throw 'No verified scan-start/finish or detection/error events present'}
   if((Get-MpThreatDetection|Where-Object {$_.InitialDetectionTime -ge $start})){throw 'Defender detected a threat since preflight'}
   Gate
   Write-Host "SCAN_VERIFIED $name"
 }
 Scan 'zip' $zip
 if((Get-FileHash $zip).Hash.ToLowerInvariant() -ne $sha){throw 'Archive changed/quarantined'}
 # Sample extracted only for protected static AV review, not for launching.
 python windows/vpn/stand/Inspect-DeliveryZip.py $zip $expanded
 if($LASTEXITCODE -ne 0){throw 'Standard ZIP validation failed'}
 Scan 'expanded' $expanded
 'PASS' | Set-Content (Join-Path $out 'defender-gate.txt')
} catch {Write-Host "BLOCKER $($_.Exception.Message)";throw}
finally{
 try{
  @(Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Windows Defender/Operational';StartTime=$start;Id=@(1000,1001,1002,1005,1116,1117,1118,1119)} -ErrorAction SilentlyContinue) | Select Id,TimeCreated,Message|ConvertTo-Json -Depth 4|Set-Content (Join-Path $out 'defender-all-events.json')
  @(Get-MpThreatDetection|Where-Object {$_.InitialDetectionTime -ge $start})|Select ThreatID,Resources,InitialDetectionTime,ActionSuccess,ThreatStatusID|ConvertTo-Json -Depth 4|Set-Content (Join-Path $out 'defender-detections.json')
  @(Get-MpThreat)|Select ThreatID,ThreatName,Resources,SeverityID|ConvertTo-Json -Depth 4|Set-Content (Join-Path $out 'defender-threats.json')
 } catch{Write-Host "DETECTION_REPORT_ERROR $($_.Exception.Message)"}
 Stop-Transcript
}

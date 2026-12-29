$ErrorActionPreference='Stop'
# Read-only gate. No policy changes, no exclusions added or removed, and no
# protection settings modified. A non-protected hosted runner is not accepted.
$out=Join-Path (Get-Location).Path 'delivery-report'
New-Item $out -ItemType Directory -Force | Out-Null
Start-Transcript -Path (Join-Path $out 'protection.log') -Force
try {
 $os=Get-CimInstance Win32_OperatingSystem
 Write-Host "OS $($os.Caption) $($os.Version), disposable Windows GitHub runner"
 $m=Get-MpComputerStatus -ErrorAction Stop;$p=Get-MpPreference -ErrorAction Stop
 $m | Select AntivirusEnabled,AMServiceEnabled,RealTimeProtectionEnabled,OnAccessProtectionEnabled,BehaviorMonitorEnabled,IoavProtectionEnabled,AMRunningMode,AntivirusSignatureVersion,AntivirusSignatureAge | ConvertTo-Json | Tee-Object (Join-Path $out 'defender-status.json')
 $p | Select ExclusionPath,ExclusionExtension,ExclusionProcess,ExclusionIpAddress,DisableAutoExclusions,DisableArchiveScanning,DisableRealtimeMonitoring,DisableBehaviorMonitoring,DisableIOAVProtection,DisableScriptScanning,PUAProtection | ConvertTo-Json -Depth 4 | Tee-Object (Join-Path $out 'defender-preferences.json')
 if(!$m.AntivirusEnabled -or !$m.AMServiceEnabled -or !$m.RealTimeProtectionEnabled -or !$m.OnAccessProtectionEnabled -or !$m.BehaviorMonitorEnabled -or !$m.IoavProtectionEnabled -or $m.AMRunningMode -ne 'Normal'){throw 'Windows runner is not already protected in real time; no candidate download/launch'}
 if($p.DisableArchiveScanning -or $p.DisableRealtimeMonitoring -or !$p.DisableAutoExclusions -or $p.DisableBehaviorMonitoring -or $p.DisableIOAVProtection -or $p.DisableScriptScanning -or $p.PUAProtection -ne 1){throw 'Archive/behavior/PUA or automatic exclusion gate failed; no changes made'}
 foreach($name in @('ExclusionPath','ExclusionExtension','ExclusionProcess','ExclusionIpAddress')){if(@($p.$name|Where-Object {$_}).Count){throw "Existing exclusions: $name; no changes made"}}
 if($m.AntivirusSignatureAge -gt 1){throw 'Current signatures not verified; no download'}
 [DateTime]::UtcNow.ToString('o')|Set-Content (Join-Path $out 'protected-start.txt')
 Write-Host 'PROTECTION_GATE PASS unchanged'
} catch{Write-Host "PROTECTION_GATE FAIL $($_.Exception.Message)";throw} finally{Stop-Transcript}

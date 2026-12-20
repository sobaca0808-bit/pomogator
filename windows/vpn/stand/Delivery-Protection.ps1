$ErrorActionPreference='Stop'
$root=(Get-Location).Path
$out=Join-Path $root 'delivery-report'
New-Item $out -ItemType Directory -Force | Out-Null
Start-Transcript -Path (Join-Path $out 'protection.log') -Force
try {
 $os=Get-CimInstance Win32_OperatingSystem
 Write-Host "OS $($os.Caption) $($os.Version), disposable GitHub runner only"
 $mp=Get-MpPreference
 Get-MpComputerStatus | Select AntivirusEnabled,AMServiceEnabled,RealTimeProtectionEnabled,OnAccessProtectionEnabled,IsTamperProtected,AntivirusSignatureVersion | ConvertTo-Json
 $mp | Select ExclusionPath,ExclusionExtension,ExclusionProcess,ExclusionIpAddress,DisableAutoExclusions,DisableArchiveScanning,DisableRealtimeMonitoring,DisableBehaviorMonitoring,DisableIOAVProtection,DisableScriptScanning,PUAProtection | ConvertTo-Json -Depth 4
 # ONLY strengthen protection on the disposable hosted VM, never on a real user's PC.
 foreach($property in @('ExclusionPath','ExclusionExtension','ExclusionProcess','ExclusionIpAddress')){
   $values=@($mp.$property | Where-Object {$_})
   if($values.Count){$parameters=@{ErrorAction='Stop'};$parameters[$property]=$values;Remove-MpPreference @parameters}
 }
 Set-MpPreference -DisableAutoExclusions $true -DisableArchiveScanning $false -DisableRealtimeMonitoring $false -DisableBehaviorMonitoring $false -DisableIOAVProtection $false -DisableScriptScanning $false -PUAProtection Enabled
 Update-MpSignature -ErrorAction Stop
 Start-Sleep -Seconds 5
 $m=Get-MpComputerStatus
 $p=Get-MpPreference
 $m | Select AntivirusEnabled,AMServiceEnabled,RealTimeProtectionEnabled,OnAccessProtectionEnabled,BehaviorMonitorEnabled,IoavProtectionEnabled,IsTamperProtected,AMRunningMode,AntivirusSignatureVersion,AntivirusSignatureLastUpdated,AntivirusSignatureAge | ConvertTo-Json | Set-Content (Join-Path $out 'defender-status.json')
 $p | Select ExclusionPath,ExclusionExtension,ExclusionProcess,ExclusionIpAddress,DisableAutoExclusions,DisableArchiveScanning,DisableRealtimeMonitoring,DisableBehaviorMonitoring,DisableIOAVProtection,DisableScriptScanning,PUAProtection,MAPSReporting,SubmitSamplesConsent | ConvertTo-Json -Depth 4 | Set-Content (Join-Path $out 'defender-preferences.json')
 Get-Content (Join-Path $out 'defender-status.json')
 Get-Content (Join-Path $out 'defender-preferences.json')
 if(!$m.AntivirusEnabled -or !$m.AMServiceEnabled -or !$m.RealTimeProtectionEnabled -or !$m.OnAccessProtectionEnabled -or !$m.BehaviorMonitorEnabled -or !$m.IoavProtectionEnabled -or $m.AMRunningMode -ne 'Normal' -or $m.AntivirusSignatureAge -gt 1){throw 'Real-time active AV gate failed; do not download or execute'}
 if($p.DisableArchiveScanning -ne $false -or $p.DisableRealtimeMonitoring -ne $false -or $p.DisableAutoExclusions -ne $true -or $p.DisableBehaviorMonitoring -ne $false -or $p.DisableIOAVProtection -ne $false -or $p.DisableScriptScanning -ne $false -or $p.PUAProtection -ne 1){throw 'Archive/behavior/PUA or automatic exclusion gate failed'}
 foreach($property in @('ExclusionPath','ExclusionExtension','ExclusionProcess','ExclusionIpAddress')){if(@($p.$property|Where-Object {$_}).Count){throw "Exclusions still present: $property"}}
 [DateTime]::UtcNow.ToString('o')|Set-Content (Join-Path $out 'protected-start.txt')
 Write-Host 'PROTECTION_GATE PASS'
} catch{Write-Host "PROTECTION_GATE FAIL $($_.Exception.Message)";throw} finally{Stop-Transcript}

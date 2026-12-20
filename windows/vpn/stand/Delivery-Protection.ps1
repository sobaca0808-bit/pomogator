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
 try{Update-MpSignature -ErrorAction Stop;Write-Host 'SIGNATURE_UPDATE OK'}catch{Write-Host "SIGNATURE_UPDATE FAILED $($_.Exception.Message); only still-current verified signatures are acceptable"}

 # A failed signature refresh can momentarily restart Defender. Wait for the service (no disabling or exclusions).
 for($i=0;$i -lt 12;$i++){
   try { $mp=Get-MpPreference -ErrorAction Stop;break } catch { Write-Host "DEFENDER_SERVICE_WAIT $i $($_.Exception.Message)"; $service=Get-Service WinDefend -ErrorAction SilentlyContinue; if($service -and $service.Status -eq 'Stopped'){try{Start-Service WinDefend -ErrorAction Stop}catch{Write-Host "DEFENDER_START_FAILED $($_.Exception.Message)"}}; Start-Sleep -Seconds 5 }
 }
 $mp=Get-MpPreference -ErrorAction Stop
 # ONLY strengthen protection on the disposable hosted VM, never on a real user's PC.
 foreach($property in @('ExclusionPath','ExclusionExtension','ExclusionProcess','ExclusionIpAddress')){
   $values=@($mp.$property | Where-Object {$_})
   if($values.Count){$parameters=@{ErrorAction='Stop'};$parameters[$property]=$values;Remove-MpPreference @parameters}
 }
 Set-MpPreference -DisableAutoExclusions $true -DisableArchiveScanning $false -DisableRealtimeMonitoring $false -DisableBehaviorMonitoring $false -DisableIOAVProtection $false -DisableScriptScanning $false -PUAProtection Enabled
 # Defender can restart its engine after the protective settings change. Wait for actual status.
 $m=$null;$p=$null
 for($i=0;$i -lt 12;$i++){
   Start-Sleep -Seconds 5
   try{
     $m=Get-MpComputerStatus -ErrorAction Stop
     $p=Get-MpPreference -ErrorAction Stop
     Write-Host "PROTECTION_POLL $i enabled=$($m.AntivirusEnabled) realtime=$($m.RealTimeProtectionEnabled) onaccess=$($m.OnAccessProtectionEnabled) behavior=$($m.BehaviorMonitorEnabled) ioav=$($m.IoavProtectionEnabled) exclusions=$(@($p.ExclusionPath|Where-Object {$_}).Count)"
     if($m.AntivirusEnabled -and $m.AMServiceEnabled -and $m.RealTimeProtectionEnabled -and $m.OnAccessProtectionEnabled -and $m.BehaviorMonitorEnabled -and $m.IoavProtectionEnabled){break}
   }catch{Write-Host "PROTECTION_POLL $i STATUS_RPC_FAILURE $($_.Exception.Message)"}
 }
 if(!$m -or !$p){throw 'Defender status not available after enabling protective settings'}
 Start-Sleep -Seconds 10
 $m=Get-MpComputerStatus -ErrorAction Stop
 $p=Get-MpPreference -ErrorAction Stop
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

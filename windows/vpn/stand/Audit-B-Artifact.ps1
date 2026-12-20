$ErrorActionPreference='Stop'
$root=(Get-Location).Path
$out=Join-Path $root 'audit-results'
New-Item $out -ItemType Directory -Force | Out-Null
$report=Join-Path $out 'WINDOWS-AUDIT.txt'
function Note([string]$line){$line | Add-Content -LiteralPath $report -Encoding utf8; Write-Host $line}
$start=[DateTime]::Parse((Get-Content 'audit-start.txt' -Raw)).ToLocalTime()
$sha='9528bd2d0a456b00834f6ccfae95557ff669aa12636ed0c7f6763366b76e838c'
$zip=Join-Path $root 'candidate/PomogatorVpn-0.4.8-B-rollback-win-x64.zip'
$expanded=Join-Path $root 'candidate-expanded'
$defender=$null
$scanExe=$null
function Read-DefenderStatus([string]$stage){
    try {
        $mp=Get-MpComputerStatus -ErrorAction Stop
        $mp | Select-Object AMServiceEnabled,AntivirusEnabled,AntispywareEnabled,RealTimeProtectionEnabled,OnAccessProtectionEnabled,AMRunningMode,AntivirusSignatureVersion,AntivirusSignatureLastUpdated,AntivirusSignatureAge,AMEngineVersion,AMProductVersion | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $out "defender-status-$stage.json") -Encoding utf8
        Note "DEFENDER_STATUS $stage enabled=$($mp.AntivirusEnabled) service=$($mp.AMServiceEnabled) realtime=$($mp.RealTimeProtectionEnabled) mode=$($mp.AMRunningMode) signatures=$($mp.AntivirusSignatureVersion) date=$($mp.AntivirusSignatureLastUpdated) age=$($mp.AntivirusSignatureAge)"
        return $mp
    } catch {Note "DEFENDER_STATUS $stage UNAVAILABLE $($_.Exception.Message)";return $null}
}
function Invoke-DefenderScan([string]$label,[string]$path){
    if(!$scanExe){Note "DEFENDER_SCAN $label UNKNOWN (no usable on-demand Defender)";return}
    if(!(Test-Path -LiteralPath $path)){Note "DEFENDER_SCAN $label UNKNOWN (path absent, may have been quarantined)";return}
    Note "DEFENDER_SCAN_BEGIN $label"
    $scanLog=Join-Path $out "defender-$label.txt"
    $old=$ErrorActionPreference
    try {
        $ErrorActionPreference='Continue'
        $PSNativeCommandUseErrorActionPreference=$false
        & $scanExe -Scan -ScanType 3 -File $path 2>&1 | Tee-Object -FilePath $scanLog
        $exitCode=$LASTEXITCODE
        Note "DEFENDER_SCAN_EXIT $label $exitCode (interpret with detection events, not exit code alone)"
    } catch {Note "DEFENDER_SCAN $label UNKNOWN $($_.Exception.Message)"}finally{$ErrorActionPreference=$old}
}
function Collect-Detections {
    try {
        $events=@(Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Windows Defender/Operational';StartTime=$start;Id=@(1000,1001,1002,1005,1116,1117,1118,1119,1120,1121,1122,2000,2001)} -ErrorAction SilentlyContinue -ErrorVariable eventError)
        if($eventError -and $eventError[0].FullyQualifiedErrorId -notmatch 'NoMatchingEventsFound'){Note "DEFENDER_EVENTS_QUERY_FAILED $($eventError[0].Exception.Message)"}
        $events | Select-Object Id,TimeCreated,Message | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $out 'defender-events.json') -Encoding utf8
        $events | Sort-Object TimeCreated | Format-List TimeCreated,Id,Message | Out-String -Width 280 | Set-Content -LiteralPath (Join-Path $out 'defender-events.txt') -Encoding utf8
        Note "DEFENDER_EVENTS scan-started=$(@($events|Where-Object Id -eq 1000).Count) scan-finished=$(@($events|Where-Object Id -eq 1001).Count) detection=$(@($events|Where-Object Id -eq 1116).Count)"
        foreach($ev in @($events | Where-Object {$_.Id -in @(1116,1117,1118,1119)})){Note "DEFENDER_EVENT $($ev.Id) $($ev.TimeCreated) $($ev.Message)"}
    } catch {Note "DEFENDER_EVENTS UNKNOWN $($_.Exception.Message)"}
    try {
        $detections=@(Get-MpThreatDetection -ErrorAction Stop | Where-Object {$_.InitialDetectionTime -ge $start})
        $threats=@(Get-MpThreat -ErrorAction Stop | Where-Object {$_.ThreatID -in $detections.ThreatID})
        $detections | Select-Object ThreatID,DetectionID,InitialDetectionTime,LastThreatStatusChangeTime,Resources,ActionSuccess,ThreatStatusID,ThreatStatusErrorCode | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $out 'defender-detections.json') -Encoding utf8
        $threats | Select-Object ThreatID,ThreatName,CategoryID,SeverityID,DidThreatExecute,IsActive,Resources | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $out 'defender-threats.json') -Encoding utf8
        Note "DEFENDER_DETECTIONS_SINCE_START $($detections.Count)"
        foreach($threat in $threats){Note "DEFENDER_THREAT exact-name=$($threat.ThreatName) id=$($threat.ThreatID) resources=$($threat.Resources -join '; ')"}
    } catch{Note "DEFENDER_THREAT_QUERY UNKNOWN $($_.Exception.Message)"}
}
function SafeExpand([string]$archive,[string]$dest){
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $dest=[IO.Path]::GetFullPath($dest)
    New-Item $dest -ItemType Directory -Force | Out-Null
    $z=[IO.Compression.ZipFile]::OpenRead($archive)
    try{
        $seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        $total=0L
        foreach($entry in $z.Entries){
            $target=[IO.Path]::GetFullPath([IO.Path]::Combine($dest,$entry.FullName))
            $prefix=$dest+[IO.Path]::DirectorySeparatorChar
            if(!$target.StartsWith($prefix,[StringComparison]::OrdinalIgnoreCase) -or $entry.FullName -match '[:*?<>"|]' -or !$seen.Add($target)){throw 'Invalid or duplicate archive path'}
            $total+=$entry.Length
            if($total -gt 1500000000L -or $z.Entries.Count -gt 100000){throw 'Archive bound exceeded'}
        }
        [IO.Compression.ZipFile]::ExtractToDirectory($archive,$dest)
    }finally{$z.Dispose()}
}
function Get-AuditSha([string]$path){(Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()}
try {
    $os=Get-CimInstance Win32_OperatingSystem
    Note "STAND $($os.Caption) $($os.Version); STATIC ANALYSIS ONLY, never execute archive files"
    $defender=Read-DefenderStatus 'initial'
    if($defender -and $defender.AntivirusEnabled -and $defender.AMServiceEnabled){
        try {
            Get-MpPreference -ErrorAction Stop | Select-Object DisableArchiveScanning,DisableRealtimeMonitoring,PUAProtection,MAPSReporting,SubmitSamplesConsent,ExclusionPath,ExclusionExtension,ExclusionProcess | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $out 'defender-preferences-readonly.json') -Encoding utf8
            Update-MpSignature -ErrorAction Stop
            Note 'DEFENDER_SIGNATURE_UPDATE OK'
        }catch{Note "DEFENDER_SIGNATURE_UPDATE UNKNOWN $($_.Exception.Message)"}
        $null=Read-DefenderStatus 'after-update'
        $platform=Get-ChildItem "$env:ProgramData/Microsoft/Windows Defender/Platform" -Directory -ErrorAction SilentlyContinue | Sort-Object Name -Descending | Select-Object -First 1
        if($platform -and (Test-Path (Join-Path $platform.FullName 'MpCmdRun.exe'))){$scanExe=Join-Path $platform.FullName 'MpCmdRun.exe'}
        elseif(Test-Path "$env:ProgramFiles/Windows Defender/MpCmdRun.exe"){$scanExe="$env:ProgramFiles/Windows Defender/MpCmdRun.exe"}
    }else{Note 'DEFENDER_NOT_AVAILABLE_AS_ACTIVE_ANTIVIRUS; no protection settings changed'}
    if(!(Test-Path -LiteralPath $zip)){throw 'Published inner ZIP not found; no replacement'}
    $actual=Get-AuditSha $zip
    Note "CANDIDATE_SHA256 $actual"
    if($actual -ne $sha){throw 'Wrong inner ZIP; stop'}
    Invoke-DefenderScan 'archive' $zip
    if(!(Test-Path -LiteralPath $zip)){throw 'Archive disappeared during scan; stop rather than restore quarantine'}
    if((Get-AuditSha $zip) -ne $sha){throw 'Archive bytes changed during scan; stop'}
    SafeExpand $zip $expanded
    Invoke-DefenderScan 'extracted' $expanded
    $files=@(Get-ChildItem $expanded -File -Recurse)
    $manifest=@{}
    foreach($line in Get-Content -LiteralPath (Join-Path $expanded 'SHA256SUMS.txt')){
        if($line -notmatch '^([0-9A-Fa-f]{64})  (.+)$'){throw 'Invalid package manifest line'}
        $rel=$Matches[2].Replace('\','/')
        if($manifest.ContainsKey($rel)){throw 'Duplicate manifest path'}
        $manifest[$rel]=$Matches[1].ToLowerInvariant()
    }
    $manifestBad=0
    $inventory=@(foreach($f in $files){
        $rel=[IO.Path]::GetRelativePath($expanded,$f.FullName).Replace('\','/')
        $h=Get-AuditSha $f.FullName
        if($rel -ne 'SHA256SUMS.txt' -and (!$manifest.ContainsKey($rel) -or $manifest[$rel] -ne $h)){$manifestBad++;Note "MANIFEST_MISMATCH $rel"}
        $basePath=Join-Path (Join-Path $root 'base-kit') $rel
        $origin='not-in-base'
        if(Test-Path -LiteralPath $basePath -PathType Leaf){$origin=if((Get-AuditSha $basePath) -eq $h){'identical-to-base'}else{'changed-from-base'}}
        $stream=[IO.File]::OpenRead($f.FullName)
        try{$mz=$stream.ReadByte() -eq 77 -and $stream.ReadByte() -eq 90}finally{$stream.Dispose()}
        $sign=$null
        if($mz -or $f.Extension -in @('.exe','.dll','.sys','.ocx','.cpl','.scr','.msi','.ps1','.cat')){
            try{$sign=Get-AuthenticodeSignature -LiteralPath $f.FullName -ErrorAction Stop}catch{Note "SIGNATURE_QUERY_ERROR $rel $($_.Exception.Message)"}
        }
        [pscustomobject]@{path=$rel;bytes=$f.Length;sha256=$h;base_origin=$origin;pe=$mz;signature_status=if($sign){[string]$sign.Status}else{'NotQueried'};signature_message=if($sign){$sign.StatusMessage}else{''};signer=if($sign.SignerCertificate){$sign.SignerCertificate.Subject}else{''};issuer=if($sign.SignerCertificate){$sign.SignerCertificate.Issuer}else{''};thumbprint=if($sign.SignerCertificate){$sign.SignerCertificate.Thumbprint}else{''};timestamp_signer=if($sign.TimeStamperCertificate){$sign.TimeStamperCertificate.Subject}else{''};signature_type=if($sign){[string]$sign.SignatureType}else{''}}
    })
    $inventory | Export-Csv -NoTypeInformation -Encoding utf8 (Join-Path $out 'file-inventory.csv')
    Note "MANIFEST files=$($inventory.Count) expected=$($manifest.Count) mismatches=$manifestBad"
    if($inventory.Count -ne ($manifest.Count+1) -or $manifestBad -ne 0){throw 'Manifest completeness/hash mismatch'}
    $pe=@($inventory|Where-Object pe)
    $pe | Export-Csv -NoTypeInformation -Encoding utf8 (Join-Path $out 'pe-signatures.csv')
    Note "PE_COUNT $($pe.Count)"
    foreach($g in ($pe|Group-Object signature_status)){Note "PE_SIGNATURE $($g.Name) COUNT=$($g.Count)"}
    foreach($g in ($pe|Group-Object base_origin)){Note "PE_ORIGIN $($g.Name) COUNT=$($g.Count)"}
    $pe | Where-Object {$_.path -in @('PomogatorVpn.exe','PomogatorVpn.dll','Core.dll','xray.exe','xray-tun.exe','wintun.dll','AckCheck.exe','AckCheck.dll','WindowsProbe.exe','createdump.exe')} | Format-Table path,signature_status,signer,base_origin -AutoSize | Out-String -Width 250 | ForEach-Object {Note $_}
    foreach($f in $pe | Where-Object {$_.base_origin -ne 'identical-to-base'}){Note "PE_CHANGED $($f.path) $($f.sha256) $($f.base_origin)"}
    $pins=@{
        'PomogatorVpn.dll'='49d6f856d7198db5890fe910103e2d55faa4fc8da586bb4b1334cf1a4bd7a6f3'
        'Core.dll'='b720b4556188330dfe067ddd758d72d4a5985f62e92fab5927eb70e02659d452'
        'xray-tun.exe'='7f291e3b48dd055dfc9ed6e5497d4cf617d529bcb6fc54bf329f648281d87ed3'
        'wintun.dll'='e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce'
        'xray.exe'='1ca7a2cf61ba2c5d20b21a80d405b57933939751081cb289f07bd8ddf7cc3185'
    }
    foreach($k in $pins.Keys){$match=(Get-AuditSha (Join-Path $expanded $k)) -eq $pins[$k];Note "BUILD_LOG_PIN $k $match";if(!$match){throw "Pinned build mismatch $k"}}
    $info=Get-Content (Join-Path $expanded 'build-info.json') -Raw | ConvertFrom-Json
    Note "BUILD_INFO commit=$($info.commit) run=$($info.run) variant=$($info.variant) version=$($info.version)"
    if($info.commit -ne '1f11513743ea5a3dc3054ac33029c0ac6b880f20' -or [string]$info.run -ne '50626442038'){throw 'Wrong package metadata'}
    if(@($pe | Where-Object {$_.base_origin -ne 'identical-to-base' -and $_.path -notin @('PomogatorVpn.dll','Core.dll')}).Count -ne 0){throw 'Unexpected PE provenance difference'}
    # Compare every original shipped PE, not just candidate's present files.
    $missing=@(Get-ChildItem (Join-Path $root 'base-kit') -File -Recurse | Where-Object {$_.Extension -in @('.exe','.dll','.sys')} | Where-Object {
        $rel=[IO.Path]::GetRelativePath((Join-Path $root 'base-kit'),$_.FullName).Replace('\','/')
        $rel -notin $inventory.path
    })
    Note "BASE_EXECUTABLE_MISSING_COUNT $($missing.Count)"
    if($missing.Count){throw 'Base PE missing'}
    Get-Content (Join-Path $expanded 'XRAY-TUN-NOTICE.txt') | ForEach-Object {Note "XRAY_TUN_NOTICE $_"}
    # Independently retrieve official release only; never execute it.
    try{
        $official=Join-Path $root 'upstream.zip'
        Invoke-WebRequest -UseBasicParsing -Uri 'https://github.com/XTLS/Xray-core/releases/download/v26.11.9/Xray-windows-64.zip' -OutFile $official
        $expected='1262522266337b824f07beb8e1375786b437683b3890105469088f8e17e0a69d'
        $actual=Get-AuditSha $official
        Note "UPSTREAM_XRAY_ARCHIVE_SHA256 $actual"
        if($actual -ne $expected){throw 'Official upstream archive differs from historical pinned SHA-256'}
        $dir=Join-Path $root 'upstream-expanded'
        SafeExpand $official $dir
        foreach($name in @('xray.exe','wintun.dll','geoip.dat','geosite.dat')){
            $same=(Get-AuditSha (Join-Path $dir $name)) -eq (Get-AuditSha (Join-Path $expanded $name))
            Note "UPSTREAM_BYTE_MATCH $name $same"
            if(!$same){throw "Unexpected upstream difference: $name"}
        }
        Note 'UPSTREAM_BYTE_COMPARE PASS'
    }catch{Note "UPSTREAM_BYTE_COMPARE UNKNOWN_OR_FAIL $($_.Exception.Message)"}
    Note 'PROVENANCE_STATIC_COMPLETED (not a malware-clean verdict)'
}catch{
    Note "AUDIT_BLOCKER $($_.Exception.Message)"
}finally{
    Collect-Detections
    $null=Read-DefenderStatus 'final'
    Note 'NO CANDIDATE EXECUTION; NO SECURITY PREFERENCE CHANGES'
}

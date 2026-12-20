$ErrorActionPreference='Stop'
$PSNativeCommandUseErrorActionPreference=$false
$root=(Get-Location).Path
$work=Join-Path $env:RUNNER_TEMP "pmt-tap-$([guid]::NewGuid().ToString('N'))"
New-Item $work -ItemType Directory | Out-Null
$report=Join-Path $root 'TAP-REPORT.txt'
function Log([string]$s){Write-Host $s; Add-Content -LiteralPath $report -Value $s -Encoding utf8}
function Snapshot {
    $routes=@(Get-NetRoute -PolicyStore ActiveStore | ForEach-Object {"$($_.InterfaceIndex)|$($_.DestinationPrefix)|$($_.NextHop)|$($_.RouteMetric)"} | Sort-Object -Unique)
    $dns=@(Get-DnsClientServerAddress | ForEach-Object {"$($_.InterfaceIndex)|$($_.AddressFamily)|$($_.ServerAddresses -join ',')"} | Sort-Object)
    $pnp=@(Get-PnpDevice -Class Net | ForEach-Object InstanceId | Sort-Object)
    $ifs=@(Get-NetAdapter -IncludeHidden | ForEach-Object {"$($_.InterfaceGuid)|$($_.ifIndex)"}|Sort-Object)
    return [ordered]@{routes=$routes;dns=$dns;pnp=$pnp;interfaces=$ifs}
}
function Same($a,$b){return (($a -join "`n") -ceq ($b -join "`n"))}
function Signed($file,$publisher){
    $sig=Get-AuthenticodeSignature -LiteralPath $file
    Log "SIGNATURE $([IO.Path]::GetFileName($file)) $($sig.Status) $($sig.SignerCertificate.Subject) SHA256=$((Get-FileHash $file -Algorithm SHA256).Hash)"
    if($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch $publisher){throw "Unverified publisher: $file"}
}
function PkgList { @(Get-WindowsDriver -Online | Where-Object {$_.OriginalFileName -match '(^|[\\/])OemVista\.inf$|(^|[\\/])tap0901\.inf$'} | Select-Object -ExpandProperty Driver) }
$before=Snapshot
Log "WINDOWS $([Environment]::OSVersion.Version) $((Get-CimInstance Win32_OperatingSystem).Caption)"
$mp=Get-MpComputerStatus -ErrorAction Stop
Log "DEFENDER RealTime=$($mp.RealTimeProtectionEnabled) Antivirus=$($mp.AntivirusEnabled)"
if(!$mp.RealTimeProtectionEnabled -or !$mp.AntivirusEnabled){throw 'Protection not active on stand'}
$driverBefore=@(Get-WindowsDriver -Online | Select-Object -ExpandProperty Driver)
$guid=$null; $ownedId=$null; $ctl=$null; $created=$false; $stageInf=$null; $testOK=$false; $fail=$null
try {
    $msi=Join-Path $work 'OpenVPN-2.6.22-I001-amd64.msi'
    Invoke-WebRequest 'https://swupdate.openvpn.org/community/releases/OpenVPN-2.6.22-I001-amd64.msi' -OutFile $msi
    Signed $msi 'OpenVPN'
    $extract=Join-Path $work 'extracted';New-Item $extract -ItemType Directory | Out-Null
    # Administrative extraction only. No installation of OpenVPN service, UI or filters.
    $p=Start-Process msiexec.exe -ArgumentList @('/a',('"'+$msi+'"'),'/qn','ADDLOCAL=ALL',('TARGETDIR="'+$extract+'"')) -Wait -PassThru
    if($p.ExitCode -ne 0){throw "MSI extraction failed: $($p.ExitCode)"}
    $ctls=@(Get-ChildItem $extract -Filter tapctl.exe -Recurse -File)
    if($ctls.Count -ne 1){throw "No unique tapctl.exe ($($ctls.Count))"};$ctl=$ctls[0].FullName;Signed $ctl 'OpenVPN'
    $allInf=@(Get-ChildItem $extract -Filter '*.inf' -Recurse -File -Force)
    foreach($f in $allInf){Log "INF_INVENTORY $($f.Name) parent=$($f.Directory.Name) SHA256=$((Get-FileHash $f.FullName -Algorithm SHA256).Hash)"}
    $infs=@($allInf | Where-Object {(Get-Content $_.FullName -Raw) -match '(?im)^\s*%[^%]+%\s*=\s*[^,]+,\s*(?:root\\)?tap0901\s*(?:;.*)?$'})
    if($infs.Count -ne 1){throw "No unique signed TAP model INF ($($infs.Count)) out of $($allInf.Count)"}
    $inf=$infs[0].FullName
    $infText=Get-Content $inf -Raw
    $hwId=if($infText -match '(?im)^\s*%[^%]+%\s*=\s*[^,]+,\s*root\\tap0901\s*(?:;.*)?$'){'root\tap0901'}else{'tap0901'}
    Log "TAP_MODEL_ID $hwId"
    $cat=@(Get-ChildItem (Split-Path $inf) -Filter '*.cat' -File);if($cat.Count -ne 1){throw 'No unique CAT'};Signed $cat[0].FullName 'Microsoft Windows Hardware Compatibility Publisher'
    $sys=@(Get-ChildItem (Split-Path $inf) -Filter '*.sys' -File);if($sys.Count -ne 1){throw 'No unique SYS'};Log "DRIVER_SHA256 $((Get-FileHash $sys[0].FullName -Algorithm SHA256).Hash)"
    # The catalog is verified by normal PnP installation, never bypass signing.
    if(@(Get-NetAdapter -IncludeHidden | Where-Object {$_.InterfaceDescription -match '(?i)TAP-Windows'}).Count -gt 0){throw 'Preexisting TAP adapter: stand fixture refuses to proceed'}
    $stageInf=$inf
    & pnputil.exe /add-driver $inf | Out-Host
    if($LASTEXITCODE -ne 0){throw "PnP staging failed: $LASTEXITCODE"}
    $name='PmtTap-'+[guid]::NewGuid().ToString('N').Substring(0,12)
    $out=(& $ctl create --hwid $hwId --name $name | Out-String).Trim()
    if($LASTEXITCODE -ne 0){throw "tapctl create: $LASTEXITCODE"}
    $created=$true
    $ids=@([regex]::Matches($out,'\{[0-9a-fA-F-]{36}\}') | ForEach-Object Value | Select-Object -Unique);if($ids.Count -ne 1){throw 'Creation did not return unique GUID'};$guid=$ids[0]
    $a=$null;for($i=0;$i -lt 30;$i++){ $a=@(Get-NetAdapter -IncludeHidden | Where-Object {($_.InterfaceGuid -as [guid]) -eq ($guid -as [guid]) -and $_.Name -eq $name});if($a.Count -eq 1){break};Start-Sleep -Seconds 1}
    if($a.Count -ne 1){throw 'Created adapter not found'}
    $idx=$a[0].ifIndex
    $w=@(Get-CimInstance Win32_NetworkAdapter | Where-Object {($_.GUID -as [guid]) -eq ($guid -as [guid])});if($w.Count -ne 1){throw 'Missing PnP identity'}
    $hw=@((Get-PnpDeviceProperty -InstanceId $w[0].PNPDeviceID -KeyName DEVPKEY_Device_HardwareIds).Data)
    if($hw -notcontains $hwId -or $before.pnp -contains $w[0].PNPDeviceID){throw 'Device ownership not verified'}
    $ownedId=$w[0].PNPDeviceID
    Log "TAP_OWNERSHIP_CONFIRMED GUID=$guid IF=$idx PNP=$ownedId DRIVER=$($a[0].DriverVersion)"
    # Only the test route, and no existing route to the test prefix.
    if(@(Get-NetRoute -DestinationPrefix '198.51.100.10/32' -ErrorAction SilentlyContinue|Where-Object InterfaceIndex -ne $idx).Count -gt 0){throw 'Test destination already has an explicit route'}
    if(@(Get-NetIPAddress -IPAddress '198.18.240.1' -ErrorAction SilentlyContinue|Where-Object InterfaceIndex -ne $idx).Count -gt 0){throw 'Test address already in use'}
    $env:PMT_TAP_GUID=$guid;$env:PMT_TAP_INDEX="$idx";$env:PMT_TAP_NAME=$name
    Push-Location (Join-Path $root 'native-build/xray-tun')
    try { & (Join-Path $root 'tap-control.test.exe') -test.run '^TestPmtTapStandaloneHTTPS$' -test.count=1 -test.v -test.timeout=50s 2>&1 | Tee-Object -FilePath (Join-Path $root 'TAP-GO.txt');$testOK=$LASTEXITCODE -eq 0 } finally {Pop-Location}
    if(!$testOK){throw 'Single TAP HTTPS control failed'}
} catch {$fail=$_.Exception.Message;Log "CONTROL_ERROR $fail"}
finally {
    if($ownedId -and $guid -and $ctl){
        $now=@(Get-CimInstance Win32_NetworkAdapter | Where-Object {($_.GUID -as [guid]) -eq ($guid -as [guid]) -and $_.PNPDeviceID -eq $ownedId});
        if($now.Count -eq 1){& $ctl delete $guid | Out-Host;Log "TAP_DELETE_EXIT=$LASTEXITCODE"}
        else{Log 'TAP_DELETE_SKIPPED ownership no longer verifiable'}
    }elseif($created){Log 'TAP_DELETE_SKIPPED created device ownership unverified'}
    for($i=0;$i -lt 20;$i++){
        $after=Snapshot
        if((Same $before.routes $after.routes) -and (Same $before.dns $after.dns) -and (Same $before.pnp $after.pnp) -and (Same $before.interfaces $after.interfaces)){break};Start-Sleep -Seconds 1
    }
    $r=Same $before.routes $after.routes;$d=Same $before.dns $after.dns;$p=Same $before.pnp $after.pnp;$n=Same $before.interfaces $after.interfaces
    Log "RESTORE_ROUTES=$r DNS=$d PNP=$p INTERFACES=$n"
    # Remove only a newly staged driver matching this INF; never /force or /uninstall.
    if($stageInf -and $p){
        $hash=(Get-FileHash $stageInf -Algorithm SHA256).Hash
        $driverNew=@(Get-WindowsDriver -Online | Where-Object {$driverBefore -notcontains $_.Driver -and $_.OriginalFileName -and (Test-Path $_.OriginalFileName) -and (Get-FileHash $_.OriginalFileName -Algorithm SHA256).Hash -eq $hash})
        if($driverNew.Count -eq 1){& pnputil.exe /delete-driver $driverNew[0].Driver | Out-Host;Log "OWN_DRIVER_UNSTAGE_EXIT=$LASTEXITCODE"}else{Log "DRIVER_UNSTAGE_MATCHES=$($driverNew.Count)"}
    }
    $driverRestored=Same ($driverBefore|Sort-Object) (@(Get-WindowsDriver -Online|Select-Object -ExpandProperty Driver)|Sort-Object)
    Log "DRIVER_STORE_RESTORED=$driverRestored"
    $ordinary=$false;try{$web=Invoke-WebRequest 'https://example.com/' -TimeoutSec 15;$ordinary=$web.StatusCode -eq 200 -and $web.Content.Length -gt 0}catch{}
    Log "ORDINARY_HTTPS=$ordinary"
    $mp2=Get-MpComputerStatus;Log "DEFENDER_AFTER RealTime=$($mp2.RealTimeProtectionEnabled) Antivirus=$($mp2.AntivirusEnabled)"
    $accepted=$testOK -and !$fail -and $r -and $d -and $p -and $n -and $driverRestored -and $ordinary -and $mp2.RealTimeProtectionEnabled -and $mp2.AntivirusEnabled
    Log "TAP_STAND_ACCEPTED=$accepted"
    if(!$accepted){throw 'Stand control not accepted'}
}

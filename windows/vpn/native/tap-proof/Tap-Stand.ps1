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
$guid=$null; $ownedId=$null; $ctl=$null; $created=$false; $stageInf=$null; $ownDriverName=$null; $installAttempted=$false; $product=$null; $testOK=$false; $fail=$null
try {
    if($env:GITHUB_ACTIONS -ne 'true' -or !$env:RUNNER_TEMP){throw 'Only disposable hosted stand allowed'}
    $old=@(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue | Where-Object DisplayName -match '^OpenVPN')
    if($old.Count -or @(Get-Service -Name 'OpenVPN*' -ErrorAction SilentlyContinue).Count -or @(Get-NetAdapter -IncludeHidden | Where-Object {$_.InterfaceDescription -match '(?i)TAP-Windows|OpenVPN'}).Count){throw 'Existing OpenVPN/TAP installation; stand refuses to proceed'}
    $msi=Join-Path $work 'OpenVPN-2.7.10-I001-amd64.msi'
    Invoke-WebRequest 'https://swupdate.openvpn.org/community/releases/OpenVPN-2.7.10-I001-amd64.msi' -OutFile $msi
    Signed $msi 'OpenVPN'
    if((Get-FileHash $msi -Algorithm SHA256).Hash -ne '77B20C83628280422CA04D8979FF61E5871592283231B258EEC63AFD1E8F3BC3'){throw 'Official MSI hash differs from previously verified file'}
    # Standard MSI: TAP and its installed tapctl dependency; no service, GUI or DCO. OpenVPN core is not run.
    $installAttempted=$true
    $p=Start-Process msiexec.exe -ArgumentList @('/i',('"'+$msi+'"'),'/qn','/norestart','ADDLOCAL=OpenVPN,Drivers,Drivers.TAPWindows6',('INSTALLDIR="'+(Join-Path $env:ProgramFiles 'OpenVPN')+'"'),('/L*v "'+(Join-Path $root 'TAP-MSI-INSTALL.log')+'"')) -Wait -PassThru
    Log "MSI_INSTALL_EXIT=$($p.ExitCode)"
    if($p.ExitCode -ne 0){throw "MSI install did not complete without reboot: $($p.ExitCode)"}
    $installed=@(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue | Where-Object DisplayName -match '^OpenVPN')
    if($installed.Count -ne 1 -or $installed[0].PSChildName -notmatch '^\{[0-9a-fA-F-]{36}\}$'){throw 'Unique installed MSI product identity not proven'}
    $product=$installed[0].PSChildName
    Log "MSI_PRODUCT=$product"
    # The OpenVPN feature supplies tapctl and may create its interactive service.
    # No such service existed before this MSI; stop only newly installed OpenVPN
    # services by their exact service names. Security services are never touched.
    foreach($service in @(Get-CimInstance Win32_Service | Where-Object {$_.Name -like 'OpenVPN*' -and $_.State -eq 'Running'})){
        if($service.PathName -notmatch '(?i)^"?C:\\Program Files\\OpenVPN\\bin\\openvpnserv(?:2)?\.exe(?:[" ]|$)'){throw "Unexpected service image $($service.Name)"}
        Stop-Service -Name $service.Name -ErrorAction Stop
        Log "OWN_OPENVPN_SERVICE_STOPPED=$($service.Name)"
    }
    if(@(Get-Service -Name 'OpenVPN*' -ErrorAction SilentlyContinue | Where-Object Status -eq Running).Count){throw 'OpenVPN service still active'}
    $ctls=@(Get-ChildItem (Join-Path $env:ProgramFiles 'OpenVPN') -Filter tapctl.exe -Recurse -File)
    if($ctls.Count -ne 1){throw "No unique installed tapctl.exe ($($ctls.Count))"};$ctl=$ctls[0].FullName;Signed $ctl 'OpenVPN'
    $driverNew=@(Get-WindowsDriver -Online | Where-Object {$driverBefore -notcontains $_.Driver -and $_.OriginalFileName -and (Test-Path $_.OriginalFileName) -and (Get-Content $_.OriginalFileName -Raw) -match '(?im)^\s*%[^%]+%\s*=\s*[^,]+,\s*(?:root\\)?tap0901\s*(?:;.*)?$'})
    if($driverNew.Count -ne 1){throw "No unique installed TAP driver ($($driverNew.Count))"}
    $stageInf=$driverNew[0].OriginalFileName;$ownDriverName=$driverNew[0].Driver
    $infText=Get-Content $stageInf -Raw
    $hwId=if($infText -match '(?im)^\s*%[^%]+%\s*=\s*[^,]+,\s*root\\tap0901\s*(?:;.*)?$'){'root\tap0901'}else{'tap0901'}
    Log "TAP_MODEL_ID $hwId OEM=$ownDriverName"
    $cat=@(Get-ChildItem (Split-Path $stageInf) -Filter '*.cat' -File)
    if($cat.Count -ne 1){throw 'No unique CAT'};Signed $cat[0].FullName 'Microsoft Windows Hardware Compatibility Publisher'
    $sys=@(Get-ChildItem (Split-Path $stageInf) -Filter '*.sys' -File)
    if($sys.Count -ne 1){throw 'No unique SYS'};Log "DRIVER_SHA256 $((Get-FileHash $sys[0].FullName -Algorithm SHA256).Hash)"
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
    $signed=@(Get-CimInstance Win32_PnPSignedDriver | Where-Object DeviceID -eq $ownedId)
    if($signed.Count -ne 1 -or !$signed[0].IsSigned -or $signed[0].InfName -ne $ownDriverName){throw 'Installed adapter driver signature/identity not proven'}
    Log "ACTIVE_DRIVER_SIGNED=$($signed[0].IsSigned) SIGNER=$($signed[0].Signer) INF=$($signed[0].InfName)"
    Log "TAP_OWNERSHIP_CONFIRMED GUID=$guid IF=$idx PNP=$ownedId DRIVER=$($a[0].DriverVersion)"
    # Only the test route, and no existing route to the test prefix.
    if(@(Get-NetRoute -DestinationPrefix '198.51.100.10/32' -ErrorAction SilentlyContinue|Where-Object InterfaceIndex -ne $idx).Count -gt 0){throw 'Test destination already has an explicit route'}
    if(@(Get-NetIPAddress -IPAddress '198.18.240.1' -ErrorAction SilentlyContinue|Where-Object InterfaceIndex -ne $idx).Count -gt 0){throw 'Test address already in use'}
    $env:PMT_TAP_GUID=$guid;$env:PMT_TAP_INDEX="$idx";$env:PMT_TAP_NAME=$name
    Push-Location (Join-Path $root 'native-build/xray-tun')
    try { & (Join-Path $root 'tap-control.test.exe') '-test.run=^TestPmtTapStandaloneHTTPS 2>&1 | Tee-Object -FilePath (Join-Path $root 'TAP-GO.txt');$testOK=$LASTEXITCODE -eq 0 } finally {Pop-Location}
    if(!$testOK){throw 'Single TAP HTTPS control failed'}
} catch {$fail=$_.Exception.Message;Log "CONTROL_ERROR $fail"}
finally {
    if($ownedId -and $guid -and $ctl){
        $now=@(Get-CimInstance Win32_NetworkAdapter | Where-Object {($_.GUID -as [guid]) -eq ($guid -as [guid]) -and $_.PNPDeviceID -eq $ownedId});
        if($now.Count -eq 1){& $ctl delete $guid | Out-Host;Log "TAP_DELETE_EXIT=$LASTEXITCODE"}
        else{Log 'TAP_DELETE_SKIPPED ownership no longer verifiable'}
    }elseif($created){Log 'TAP_DELETE_SKIPPED created device ownership unverified'}
    if($installAttempted){
        # Installer transaction belongs only to this run (pre-existing products were refused).
        $uninstall=if($product){$product}else{'"'+$msi+'"'}
        $p=Start-Process msiexec.exe -ArgumentList @('/x',$uninstall,'/qn','/norestart',('/L*v "'+(Join-Path $root 'TAP-MSI-UNINSTALL.log')+'"')) -Wait -PassThru
        Log "MSI_UNINSTALL_EXIT=$($p.ExitCode)"
        if($p.ExitCode -notin @(0,1605)){if(!$fail){$fail="MSI uninstall failed: $($p.ExitCode)"}}
    }
    for($i=0;$i -lt 20;$i++){
        $after=Snapshot
        if((Same $before.routes $after.routes) -and (Same $before.dns $after.dns) -and (Same $before.pnp $after.pnp) -and (Same $before.interfaces $after.interfaces)){break};Start-Sleep -Seconds 1
    }
    $r=Same $before.routes $after.routes;$d=Same $before.dns $after.dns;$p=Same $before.pnp $after.pnp;$n=Same $before.interfaces $after.interfaces
    Log "RESTORE_ROUTES=$r DNS=$d PNP=$p INTERFACES=$n"
    # If the MSI retained its own package, remove only that exact newly installed OEM package without force.
    if($ownDriverName -and $p -and $driverBefore -notcontains $ownDriverName){
        $remain=@(Get-WindowsDriver -Online | Where-Object Driver -eq $ownDriverName)
        if($remain.Count -eq 1 -and $remain[0].OriginalFileName -eq $stageInf){& pnputil.exe /delete-driver $ownDriverName | Out-Host;Log "OWN_DRIVER_UNSTAGE_EXIT=$LASTEXITCODE"}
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
 '-test.count=1' '-test.v' '-test.timeout=50s' 2>&1 | Tee-Object -FilePath (Join-Path $root 'TAP-GO.txt');$testOK=$LASTEXITCODE -eq 0 } finally {Pop-Location}
    if(!$testOK){throw 'Single TAP HTTPS control failed'}
} catch {$fail=$_.Exception.Message;Log "CONTROL_ERROR $fail"}
finally {
    if($ownedId -and $guid -and $ctl){
        $now=@(Get-CimInstance Win32_NetworkAdapter | Where-Object {($_.GUID -as [guid]) -eq ($guid -as [guid]) -and $_.PNPDeviceID -eq $ownedId});
        if($now.Count -eq 1){& $ctl delete $guid | Out-Host;Log "TAP_DELETE_EXIT=$LASTEXITCODE"}
        else{Log 'TAP_DELETE_SKIPPED ownership no longer verifiable'}
    }elseif($created){Log 'TAP_DELETE_SKIPPED created device ownership unverified'}
    if($installAttempted){
        # Installer transaction belongs only to this run (pre-existing products were refused).
        $uninstall=if($product){$product}else{'"'+$msi+'"'}
        $p=Start-Process msiexec.exe -ArgumentList @('/x',$uninstall,'/qn','/norestart',('/L*v "'+(Join-Path $root 'TAP-MSI-UNINSTALL.log')+'"')) -Wait -PassThru
        Log "MSI_UNINSTALL_EXIT=$($p.ExitCode)"
        if($p.ExitCode -notin @(0,1605)){if(!$fail){$fail="MSI uninstall failed: $($p.ExitCode)"}}
    }
    for($i=0;$i -lt 20;$i++){
        $after=Snapshot
        if((Same $before.routes $after.routes) -and (Same $before.dns $after.dns) -and (Same $before.pnp $after.pnp) -and (Same $before.interfaces $after.interfaces)){break};Start-Sleep -Seconds 1
    }
    $r=Same $before.routes $after.routes;$d=Same $before.dns $after.dns;$p=Same $before.pnp $after.pnp;$n=Same $before.interfaces $after.interfaces
    Log "RESTORE_ROUTES=$r DNS=$d PNP=$p INTERFACES=$n"
    # If the MSI retained its own package, remove only that exact newly installed OEM package without force.
    if($ownDriverName -and $p -and $driverBefore -notcontains $ownDriverName){
        $remain=@(Get-WindowsDriver -Online | Where-Object Driver -eq $ownDriverName)
        if($remain.Count -eq 1 -and $remain[0].OriginalFileName -eq $stageInf){& pnputil.exe /delete-driver $ownDriverName | Out-Host;Log "OWN_DRIVER_UNSTAGE_EXIT=$LASTEXITCODE"}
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

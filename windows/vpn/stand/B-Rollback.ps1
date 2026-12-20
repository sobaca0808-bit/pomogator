param(
    [Parameter(Mandatory=$true)][ValidateSet('normal','fault')][string]$Scenario
)
$ErrorActionPreference='Stop'
$root=(Get-Location).Path
$out=Join-Path $root 'ab-results'
New-Item $out -ItemType Directory -Force | Out-Null
$protocol=Join-Path $out 'NETWORK-ROLLBACK.txt'
$salt=[guid]::NewGuid().ToString('N')
function Write-PmtNote([string]$line) {
    $line | Add-Content -LiteralPath $protocol -Encoding utf8
    Write-Host $line
}
function Get-PmtToken([string]$row) {
    [Convert]::ToHexString([System.Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes("$salt|$row")))
}
# No raw addresses, PnP IDs, DNS values, or keys are saved. The same salt and normalized
# fields are used for each before/during/after snapshot in this one scenario.
function Get-PmtNetworkSnapshot {
    $routes=@(Get-NetRoute -PolicyStore ActiveStore -ErrorAction Stop | ForEach-Object {
        "$($_.InterfaceIndex)|$(Get-PmtToken "$($_.AddressFamily)|$($_.InterfaceIndex)|$($_.DestinationPrefix)|$($_.NextHop)|$($_.RouteMetric)|$($_.Protocol)")"
    } | Sort-Object -CaseSensitive)
    $dns=@(Get-DnsClientServerAddress -ErrorAction Stop | ForEach-Object {
        "$($_.InterfaceIndex)|$($_.AddressFamily)|$(@($_.ServerAddresses | Where-Object {$_ -ne $null -and $_ -ne ''}).Count)|$(Get-PmtToken "$($_.InterfaceIndex)|$($_.AddressFamily)|$($_.ServerAddresses -join ',')")"
    } | Sort-Object -CaseSensitive)
    $interfaces=@(Get-NetIPInterface -PolicyStore ActiveStore -ErrorAction Stop | ForEach-Object {
        "$($_.InterfaceIndex)|$(Get-PmtToken "$($_.AddressFamily)|$($_.InterfaceIndex)|$($_.InterfaceMetric)|$($_.AutomaticMetric)|$($_.NlMtu)|$($_.Forwarding)")"
    } | Sort-Object -CaseSensitive)
    $adapters=@(Get-NetAdapter -IncludeHidden -ErrorAction Stop | Where-Object {
        $_.InterfaceDescription -match 'Wintun|Pomogator' -or $_.Name -match '^(PmtVpn-|PomogatorVpn)'
    } | ForEach-Object {
        "$($_.InterfaceIndex)|$(Get-PmtToken "$($_.InterfaceGuid)|$($_.Name)|$($_.Status)")"
    } | Sort-Object -CaseSensitive)
    $pnp=@(Get-PnpDevice -Class Net -ErrorAction Stop | Where-Object {
        $_.FriendlyName -match 'Wintun|Pomogator|PmtVpn' -or $_.InstanceId -match '^(SWD|ROOT)\\WINTUN\\'
    } | ForEach-Object {
        Get-PmtToken "$($_.InstanceId)|$($_.Status)|$($_.Present)"
    } | Sort-Object -CaseSensitive)
    @{routes=$routes;dns=$dns;interfaces=$interfaces;adapters=$adapters;pnp=$pnp}
}
function Save-PmtNetworkSnapshot([string]$name,$snapshot) {
    @{scenario=$Scenario;stage=$name;utc=[DateTime]::UtcNow.ToString('o');rows=$snapshot} |
        ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $out "$name.json") -Encoding utf8
}
# No 'Diff' invocation: PowerShell aliases shadowed the previous function.
# Compare the entire multiset (including duplicates), not just count/common rows.
function Compare-PmtSnapshotRows([string]$Name,[string[]]$Before,[string[]]$After,[switch]$Quiet) {
    $counts=[System.Collections.Generic.Dictionary[string,int]]::new([StringComparer]::Ordinal)
    foreach($row in @($Before)){if($counts.ContainsKey($row)){$counts[$row]++}else{$counts[$row]=1}}
    foreach($row in @($After)){if($counts.ContainsKey($row)){$counts[$row]--}else{$counts[$row]=-1}}
    $removed=0; $added=0
    foreach($delta in $counts.Values){if($delta -gt 0){$removed+=$delta}elseif($delta -lt 0){$added-=$delta}}
    $same=$removed -eq 0 -and $added -eq 0
    if(!$Quiet){Write-PmtNote "$Name MATCH=$same BEFORE=$(@($Before).Count) AFTER=$(@($After).Count) REMOVED=$removed ADDED=$added"}
    return $same
}
if(!(Compare-PmtSnapshotRows -Name self -Before @() -After @() -Quiet) -or
   !(Compare-PmtSnapshotRows -Name self -Before @('a','b','a') -After @('b','a','a') -Quiet) -or
   (Compare-PmtSnapshotRows -Name self -Before @('a','a','b') -After @('a','b','b') -Quiet) -or
   (Compare-PmtSnapshotRows -Name self -Before @('a') -After @('A') -Quiet) -or
   (Compare-PmtSnapshotRows -Name self -Before @() -After @('a') -Quiet)){
    throw 'Snapshot comparison self-tests failed; B not launched'
}
Write-PmtNote 'COMPARATOR_SELF_TESTS=PASS empty, reorder, duplicates, changed row, case-sensitive'
$os=Get-CimInstance Win32_OperatingSystem
Write-PmtNote "WINDOWS $($os.Caption) $($os.Version) $($os.BuildNumber); scenario=$Scenario"
$before=Get-PmtNetworkSnapshot
Save-PmtNetworkSnapshot 'before' $before
if($before.adapters.Count -ne 0 -or $before.pnp.Count -ne 0){throw 'Isolated runner has existing Wintun/Pomogator; B not launched'}
$env:PMT_AB_ROLLBACK_MODE=$Scenario
$env:PMT_AB_ROLLBACK_GATE=$out
$p=$null
$active=$null
$index=0
$gateProved=$false
try {
    Write-PmtNote 'B launch count 1; A_NOT_RUN'
    $p=Start-Process -FilePath "$root/ui-kit/PomogatorVpn.exe" -ArgumentList @('--ab-ui',('"{0}"' -f $out)) -WorkingDirectory "$root/ui-kit" -PassThru
    $limit=[DateTime]::UtcNow.AddSeconds(115)
    $ready=Join-Path $out 'READY.txt'
    while(!$p.HasExited -and !(Test-Path -LiteralPath $ready) -and [DateTime]::UtcNow -lt $limit){Start-Sleep -Milliseconds 100}
    if(Test-Path -LiteralPath $ready){
        try {
            $marker=Get-Content -LiteralPath $ready -Raw
            if($marker -notmatch '^(\d+)\|(\d+)$'){throw 'Invalid checkpoint'}
            $index=[int]$Matches[1];$childPid=[int]$Matches[2]
            if($index -le 0 -or $childPid -le 0){throw 'Invalid owned interface or process'}
            $active=Get-PmtNetworkSnapshot
            Save-PmtNetworkSnapshot 'during' $active
            $prefix="$index|"
            $routesBefore=@($before.routes | Where-Object {$_.StartsWith($prefix)}).Count
            $routesDuring=@($active.routes | Where-Object {$_.StartsWith($prefix)}).Count
            $dnsDuring=@($active.dns | Where-Object {$_.StartsWith($prefix) -and $_.Split('|')[2] -ne '0'}).Count
            $ownAdapter=@($active.adapters | Where-Object {$_.StartsWith($prefix)}).Count
            $gateProved=$routesBefore -eq 0 -and $routesDuring -gt 0 -and $dnsDuring -gt 0 -and $ownAdapter -eq 1
            Write-PmtNote "GATE IF=$index XRAY_PID=$childPid OWN_ROUTES_BEFORE=$routesBefore OWN_ROUTES_DURING=$routesDuring DNS_NONEMPTY_DURING=$dnsDuring WINTUN_ACTIVE=$ownAdapter PROVED=$gateProved"
            if($gateProved){'release' | Set-Content -LiteralPath (Join-Path $out 'RELEASE.txt') -Encoding utf8}
        } catch {Write-PmtNote "GATE_SNAPSHOT=UNKNOWN $($_.Exception.GetType().Name)"}
    } else {Write-PmtNote 'GATE=UNKNOWN no ready checkpoint'}
    if(!$p.WaitForExit(170000)){throw 'UI fixture exceeded deadline; no second B; network state not confirmed'}
    Write-PmtNote "UI_EXIT=$($p.ExitCode)"
    $after=Get-PmtNetworkSnapshot
    Save-PmtNetworkSnapshot 'after' $after
    $r=Compare-PmtSnapshotRows -Name ROUTES -Before $before.routes -After $after.routes
    $d=Compare-PmtSnapshotRows -Name DNS -Before $before.dns -After $after.dns
    $m=Compare-PmtSnapshotRows -Name INTERFACE_SETTINGS -Before $before.interfaces -After $after.interfaces
    $a=Compare-PmtSnapshotRows -Name WINTUN_ADAPTERS -Before $before.adapters -After $after.adapters
    $n=Compare-PmtSnapshotRows -Name WINTUN_PNP -Before $before.pnp -After $after.pnp
    $ownRemaining=if($index -gt 0){@($after.routes | Where-Object {$_.StartsWith("$index|")}).Count}else{-1}
    Write-PmtNote "OWN_TEMP_ROUTES_AFTER=$ownRemaining"
    $body=if(Test-Path "$out/B.txt"){Get-Content "$out/B.txt" -Raw}else{''}
    $appRestore=$body -match 'AB_RESTORE True' -and $body -match 'AB_AUTO_WINTUN_REMOVED True' -and $body -match 'AB_AUTO_RECOVERY_RECORD_ABSENT True'
    $ordinary=$body -match 'AB_ORDINARY_HTTPS True'
    Write-PmtNote "APP_RESTORE=$appRestore ORDINARY_HTTPS=$ordinary"
    $scenarioProved=if($Scenario -eq 'fault'){
        $body -match 'AB_CONTROLLED_FAULT expected=True confirmed=True' -and $body -match 'helper=stand-fault-confirmed' -and
            $body -match 'STAND_CONTROLLED_XRAY_EXIT_AFTER_WINTUN' -and $body -notmatch 'AB_UI Connected'
    }else{
        $body -match 'AB_UI Connected proof=True' -and $body -match 'AB_CONTROLLED_FAULT expected=False confirmed=False'
    }
    $pass=$gateProved -and $scenarioProved -and $appRestore -and $ordinary -and $r -and $d -and $m -and $a -and $n -and $ownRemaining -eq 0 -and $p.ExitCode -eq 0
    Write-PmtNote "SCENARIO_PROVED=$scenarioProved INDEPENDENT_RESTORE=$($r -and $d -and $m -and $a -and $n -and $ownRemaining -eq 0) ACCEPTED=$pass"
    Get-ChildItem $out -Filter '*.txt' | Where-Object {$_.Name -in @('B.txt','AB-summary.txt','NETWORK-ROLLBACK.txt')} | ForEach-Object {Write-Host "== $($_.Name) ==";Get-Content -LiteralPath $_.FullName}
    if(!$pass){throw 'Rollback or required proof not confirmed; no package'}
}
finally {
    Remove-Item Env:\PMT_AB_ROLLBACK_MODE,Env:\PMT_AB_ROLLBACK_GATE -ErrorAction SilentlyContinue
}

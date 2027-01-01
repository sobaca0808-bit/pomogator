$ErrorActionPreference='Stop'
$root=(Get-Location).Path
$out=Join-Path $root 'wfp007-results'
New-Item $out -ItemType Directory -Force | Out-Null
$protocol=Join-Path $out 'PROTOCOL.txt'
$Scenario='exact-stage-no-policy-change'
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
        $_.InterfaceDescription -match 'Wintun|Pomogator|TAP-Windows' -or $_.Name -match '^(PmtVpn-|PomogatorVpn)'
    } | ForEach-Object {
        "$($_.InterfaceIndex)|$(Get-PmtToken "$($_.InterfaceGuid)|$($_.Name)|$($_.Status)")"
    } | Sort-Object -CaseSensitive)
    $pnp=@(Get-PnpDevice -Class Net -ErrorAction Stop | Where-Object {
        $_.FriendlyName -match 'Wintun|Pomogator|PmtVpn|TAP-Windows' -or $_.InstanceId -match '^(SWD|ROOT)\\WINTUN\\'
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

if($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted'){throw 'Not disposable hosted runner'}
$ErrorActionPreference='Stop'
$env:PMT_WFP006_STAND='1'
$rule=$null;$p=$null;$g=$null;$index=0;$start=[DateTimeOffset]::UtcNow
$knownPorts=[System.Collections.Generic.HashSet[int]]::new()
$filterMap=@{}
function Gate([string]$name,[int]$seconds){
    $until=[DateTimeOffset]::UtcNow.AddSeconds($seconds)
    $f=Join-Path $out "$name.txt"
    while(!$p.HasExited -and !(Test-Path -LiteralPath $f) -and [DateTimeOffset]::UtcNow -lt $until){Start-Sleep -Milliseconds 50}
    return (Test-Path -LiteralPath $f)
}
function Release([string]$name){'release' | Set-Content -LiteralPath (Join-Path $out "$name-RELEASE.txt")}
function WfpSnapshot([string]$stage,[int]$ifIndex){
    & "$root/wfp004-reader.exe" if $ifIndex | ForEach-Object {
        Write-PmtNote "$_ stage=$stage"
        if($_ -match '^WFP004_NATIVE_FILTER id=(\d+) name=(.*?) layer=(\{[^}]+\})'){$filterMap[$Matches[1]]="$($Matches[2])|$($Matches[3])"}
    }
    if($LASTEXITCODE -ne 0){throw 'Native filter read failed'}
}
function Collect-PmtAttempt {
    $body=Get-Content -LiteralPath (Join-Path $out 'RESULT.txt') -Raw
    $first=[regex]::Match($body,'ACTIVE_ATTEMPT_BEGIN ft=(\d+) pid=(\d+)')
    $last=[regex]::Match($body,'ACTIVE_ATTEMPT_END ft=(\d+)')
    if(!$first.Success -or !$last.Success -or [int]$first.Groups[2].Value -ne [int]$g.pid){
        Write-PmtNote 'ATTEMPT_IDENTITY_UNKNOWN';return
    }
    $begin=[long]$first.Groups[1].Value;$end=[long]$last.Groups[1].Value
    $fresh=@([regex]::Matches($body,'ACTIVE_TCP_ROW ft=(\d+) pid=(\d+) port=(\d+) state=(\d+) source=A1 peer=A2:443 baseline_port=False') |
        Where-Object {[long]$_.Groups[1].Value -ge $begin -and [long]$_.Groups[1].Value -le $end -and [int]$_.Groups[2].Value -eq [int]$g.pid} |
        ForEach-Object {[int]$_.Groups[3].Value} | Sort-Object -Unique)
    Write-PmtNote "ATTEMPT_WINDOW ft_begin=$begin ft_end=$end fresh_outer_ports=$($fresh -join ',') unique=$($fresh.Count -eq 1)"
    # Permit the already existing WFP buffer to settle; do not enable auditing or modify rules.
    Start-Sleep -Milliseconds 500
    $events=@(& "$root/wfp004-reader.exe" events $g.source $g.peer $child.Path $begin $end)
    $nativeExit=$LASTEXITCODE
    $events | ForEach-Object {Write-PmtNote "$_"}
    $joined=0
    foreach($row in $events){
        if($row -notmatch '^WFP007_EVENT ft=(\d+) app_match=True source=A1 peer=A2:443 port=(\d+) .* classify_drop=True filter=(\d+) layer_id=(\d+) direction=(\d+) reauth_reason=(\d+) reauth_flag=(True|False)'){continue}
        $ft=[long]$Matches[1];$port=[int]$Matches[2];$filter=$Matches[3];$layer=$Matches[4];$direction=$Matches[5];$reauth=$Matches[6];$flag=$Matches[7]
        $lookup=@($events|Where-Object {$_ -match "^WFP004_NATIVE_FILTER id=$filter name="})
        $exact=$fresh.Count -eq 1 -and $fresh[0] -eq $port -and $ft -ge $begin -and $ft -le $end -and $nativeExit -eq 0
        if($exact){$joined++}
        Write-PmtNote "WFP007_JOIN exact_observed_tuple=$exact filter=$filter lookup_count=$($lookup.Count) layer=$layer direction=$direction reauth_reason=$reauth reauth_flag=$flag port=$port"
    }
    Write-PmtNote "WFP007_RESULT native_exit=$nativeExit exact_drop_matches=$joined LOSS=UNKNOWN (bounded history and TCP sampling; no event is not proof)"
}
$before=Get-PmtNetworkSnapshot
Save-PmtNetworkSnapshot 'before' $before
$readyOK=$false;$restored=$false;$exitCode=-1
try{
    $p=Start-Process "$root/ui-kit/PomogatorVpn.exe" -ArgumentList @('--wfp006-stand',('"{0}"' -f $out)) -WorkingDirectory "$root/ui-kit" -PassThru
    if(Gate 'READY' 90){
        try {
            $g=Get-Content (Join-Path $out 'PRIVATE.json') -Raw | ConvertFrom-Json
            if($g.host -ne 'httpbin.org' -or $g.peer -notmatch '^\d{1,3}(\.\d{1,3}){3}$' -or $g.port -ne 443 -or $g.pid -le 0 -or $g.tap -eq $g.uplink){throw 'Invalid stand gate'}
            $index=[int]$g.tap
            $child=Get-Process -Id $g.pid -ErrorAction Stop
            if($child.Path -ine (Resolve-Path "$root/ui-kit/xray-tun.exe").Path){throw 'Image mismatch'}
            $sourceRows=@(Get-NetIPAddress -AddressFamily IPv4 -IPAddress $g.source -ErrorAction Stop)
            $adapter=Get-NetAdapter -Name $g.alias -IncludeHidden -ErrorAction Stop
            if($sourceRows.Count -ne 1 -or $sourceRows[0].InterfaceIndex -ne $g.uplink -or $adapter.InterfaceIndex -ne $g.tap -or $adapter.Status -ne 'Up'){throw 'Source or TAP mapping mismatch'}
            $during=Get-PmtNetworkSnapshot
            Save-PmtNetworkSnapshot 'during' $during
            WfpSnapshot 'active' $index
            $permit=@($filterMap.Values|Where-Object {$_ -like 'Xray TUN: permit verified peer|*'}).Count -gt 0
            $deny=@($filterMap.Values|Where-Object {$_ -like 'Xray TUN: peer default deny|*'}).Count -gt 0
            $readyOK=$permit -and $deny -and @($during.routes | Where-Object {$_.StartsWith("$index|")}).Count -gt 0
            Write-PmtNote "GATE source=A1 matches_uplink=True tap_if=$index uplink_if=$($g.uplink) peer_permit=$permit peer_deny=$deny ready=$readyOK physical_packet_interface=UNKNOWN"
        }finally{if($readyOK){Release 'READY'}}
        if($readyOK -and (Gate 'SECOND' 35)){
            try{Collect-PmtAttempt}finally{Release 'SECOND'}
        }else{Write-PmtNote 'RESULT_GATE_UNKNOWN'}
    }else{Write-PmtNote 'READY_GATE_UNKNOWN'}
    if(!$p.WaitForExit(170000)){throw 'Owned stand did not exit; no second run; VM cleanup unconfirmed'}
    $exitCode=$p.ExitCode
    Write-PmtNote "APP_EXIT=$exitCode"
}finally{
    try{if($rule){Remove-NetFirewallRule -Name $rule -ErrorAction Stop;Write-PmtNote 'OWN_UNRELATED_RULE_REMOVED=True'}}
    finally{
        if(Test-Path (Join-Path $out 'RESULT.txt')){Get-Content (Join-Path $out 'RESULT.txt') | Write-Host}
        Remove-Item -LiteralPath (Join-Path $out 'PRIVATE.json') -ErrorAction SilentlyContinue
        Remove-Item Env:\PMT_WFP006_STAND -ErrorAction SilentlyContinue
        $after=Get-PmtNetworkSnapshot
        Save-PmtNetworkSnapshot 'after' $after
        $r=Compare-PmtSnapshotRows -Name ROUTES -Before $before.routes -After $after.routes
        $d=Compare-PmtSnapshotRows -Name DNS -Before $before.dns -After $after.dns
        $i=Compare-PmtSnapshotRows -Name INTERFACE_SETTINGS -Before $before.interfaces -After $after.interfaces
        $a=Compare-PmtSnapshotRows -Name ADAPTERS -Before $before.adapters -After $after.adapters
        $n=Compare-PmtSnapshotRows -Name PNP -Before $before.pnp -After $after.pnp
        $restored=$r -and $d -and $i -and $a -and $n
        $http=& curl.exe --noproxy '*' --connect-timeout 5 --max-time 10 --silent --show-error --output NUL --write-out "%{http_code}" 'https://api.github.com'
        $httpExit=$LASTEXITCODE
        Write-PmtNote "NETWORK_RESTORED=$restored ORDINARY_HTTPS_STATUS=$http CURL_EXIT=$httpExit"
    }
}
$body=if(Test-Path "$out/RESULT.txt"){Get-Content "$out/RESULT.txt" -Raw}else{''}
$baseline=$body -match 'BEFORE_RESULT HTTP=200 BODY_BYTES=\d+ REQUEST_ECHO=True .* PASS=True'
$attempt=$body -match 'ACTIVE_ATTEMPT_END ft=\d+'
$restoration=$restored -and $http -eq '200' -and $httpExit -eq 0 -and $body -match 'STOP_RESULT clean=True recovery_record_absent=True'
$proof=$readyOK -and $baseline -and $attempt -and $restoration
$outerPass=$proof -and $exitCode -eq 0 -and $body -match 'OUTER_DELAY_HTTPS=True CLEAN=True'
Write-PmtNote "EXPERIMENT007_CONTROL_VALID=$proof OUTER_HTTPS_PASS=$outerPass POLICY_CHANGE=False VLESS=NOT_TESTED INNER_TUN_HTTPS=NOT_TESTED FIELD_10054=UNKNOWN RELEASE=False"
if(!$proof){throw 'Experiment or restoration incomplete'}

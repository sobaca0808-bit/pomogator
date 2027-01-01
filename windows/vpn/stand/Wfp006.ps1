$ErrorActionPreference='Stop'
$root=(Get-Location).Path
$out=Join-Path $root 'wfp006-results'
New-Item $out -ItemType Directory -Force | Out-Null
$protocol=Join-Path $out 'PROTOCOL.txt'
$Scenario='delayed-inbound'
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
function Tuple([string]$stage){
    $rows=@(Get-NetTCPConnection -OwningProcess ([int]$g.pid) -RemoteAddress $g.peer -RemotePort 443 -State Established -ErrorAction SilentlyContinue)
    $matches=@($rows | Where-Object LocalAddress -eq $g.source)
    foreach($r in $matches){$null=$knownPorts.Add([int]$r.LocalPort)}
    $ports=@($matches|Select-Object -ExpandProperty LocalPort)
    Write-PmtNote "TUPLE stage=$stage utc=$([DateTimeOffset]::UtcNow.ToString('o')) qpc=$([Diagnostics.Stopwatch]::GetTimestamp()) pid=$($g.pid) remote=A2:443 local=A1 ports=$($ports -join ',') matches=$($matches.Count) other_source=$($rows.Count-$matches.Count)"
    # A route lookup plus assigned address is not a packet-level interface observation.
    return $ports
}
function NodeText($node,[string]$path){
    $x=$node.SelectSingleNode($path)
    if($null -eq $x){return $null};return $x.InnerText
}
function WfpEvents {
    $raw=Join-Path $env:RUNNER_TEMP ("wfp006-"+[guid]::NewGuid().ToString('N')+'.xml')
    try{
        & netsh.exe wfp show netevents "file=$raw" protocol=6 ("remoteaddr="+$g.peer) | Out-Null
        if($LASTEXITCODE -ne 0 -or !(Test-Path $raw)){throw 'netevents unavailable'}
        [xml]$xml=Get-Content -LiteralPath $raw -Raw
        $total=0;$matched=0;$unknown=0;$peerHint=0
        foreach($e in @($xml.SelectNodes("//*[local-name()='header']/.."))){
            $total++;$h=$e.SelectSingleNode("./*[local-name()='header']")
            $local=NodeText $h "./*[local-name()='localAddrV4' or local-name()='localAddr']"
            $remote=NodeText $h "./*[local-name()='remoteAddrV4' or local-name()='remoteAddr']"
            $lp=NodeText $h "./*[local-name()='localPort']";$rp=NodeText $h "./*[local-name()='remotePort']"
            $at=NodeText $h "./*[local-name()='timeStamp' or local-name()='timestamp']"
            if(!$local -or !$remote -or $lp -notmatch '^\d+$' -or !$rp -or !$at){$unknown++;continue}
            if($local -ne $g.source -or $remote -ne $g.peer -or $rp -ne '443'){continue}
            $stamp=[DateTimeOffset]::MinValue
            if(![DateTimeOffset]::TryParse($at,[ref]$stamp) -or $stamp -lt $start -or $stamp -gt [DateTimeOffset]::UtcNow){$unknown++;continue}
            $peerHint++
            if(!$knownPorts.Contains([int]$lp)){continue}
            $matched++
            $type=NodeText $e "./*[local-name()='type']"
            $id=NodeText $e ".//*[local-name()='filterId']"
            $direction=NodeText $e ".//*[local-name()='msFwpDirection' or local-name()='direction']"
            $reason=NodeText $e ".//*[local-name()='reauthReason']"
            $layer=NodeText $e ".//*[local-name()='layerId']"
            if($id -match '^\d+$' -and !$filterMap.ContainsKey($id)){
                & "$root/wfp004-reader.exe" id $id | ForEach-Object {
                    Write-PmtNote "$_ stage=event_lookup"
                    if($_ -match '^WFP004_NATIVE_FILTER id=(\d+) name=(.*?) layer=(\{[^}]+\})'){$filterMap[$Matches[1]]="$($Matches[2])|$($Matches[3])"}
                }
            }
            $map=if($id -and $filterMap.ContainsKey($id)){$filterMap[$id]}else{'UNKNOWN'}
            Write-PmtNote "WFP_EVENT tuple_observed=True utc=$at local=A1:$lp peer=A2:443 type=$type filter=$id map=$map layer=$layer direction=$direction reauth_reason=$reason"
        }
        Write-PmtNote "WFP_EVENTS total=$total exact_tuple_matches=$matched peer_endpoint_hints=$peerHint unparsed=$unknown losses=UNKNOWN (bounded Windows buffer; absence not proof)"
    }catch{Write-PmtNote "WFP_EVENTS_UNKNOWN $($_.Exception.GetType().Name)"}
    finally{Remove-Item -LiteralPath $raw -ErrorAction SilentlyContinue}
}
$before=Get-PmtNetworkSnapshot
Save-PmtNetworkSnapshot 'before' $before
$readyOK=$false;$policy=$false;$samePorts=$false;$uniqueBefore=$false;$policyBegin=0L;$policyEnd=0L;$restored=$false;$exitCode=-1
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
        if($readyOK -and (Gate 'FIRST' 30)){
            $first=@()
            try{
                $first=@(Tuple 'first_before_policy')
                if($first.Count -eq 1){
                    # Unrelated deny only, exact test executable and unused documentation tuple.
                    $rule='PMT-WFP006-'+[guid]::NewGuid().ToString('N')
                    $q=[Diagnostics.Stopwatch]::GetTimestamp();$policyBegin=$q;$uniqueBefore=$true
                    New-NetFirewallRule -Name $rule -DisplayName $rule -Program $child.Path -Direction Outbound -Action Block -Protocol TCP -RemoteAddress '192.0.2.254' -RemotePort 9 -Profile Any -ErrorAction Stop | Out-Null
                    $r=Get-NetFirewallRule -Name $rule -ErrorAction Stop
                    $policy=$r.Action -eq 'Block' -and $r.Enabled -eq 'True'
                    $policyEnd=[Diagnostics.Stopwatch]::GetTimestamp()
                    Write-PmtNote "POLICY_UNRELATED_BLOCK verified=$policy utc=$([DateTimeOffset]::UtcNow.ToString('o')) qpc_begin=$q qpc_end=$policyEnd"
                }else{Write-PmtNote "POLICY_SKIPPED established_unique=False"}
            }catch{Write-PmtNote "POLICY_UNKNOWN $($_.Exception.GetType().Name)"}
            finally{Release 'FIRST'}
            if(Gate 'SECOND' 35){
                try{
                    $second=@(Tuple 'second_after_policy')
                    $samePorts=$first.Count -eq 1 -and $second.Count -eq 1 -and $first[0] -eq $second[0]
                    Write-PmtNote "OUTER_PORT_SAME=$samePorts (same process, addresses, ports; no packet-level proof)"
                    WfpEvents
                }finally{Release 'SECOND'}
            }else{Write-PmtNote 'SECOND_GATE_UNKNOWN'}
        }else{Write-PmtNote 'FIRST_GATE_UNKNOWN'}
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
$outerPass=$exitCode -eq 0 -and $readyOK -and $restored -and $http -eq '200' -and $httpExit -eq 0 -and $body -match 'OUTER_DELAY_HTTPS=True CLEAN=True'
$writeQ=0L;$readQ=0L
if($body -match 'ACTIVE_REQUEST_WRITTEN TLS_VALIDATED=True write_qpc=(\d+)'){$writeQ=[long]$Matches[1]}
if($body -match 'ACTIVE_FIRST_READ first_qpc=(\d+)'){$readQ=[long]$Matches[1]}
$window=$uniqueBefore -and $policy -and $writeQ -gt 0 -and $policyBegin -ge $writeQ -and $policyEnd -gt $policyBegin -and $readQ -gt $policyEnd
Write-PmtNote "OUTER_DELAY_CONTROL_PASS=$outerPass POLICY_IN_REQUEST_READ_WINDOW=$window OUTER_ESTABLISHED_UNIQUE=$uniqueBefore VLESS=NOT_TESTED INNER_TUN_HTTPS=NOT_TESTED FIELD_10054=UNKNOWN RELEASE=False"
if(!$outerPass -or !$window){throw 'Delayed control, policy window or restoration not proved'}

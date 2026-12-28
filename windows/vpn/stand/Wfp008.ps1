$ErrorActionPreference='Stop'
$root=(Get-Location).Path
$variant=$env:PMT_WFP008_VARIANT
if($variant -notin @('A','B')){throw 'Invalid stand variant'}
$out=Join-Path $root "wfp008-$variant"
New-Item $out -ItemType Directory -Force | Out-Null
$protocol=Join-Path $out 'PROTOCOL.txt'
$Scenario="wfp008-$variant"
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
function Collect-PmtAttempt([string]$stage){
    $body=Get-Content -LiteralPath (Join-Path $out 'RESULT.txt') -Raw
    $first=[regex]::Match($body,($stage+'_ATTEMPT_BEGIN ft=(\d+) pid=(\d+)'))
    $last=[regex]::Match($body,($stage+'_ATTEMPT_END ft=(\d+)'))
    if(!$first.Success -or !$last.Success -or [int]$first.Groups[2].Value -ne [int]$g.pid){
        Write-PmtNote "ATTEMPT_IDENTITY_UNKNOWN stage=$stage";return @{peerDeny=$false;veto=$false;native=$false}
    }
    $begin=[long]$first.Groups[1].Value;$end=[long]$last.Groups[1].Value
    $fresh=@([regex]::Matches($body,($stage+'_TCP_ROW ft=(\d+) pid=(\d+) port=(\d+) state=(\d+) source=A1 peer=A2:443 baseline_port=False')) |
        Where-Object {[long]$_.Groups[1].Value -ge $begin -and [long]$_.Groups[1].Value -le $end -and [int]$_.Groups[2].Value -eq [int]$g.pid} |
        ForEach-Object {[int]$_.Groups[3].Value} | Sort-Object -Unique)
    Write-PmtNote "ATTEMPT_WINDOW stage=$stage ft_begin=$begin ft_end=$end fresh_outer_ports=$($fresh -join ',') unique=$($fresh.Count -eq 1)"
    Start-Sleep -Milliseconds 500
    $events=@(& "$root/wfp004-reader.exe" events $g.source $g.peer $child.Path $begin $end)
    $nativeExit=$LASTEXITCODE
    $events | ForEach-Object {Write-PmtNote "$_ stage=$stage"}
    $joined=0;$peerDeny=$false;$independent=$false
    foreach($row in $events){
        if($row -notmatch '^WFP007_EVENT ft=(\d+) app_match=True source=A1 peer=A2:443 port=(\d+) .* classify_drop=True filter=(\d+) layer_id=(\d+) direction=(\d+) reauth_reason=(\d+) reauth_flag=(True|False)'){continue}
        $ft=[long]$Matches[1];$port=[int]$Matches[2];$filter=$Matches[3];$layer=$Matches[4];$direction=$Matches[5];$reauth=$Matches[6];$flag=$Matches[7]
        $lookup=@($events|Where-Object {$_ -match "^WFP004_NATIVE_FILTER id=$filter name="})
        $exact=$fresh.Count -eq 1 -and $fresh[0] -eq $port -and $ft -ge $begin -and $ft -le $end -and $nativeExit -eq 0
        if($exact){
            $joined++
            if($flag -eq 'True' -and $direction -eq '14592' -and ($lookup -match 'name=Xray TUN: peer default deny layer=')){$peerDeny=$true}
            if($rule -and $port -eq $vetoPort -and ($lookup -match ('name='+[regex]::Escape($rule)+' layer='))){$independent=$true}
        }
        Write-PmtNote "WFP008_JOIN stage=$stage exact_observed_tuple=$exact filter=$filter lookup_count=$($lookup.Count) layer=$layer direction=$direction reauth_reason=$reauth reauth_flag=$flag port=$port"
    }
    Write-PmtNote "WFP008_RESULT stage=$stage native_exit=$nativeExit exact_drop_matches=$joined peer_deny=$peerDeny independent_veto=$independent LOSS=UNKNOWN"
    return @{peerDeny=$peerDeny;veto=$independent;native=($nativeExit -eq 0)}
}

# Only TCP handshake, no payload. Bound source and assigned port are measured before connect.
function Direct-Canary([string]$name,[string]$address,[string]$local,[switch]$VerifyDrop){
    $sock=[Net.Sockets.Socket]::new([Net.Sockets.AddressFamily]::InterNetwork,[Net.Sockets.SocketType]::Stream,[Net.Sockets.ProtocolType]::Tcp)
    $ok=$false;$port=0;$code='UNKNOWN';$source=$local;$begin=0L;$end=0L
    try{
        if($local){$sock.Bind([Net.IPEndPoint]::new([Net.IPAddress]::Parse($local),0));$port=$sock.LocalEndPoint.Port}
        $begin=[DateTime]::UtcNow.ToFileTimeUtc()
        $task=$sock.ConnectAsync([Net.IPAddress]::Parse($address),443)
        if($task.Wait(3000)){
            $task.GetAwaiter().GetResult();$ok=$sock.Connected;$source=$sock.LocalEndPoint.Address.ToString();$port=$sock.LocalEndPoint.Port
        }else{$code='TIMEOUT'}
    }catch{
        $e=$_.Exception
        while($e){if($e -is [Net.Sockets.SocketException]){$code=$e.NativeErrorCode;break};$e=$e.InnerException}
    }finally{$end=[DateTime]::UtcNow.ToFileTimeUtc();$sock.Dispose()}
    $ownDrop=$false
    if($VerifyDrop -and $port -gt 0 -and !$ok){
        Start-Sleep -Milliseconds 300
        $events=@(& "$root/wfp004-reader.exe" events $local $address (Get-Process -Id $PID).Path $begin $end)
        $nativeExit=$LASTEXITCODE
        $events|ForEach-Object {Write-PmtNote "$_ stage=$name"}
        foreach($row in $events){
            if($row -match '^WFP007_EVENT ft=(\d+) app_match=True source=A1 peer=A2:443 port=(\d+) .* classify_drop=True filter=(\d+) '){
                $f=$Matches[3];$lp=[int]$Matches[2]
                if($nativeExit -eq 0 -and $lp -eq $port -and ($events -match "^WFP004_NATIVE_FILTER id=$f name=Xray TUN: (peer|non-peer) default deny layer=")){$ownDrop=$true}
            }
        }
    }
    Write-PmtNote "CANARY name=$name connected=$ok local_port=$port winsock=$code own_drop=$ownDrop no_payload=True"
    return @{connected=$ok;source=$source;ownDrop=$ownDrop;code=$code}
}
$before=Get-PmtNetworkSnapshot
Save-PmtNetworkSnapshot 'before' $before
$readyOK=$false;$restored=$false;$exitCode=-1;$activeEvidence=@{peerDeny=$false;native=$false};$vetoEvidence=@{veto=$false};$canaryOK=$false;$vetoRuleOK=$false;$vetoPort=0;$ruleRemoved=$true
try{
    if($variant -eq 'B'){
        $baselinePeer=Direct-Canary 'B-before-exact-peer' $env:PMT_WFP008_PEER ''
        $baselineOther=Direct-Canary 'B-before-other-peer' '8.8.8.8' $baselinePeer.source
        if(!$baselinePeer.connected -or !$baselineOther.connected){throw 'Canary baseline unavailable'}
    }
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
            $newRule=@($filterMap.Values|Where-Object {$_ -like 'Xray TUN: permit verified peer inbound TCP reauthorization|*'}).Count
            $expected=if($variant -eq 'B'){1}else{0}
            $ruleLine=@(Get-Content $protocol | Where-Object {$_ -match 'name=Xray TUN: permit verified peer inbound TCP reauthorization layer='})
            $uplinkLuid=(Get-NetAdapter -IncludeHidden | Where-Object InterfaceIndex -eq $g.uplink).NetLuid
            $scopeOK=if($variant -eq 'B'){$ruleLine.Count -eq 1 -and $ruleLine[0] -match ('conditions=8 .*LOCAL='+$uplinkLuid+' match=0 ARRIVAL='+$uplinkLuid+' match=0')}else{$ruleLine.Count -eq 0}
            $readyOK=$permit -and $deny -and $newRule -eq $expected -and $scopeOK -and @($during.routes | Where-Object {$_.StartsWith("$index|")}).Count -gt 0
            Write-PmtNote "CANDIDATE_RULE variant=$variant count=$newRule expected=$expected physical_luid_scope=$scopeOK"
            Write-PmtNote "GATE source=A1 matches_uplink=True tap_if=$index uplink_if=$($g.uplink) peer_permit=$permit peer_deny=$deny ready=$readyOK physical_packet_interface=UNKNOWN"
        }finally{if($readyOK){Release 'READY'}}
        if($readyOK -and (Gate 'SECOND' 35)){
            try{
                $activeEvidence=Collect-PmtAttempt 'ACTIVE'
                if($variant -eq 'B'){
                    if($baselinePeer.source -ne $g.source){throw 'Canary source changed'}
                    $c1=Direct-Canary 'B-foreign-exact-peer' $g.peer $g.source -VerifyDrop
                    $c2=Direct-Canary 'B-foreign-other-peer' '8.8.8.8' $g.source -VerifyDrop
                    $canaryOK=!$c1.connected -and !$c2.connected -and $c1.ownDrop -and $c2.ownDrop
                    Write-PmtNote "FOREIGN_CANARIES_PASS=$canaryOK"
                }
            }finally{Release 'SECOND'}
            $activeBody=Get-Content (Join-Path $out 'RESULT.txt') -Raw
            if($variant -eq 'B' -and $activeBody -match 'ACTIVE_RESULT HTTP=200 BODY_BYTES=\d+ REQUEST_ECHO=True .* PASS=True'){
                if(Gate 'VETO_READY' 32){
                    try{
                        $tcp=@(Get-NetTCPConnection -OwningProcess ([int]$g.pid) -RemoteAddress $g.peer -RemotePort 443 -State Established -ErrorAction SilentlyContinue|Where-Object LocalAddress -eq $g.source)
                        if($tcp.Count -eq 1){
                            $vetoPort=[int]$tcp[0].LocalPort
                            $rule='PMT-WFP008-VETO-'+[guid]::NewGuid().ToString('N')
                            $ruleRemoved=$false
                            New-NetFirewallRule -Name $rule -DisplayName $rule -Program $child.Path -Direction Outbound -Action Block -Protocol TCP -LocalAddress $g.source -LocalPort $vetoPort -RemoteAddress $g.peer -RemotePort 443 -Profile Any -ErrorAction Stop|Out-Null
                            $v=Get-NetFirewallRule -Name $rule -ErrorAction Stop
                            $vetoRuleOK=$v.Action -eq 'Block' -and $v.Enabled -eq 'True'
                            Write-PmtNote "INDEPENDENT_VETO_CREATED=$vetoRuleOK port=$vetoPort qpc=$([Diagnostics.Stopwatch]::GetTimestamp())"
                        }else{Write-PmtNote 'INDEPENDENT_VETO_SKIPPED ambiguous_socket'}
                    }finally{Release 'VETO_READY'}
                }
                if(Gate 'VETO_DONE' 35){
                    try{$vetoEvidence=Collect-PmtAttempt 'VETO'}finally{Release 'VETO_DONE'}
                }else{Write-PmtNote 'VETO_RESULT_UNKNOWN'}
            }
        }else{Write-PmtNote 'RESULT_GATE_UNKNOWN'}
    }else{Write-PmtNote 'READY_GATE_UNKNOWN'}
    if(!$p.WaitForExit(170000)){throw 'Owned stand did not exit; no second run; VM cleanup unconfirmed'}
    $exitCode=$p.ExitCode
    Write-PmtNote "APP_EXIT=$exitCode"
}finally{
    try{if($rule){Remove-NetFirewallRule -Name $rule -ErrorAction Stop;$ruleRemoved=$true;Write-PmtNote 'OWN_VETO_RULE_REMOVED=True'}}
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
$proof=$readyOK -and $baseline -and $attempt -and $restoration -and $activeEvidence.native
$outerPass=$proof -and $exitCode -eq 0 -and $body -match 'OUTER_DELAY_HTTPS=True CLEAN=True'
$vetoPass=$vetoRuleOK -and $vetoEvidence.veto -and $ruleRemoved -and $body -match 'VETO_HTTPS_PASS=False'
Write-PmtNote "EXPERIMENT008 variant=$variant CONTROL_VALID=$proof OUTER_HTTPS_PASS=$outerPass PEER_DENY=$($activeEvidence.peerDeny) FOREIGN_CANARIES=$canaryOK INDEPENDENT_VETO=$vetoPass RESTORED=$restoration FIELD_10054=UNKNOWN RELEASE=False"
if(!$proof){throw 'Experiment or restoration incomplete'}
if($variant -eq 'B' -and (!$outerPass -or !$canaryOK -or !$vetoPass)){throw 'Candidate functional or safety acceptance incomplete'}

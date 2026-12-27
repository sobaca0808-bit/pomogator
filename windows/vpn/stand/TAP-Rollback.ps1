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

# Experiment 004: only on disposable Windows CI. No audit or firewall profile changes.
$wfpMode=$env:PMT_WFP004
$wfpRule=$null
$wfpBeforeIds=@()
$wfpFlow=$null
$wfpFilterMap=@{}
function WfpText($node,[string]$path) {
    $v=$node.SelectSingleNode($path)
    if($null -eq $v){return $null}
    return $v.InnerText
}
function WfpSnapshot([string]$stage,[int]$index) {
    $begin=[DateTimeOffset]::UtcNow.ToString('o')
    & "$root/wfp004-reader.exe" if $index | ForEach-Object {
        Write-PmtNote "$_ stage=$stage"
        if($_ -match '^WFP004_NATIVE_FILTER id=(\d+) name=(.*?) layer=(\{[^}]+\})'){
            $wfpFilterMap[$Matches[1]]="$($Matches[2])|$($Matches[3])"
        }
    }
    $code=$LASTEXITCODE
    Write-PmtNote "WFP004_NATIVE_SNAPSHOT stage=$stage exit=$code begin=$begin end=$([DateTimeOffset]::UtcNow.ToString('o'))"
}
function WfpEvents([string]$stage) {
    $raw=Join-Path $env:RUNNER_TEMP ("wfp004-events-"+[guid]::NewGuid().ToString('N')+".xml")
    try {
        & netsh.exe wfp show netevents "file=$raw" protocol=6 remoteaddr=198.51.100.10 | Out-Null
        if($LASTEXITCODE -ne 0 -or !(Test-Path $raw)){throw 'netevents unavailable'}
        [xml]$x=Get-Content -LiteralPath $raw -Raw
        $nodes=@($x.SelectNodes("//*[local-name()='header']/.."))
        $found=0;$unmapped=0
        foreach($e in $nodes){
            $h=$e.SelectSingleNode("./*[local-name()='header']")
            $local=WfpText $h "./*[local-name()='localAddrV4' or local-name()='localAddr']"
            $remote=WfpText $h "./*[local-name()='remoteAddrV4' or local-name()='remoteAddr']"
            $lp=WfpText $h "./*[local-name()='localPort']"
            $rp=WfpText $h "./*[local-name()='remotePort']"
            if(!$lp -or !$rp -or !$local -or !$remote){$unmapped++;continue}
            if($null -eq $wfpFlow -or $local -ne $wfpFlow[1] -or $remote -ne $wfpFlow[3] -or $lp -ne $wfpFlow[2] -or $rp -ne $wfpFlow[4]){continue}
            $found++
            $type=WfpText $e "./*[local-name()='type']"
            $at=WfpText $h "./*[local-name()='timeStamp' or local-name()='timestamp']"
            $id=WfpText $e ".//*[local-name()='filterId']"
            $reason=WfpText $e ".//*[local-name()='reauthReason']"
            $layer=WfpText $e ".//*[local-name()='layerId']"
            $direction=WfpText $e ".//*[local-name()='msFwpDirection' or local-name()='direction']"
            $image=WfpText $h ".//*[local-name()='appId']/*[local-name()='asString']"
            # The image is kept private. Do not equate PID with ownership.
            $imageMatch=if($image){$image.Replace('.','') -match '(?i)pomogatorvpnexe'}else{'UNKNOWN'}
            if($stage -eq 'before_rollback' -and $id -match '^\d+{$wfpFilterMap[$id]}else{'UNKNOWN'}
            Write-PmtNote "WFP004_EVENT stage=$stage utc=$at tuple_match=True image_name_hint=$imageMatch local_port=$lp remote_port=$rp type=$type filter=$id map=$mapped layer=$layer direction=$direction reauth_reason=$reason"
        }
        Write-PmtNote "WFP004_EVENTS stage=$stage records=$($nodes.Count) tuple_matches=$found unparsed=$unmapped loss=UNKNOWN (bounded Windows buffer)"
    }catch{Write-PmtNote "WFP004_EVENTS_UNKNOWN stage=$stage error=$($_.Exception.GetType().Name)"}
    finally{Remove-Item -LiteralPath $raw -ErrorAction SilentlyContinue}
}
function WfpExercise {
    if($env:GITHUB_ACTIONS -ne 'true' -or $wfpMode -notin @('baseline','policy')){throw 'Not disposable WFP stand'}
    $server=Join-Path $out 'WFP-SERVER-READY.txt'
    $deadline=[DateTime]::UtcNow.AddSeconds(65)
    while(!$p.HasExited -and !(Test-Path $server) -and [DateTime]::UtcNow -lt $deadline){Start-Sleep -Milliseconds 100}
    if(!(Test-Path $server)){Write-PmtNote 'WFP004_UNKNOWN server checkpoint missing';return}
    try {
        $script:wfpFlow=(Get-Content (Join-Path $out 'WFP-FLOW.txt') -Raw).Trim().Split('|')
        if($wfpFlow.Count -ne 6 -or $wfpFlow[0] -ne [string]$p.Id -or $wfpFlow[1] -ne '198.18.240.1' -or $wfpFlow[3] -ne '198.51.100.10' -or $wfpFlow[4] -ne '443' -or $wfpFlow[5] -ne [string]$index){throw 'tuple mismatch'}
        $conn=@(Get-NetTCPConnection -OwningProcess $p.Id -LocalAddress $wfpFlow[1] -LocalPort ([int]$wfpFlow[2]) -RemoteAddress $wfpFlow[3] -RemotePort 443 -State Established -ErrorAction Stop)
        if($conn.Count -ne 1){throw 'established tuple not unique'}
        Write-PmtNote "WFP004_FLOW pid=$($p.Id) local=$($wfpFlow[1]):$($wfpFlow[2]) remote=$($wfpFlow[3]):443 if=$index state=Established"
        if($wfpMode -eq 'policy'){
            # Restrict only the exact fixture executable, on a distinct unused
            # documentation address and port. No existing rule is changed.
            $script:wfpRule='PMT-WFP004-'+[guid]::NewGuid().ToString('N')
            $start=[DateTimeOffset]::UtcNow.ToString('o');$q=[Diagnostics.Stopwatch]::GetTimestamp()
            New-NetFirewallRule -Name $wfpRule -DisplayName $wfpRule -Direction Outbound -Action Block -Program (Resolve-Path "$root/ui-kit/PomogatorVpn.exe").Path -Protocol TCP -RemoteAddress 192.0.2.254 -RemotePort 9 -Profile Any -ErrorAction Stop | Out-Null
            $rule=Get-NetFirewallRule -Name $wfpRule -ErrorAction Stop
            if($rule.Action -ne 'Block' -or $rule.Enabled -ne 'True'){throw 'test rule verification'}
            Write-PmtNote "WFP004_POLICY_ADDED start=$start qpc_start=$q end=$([DateTimeOffset]::UtcNow.ToString('o')) qpc_end=$([Diagnostics.Stopwatch]::GetTimestamp()) scope=unrelated_documentation_tuple block_only"
        }else{Write-PmtNote 'WFP004_POLICY_NOT_CHANGED'}
    }catch{Write-PmtNote "WFP004_CONTROL_UNKNOWN $($_.Exception.GetType().Name)"}
    finally{
        'release' | Set-Content -LiteralPath (Join-Path $out 'WFP-SERVER-RELEASE.txt')
    }
    try{
        $deadline=[DateTime]::UtcNow.AddSeconds(38)
        $done=Join-Path $out 'WFP-RESULT.txt'
        while(!$p.HasExited -and !(Test-Path $done) -and [DateTime]::UtcNow -lt $deadline){Start-Sleep -Milliseconds 100}
        if(!(Test-Path $done)){Write-PmtNote 'WFP004_UNKNOWN result checkpoint missing'}
        WfpEvents 'before_rollback'
    }finally{
        try{
            if($wfpRule){
                Remove-NetFirewallRule -Name $wfpRule -ErrorAction Stop
                if(Get-NetFirewallRule -Name $wfpRule -ErrorAction SilentlyContinue){throw 'own rule remains'}
                $script:wfpRule=$null
                Write-PmtNote 'WFP004_OWN_RULE_REMOVED=True'
            }
        }finally{'release' | Set-Content -LiteralPath (Join-Path $out 'WFP-STOP-RELEASE.txt')}
    }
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
$initial=Get-PmtNetworkSnapshot
if($env:PMT_AB_WINTUN_FALLBACK -eq '1' -and ($initial.adapters.Count -ne 0 -or $initial.pnp.Count -ne 0)){throw 'Unexpected adapter on fallback stand'}
# Create an unrelated, inactive Wintun from the same verified DLL. Keep its handle
# alive until both app cleanup and exact PnP snapshot checks finish. This is a
# disposable stand-only device, not an existing adapter on the user's PC.
$dll=(Resolve-Path "$root/ui-kit/wintun.dll").Path.Replace('"','""')
Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class PmtForeignWintun {
    [DllImport(@"$dll", CharSet=CharSet.Unicode, ExactSpelling=true, SetLastError=true)]
    public static extern IntPtr WintunCreateAdapter(string name, string tunnelType, ref Guid requestedGuid);
    [DllImport(@"$dll", ExactSpelling=true)]
    public static extern void WintunCloseAdapter(IntPtr adapter);
}
"@
$foreignGuid=[guid]::NewGuid()
$foreignName='PmtVpn-Foreign-'+$foreignGuid.ToString('N').Substring(0,8)
$foreignHandle=[IntPtr]::Zero
$p=$null
$active=$null
$index=0
$gateProved=$false
try {
    $foreignHandle=[PmtForeignWintun]::WintunCreateAdapter($foreignName,'PmtForeign',[ref]$foreignGuid)
    if($foreignHandle -eq [IntPtr]::Zero){throw 'Foreign fixture creation failed; B not launched'}
    $key="HKLM:\SYSTEM\CurrentControlSet\Control\Network\{4D36E972-E325-11CE-BFC1-08002BE10318}\$($foreignGuid.ToString('B'))\Connection"
    $foreignId=$null
    for($i=0;$i -lt 30;$i++){
        $reg=Get-ItemProperty -LiteralPath $key -ErrorAction SilentlyContinue
        if($reg -and $reg.Name -ceq $foreignName -and $reg.PnpInstanceID){$foreignId=[string]$reg.PnpInstanceID;break}
        Start-Sleep -Milliseconds 200
    }
    if($foreignId -notmatch '^(SWD|ROOT)\\WINTUN\\[0-9A-Za-z{}._&-]+$'){throw 'Foreign fixture identity unknown; B not launched'}
    $foreignAdapter=Get-NetAdapter -Name $foreignName -IncludeHidden -ErrorAction Stop
    if([guid]$foreignAdapter.InterfaceGuid -ne $foreignGuid){throw 'Foreign fixture GUID mismatch; B not launched'}
    # Do not permit a second active VPN. Disable only this newly created fixture
    # adapter if needed; never disable a pre-existing adapter.
    if($foreignAdapter.Status -eq 'Up'){
        Disable-NetAdapter -InputObject $foreignAdapter -Confirm:$false -ErrorAction Stop
        Start-Sleep -Seconds 1
    }
    $foreignAdapter=Get-NetAdapter -Name $foreignName -IncludeHidden -ErrorAction Stop
    if([guid]$foreignAdapter.InterfaceGuid -ne $foreignGuid -or $foreignAdapter.Status -eq 'Up'){throw 'Foreign fixture not inactive; B not launched'}
    $foreignPnp=Get-PnpDevice -InstanceId $foreignId -ErrorAction Stop
    if($foreignPnp.InstanceId -ine $foreignId){throw 'Foreign PnP identity mismatch; B not launched'}
    $foreignToken=Get-PmtToken "$($foreignPnp.InstanceId)|$($foreignPnp.Status)|$($foreignPnp.Present)"
    $before=Get-PmtNetworkSnapshot
    Save-PmtNetworkSnapshot 'before' $before
    if($before.pnp.Count -ne ($initial.pnp.Count+1) -or $foreignToken -cnotin $before.pnp -or $before.adapters.Count -ne ($initial.adapters.Count+1)){throw 'Foreign fixture baseline not confirmed; B not launched'}
    Write-PmtNote 'FOREIGN_WINTUN_BASELINE=True; inactive, distinct exact PnP device'
    $env:PMT_AB_FOREIGN_PNP=$foreignId
    $env:PMT_AB_ROLLBACK_MODE=$Scenario
    $env:PMT_AB_ROLLBACK_GATE=$out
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
            $gateProved=$routesBefore -eq 0 -and $routesDuring -gt 0 -and $dnsDuring -gt 0 -and $ownAdapter -eq 1 -and $foreignToken -cin $active.pnp -and $active.pnp.Count -eq ($before.pnp.Count+1)
            Write-PmtNote "GATE IF=$index XRAY_PID=$childPid OWN_ROUTES_BEFORE=$routesBefore OWN_ROUTES_DURING=$routesDuring DNS_NONEMPTY_DURING=$dnsDuring WINTUN_ACTIVE=$ownAdapter PROVED=$gateProved"
            if($gateProved -and $wfpMode){WfpSnapshot 'active_before_probe' $index}
            if($gateProved){'release' | Set-Content -LiteralPath (Join-Path $out 'RELEASE.txt') -Encoding utf8}
        } catch {Write-PmtNote "GATE_SNAPSHOT=UNKNOWN $($_.Exception.GetType().Name)"}
    } else {Write-PmtNote 'GATE=UNKNOWN no ready checkpoint'}
    if($gateProved -and $wfpMode){WfpExercise}
    if(!$p.WaitForExit(170000)){throw 'UI fixture exceeded deadline; no second B; network state not confirmed'}
    Write-PmtNote "UI_EXIT=$($p.ExitCode)"
    if($wfpMode){WfpEvents "after_rollback"; if(Test-Path "$out/WFP-TIMING.txt"){Get-Content "$out/WFP-TIMING.txt" | Write-Host}}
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
    $saved=$body -match 'AB_SESSION_PNP_SAVED True'
    $repeat=$body -match 'AB_REPEAT_CLEAN_NOOP True'
    $foreignRejected=$body -match 'AB_FOREIGN_ID_REJECTED True'
    $missingRejected=$body -match 'AB_MISSING_ID_REJECTED True'
    $foreignAfter=Get-PnpDevice -InstanceId $foreignId -ErrorAction SilentlyContinue
    $foreignAdapterAfter=Get-NetAdapter -Name $foreignName -IncludeHidden -ErrorAction SilentlyContinue
    $foreignPreserved=$null -ne $foreignAfter -and $foreignAfter.InstanceId -ieq $foreignId -and
        $null -ne $foreignAdapterAfter -and [guid]$foreignAdapterAfter.InterfaceGuid -eq $foreignGuid -and
        $foreignToken -cin $after.pnp -and $after.pnp.Count -eq $before.pnp.Count
    Write-PmtNote "APP_RESTORE=$appRestore ORDINARY_HTTPS=$ordinary EXACT_PNP_SAVED=$saved REPEAT_NOOP=$repeat WRONG_ID_REJECTED=$foreignRejected MISSING_ID_REJECTED=$missingRejected FOREIGN_PRESERVED=$foreignPreserved"
    $scenarioProved=if($Scenario -eq 'fault'){
        $body -match 'AB_CONTROLLED_FAULT expected=True confirmed=True' -and $body -match 'helper=stand-fault-confirmed' -and
            $body -match 'STAND_CONTROLLED_XRAY_EXIT_AFTER_WINTUN' -and $body -notmatch 'AB_UI Connected'
    }else{
        $body -match 'AB_UI Connected proof=True' -and $body -match 'AB_INDEPENDENT_HTTPS True' -and $body -match 'AB_CONTROLLED_FAULT expected=False confirmed=False'
    }
    $stackProved=$body -match "tcp_stack=gvisor"
    $expected=if($env:PMT_AB_WINTUN_FALLBACK -eq '1'){'wintun'}else{'tap'}
    $deviceProved=$body -match "device=$expected"
    Write-PmtNote "SELECTED_DEVICE=$expected PROVED=$deviceProved"
    Write-PmtNote "GVisor_TCP_SELECTED=$stackProved"
    $pass=$deviceProved -and $stackProved -and $gateProved -and $scenarioProved -and $appRestore -and $ordinary -and $saved -and $repeat -and $foreignRejected -and $missingRejected -and $foreignPreserved -and $r -and $d -and $m -and $a -and $n -and $ownRemaining -eq 0 -and $p.ExitCode -eq 0
    Write-PmtNote "SCENARIO_PROVED=$scenarioProved INDEPENDENT_RESTORE=$($r -and $d -and $m -and $a -and $n -and $ownRemaining -eq 0) ACCEPTED=$pass"
    Get-ChildItem $out -Filter '*.txt' | Where-Object {$_.Name -in @('B.txt','AB-summary.txt','NETWORK-ROLLBACK.txt')} | ForEach-Object {Write-Host "== $($_.Name) ==";Get-Content -LiteralPath $_.FullName}
    if(!$pass){throw 'Rollback or required proof not confirmed; no package'}
}
finally {
    if($wfpRule){Remove-NetFirewallRule -Name $wfpRule -ErrorAction Stop;Write-PmtNote 'WFP004_OWN_RULE_REMOVED_IN_FINALLY=True'}
    Remove-Item Env:\PMT_AB_ROLLBACK_MODE,Env:\PMT_AB_ROLLBACK_GATE,Env:\PMT_AB_FOREIGN_PNP -ErrorAction SilentlyContinue
    if($foreignHandle -ne [IntPtr]::Zero){
        [PmtForeignWintun]::WintunCloseAdapter($foreignHandle)
        Write-PmtNote 'FOREIGN_FIXTURE_HANDLE_CLOSED_AFTER_CHECKS (stand only)'
    }
}
){
                & "$root/wfp004-reader.exe" id $id | ForEach-Object {
                    Write-PmtNote "$_ stage=event_lookup"
                    if($_ -match '^WFP004_NATIVE_FILTER id=(\d+) name=(.*?) layer=(\{[^}]+\})'){
                        $wfpFilterMap[$Matches[1]]="$($Matches[2])|$($Matches[3])"
                    }
                }
            }
            $mapped=if($id -and $wfpFilterMap.ContainsKey($id)){$wfpFilterMap[$id]}else{'UNKNOWN'}
            Write-PmtNote "WFP004_EVENT stage=$stage utc=$at tuple_match=True image_name_hint=$imageMatch local_port=$lp remote_port=$rp type=$type filter=$id map=$mapped layer=$layer direction=$direction reauth_reason=$reason"
        }
        Write-PmtNote "WFP004_EVENTS stage=$stage records=$($nodes.Count) tuple_matches=$found unparsed=$unmapped loss=UNKNOWN (bounded Windows buffer)"
    }catch{Write-PmtNote "WFP004_EVENTS_UNKNOWN stage=$stage error=$($_.Exception.GetType().Name)"}
    finally{Remove-Item -LiteralPath $raw -ErrorAction SilentlyContinue}
}
function WfpExercise {
    if($env:GITHUB_ACTIONS -ne 'true' -or $wfpMode -notin @('baseline','policy')){throw 'Not disposable WFP stand'}
    $server=Join-Path $out 'WFP-SERVER-READY.txt'
    $deadline=[DateTime]::UtcNow.AddSeconds(65)
    while(!$p.HasExited -and !(Test-Path $server) -and [DateTime]::UtcNow -lt $deadline){Start-Sleep -Milliseconds 100}
    if(!(Test-Path $server)){Write-PmtNote 'WFP004_UNKNOWN server checkpoint missing';return}
    try {
        $script:wfpFlow=(Get-Content (Join-Path $out 'WFP-FLOW.txt') -Raw).Trim().Split('|')
        if($wfpFlow.Count -ne 6 -or $wfpFlow[0] -ne [string]$p.Id -or $wfpFlow[1] -ne '198.18.240.1' -or $wfpFlow[3] -ne '198.51.100.10' -or $wfpFlow[4] -ne '443' -or $wfpFlow[5] -ne [string]$index){throw 'tuple mismatch'}
        $conn=@(Get-NetTCPConnection -OwningProcess $p.Id -LocalAddress $wfpFlow[1] -LocalPort ([int]$wfpFlow[2]) -RemoteAddress $wfpFlow[3] -RemotePort 443 -State Established -ErrorAction Stop)
        if($conn.Count -ne 1){throw 'established tuple not unique'}
        Write-PmtNote "WFP004_FLOW pid=$($p.Id) local=$($wfpFlow[1]):$($wfpFlow[2]) remote=$($wfpFlow[3]):443 if=$index state=Established"
        if($wfpMode -eq 'policy'){
            # Restrict only the exact fixture executable, on a distinct unused
            # documentation address and port. No existing rule is changed.
            $script:wfpRule='PMT-WFP004-'+[guid]::NewGuid().ToString('N')
            $start=[DateTimeOffset]::UtcNow.ToString('o');$q=[Diagnostics.Stopwatch]::GetTimestamp()
            New-NetFirewallRule -Name $wfpRule -DisplayName $wfpRule -Direction Outbound -Action Block -Program (Resolve-Path "$root/ui-kit/PomogatorVpn.exe").Path -Protocol TCP -RemoteAddress 192.0.2.254 -RemotePort 9 -Profile Any -ErrorAction Stop | Out-Null
            $rule=Get-NetFirewallRule -Name $wfpRule -ErrorAction Stop
            if($rule.Action -ne 'Block' -or $rule.Enabled -ne 'True'){throw 'test rule verification'}
            Write-PmtNote "WFP004_POLICY_ADDED start=$start qpc_start=$q end=$([DateTimeOffset]::UtcNow.ToString('o')) qpc_end=$([Diagnostics.Stopwatch]::GetTimestamp()) scope=unrelated_documentation_tuple block_only"
        }else{Write-PmtNote 'WFP004_POLICY_NOT_CHANGED'}
    }catch{Write-PmtNote "WFP004_CONTROL_UNKNOWN $($_.Exception.GetType().Name)"}
    finally{
        'release' | Set-Content -LiteralPath (Join-Path $out 'WFP-SERVER-RELEASE.txt')
    }
    try{
        $deadline=[DateTime]::UtcNow.AddSeconds(38)
        $done=Join-Path $out 'WFP-RESULT.txt'
        while(!$p.HasExited -and !(Test-Path $done) -and [DateTime]::UtcNow -lt $deadline){Start-Sleep -Milliseconds 100}
        if(!(Test-Path $done)){Write-PmtNote 'WFP004_UNKNOWN result checkpoint missing'}
        WfpEvents 'before_rollback'
    }finally{
        try{
            if($wfpRule){
                Remove-NetFirewallRule -Name $wfpRule -ErrorAction Stop
                if(Get-NetFirewallRule -Name $wfpRule -ErrorAction SilentlyContinue){throw 'own rule remains'}
                $script:wfpRule=$null
                Write-PmtNote 'WFP004_OWN_RULE_REMOVED=True'
            }
        }finally{'release' | Set-Content -LiteralPath (Join-Path $out 'WFP-STOP-RELEASE.txt')}
    }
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
$initial=Get-PmtNetworkSnapshot
if($env:PMT_AB_WINTUN_FALLBACK -eq '1' -and ($initial.adapters.Count -ne 0 -or $initial.pnp.Count -ne 0)){throw 'Unexpected adapter on fallback stand'}
# Create an unrelated, inactive Wintun from the same verified DLL. Keep its handle
# alive until both app cleanup and exact PnP snapshot checks finish. This is a
# disposable stand-only device, not an existing adapter on the user's PC.
$dll=(Resolve-Path "$root/ui-kit/wintun.dll").Path.Replace('"','""')
Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class PmtForeignWintun {
    [DllImport(@"$dll", CharSet=CharSet.Unicode, ExactSpelling=true, SetLastError=true)]
    public static extern IntPtr WintunCreateAdapter(string name, string tunnelType, ref Guid requestedGuid);
    [DllImport(@"$dll", ExactSpelling=true)]
    public static extern void WintunCloseAdapter(IntPtr adapter);
}
"@
$foreignGuid=[guid]::NewGuid()
$foreignName='PmtVpn-Foreign-'+$foreignGuid.ToString('N').Substring(0,8)
$foreignHandle=[IntPtr]::Zero
$p=$null
$active=$null
$index=0
$gateProved=$false
try {
    $foreignHandle=[PmtForeignWintun]::WintunCreateAdapter($foreignName,'PmtForeign',[ref]$foreignGuid)
    if($foreignHandle -eq [IntPtr]::Zero){throw 'Foreign fixture creation failed; B not launched'}
    $key="HKLM:\SYSTEM\CurrentControlSet\Control\Network\{4D36E972-E325-11CE-BFC1-08002BE10318}\$($foreignGuid.ToString('B'))\Connection"
    $foreignId=$null
    for($i=0;$i -lt 30;$i++){
        $reg=Get-ItemProperty -LiteralPath $key -ErrorAction SilentlyContinue
        if($reg -and $reg.Name -ceq $foreignName -and $reg.PnpInstanceID){$foreignId=[string]$reg.PnpInstanceID;break}
        Start-Sleep -Milliseconds 200
    }
    if($foreignId -notmatch '^(SWD|ROOT)\\WINTUN\\[0-9A-Za-z{}._&-]+$'){throw 'Foreign fixture identity unknown; B not launched'}
    $foreignAdapter=Get-NetAdapter -Name $foreignName -IncludeHidden -ErrorAction Stop
    if([guid]$foreignAdapter.InterfaceGuid -ne $foreignGuid){throw 'Foreign fixture GUID mismatch; B not launched'}
    # Do not permit a second active VPN. Disable only this newly created fixture
    # adapter if needed; never disable a pre-existing adapter.
    if($foreignAdapter.Status -eq 'Up'){
        Disable-NetAdapter -InputObject $foreignAdapter -Confirm:$false -ErrorAction Stop
        Start-Sleep -Seconds 1
    }
    $foreignAdapter=Get-NetAdapter -Name $foreignName -IncludeHidden -ErrorAction Stop
    if([guid]$foreignAdapter.InterfaceGuid -ne $foreignGuid -or $foreignAdapter.Status -eq 'Up'){throw 'Foreign fixture not inactive; B not launched'}
    $foreignPnp=Get-PnpDevice -InstanceId $foreignId -ErrorAction Stop
    if($foreignPnp.InstanceId -ine $foreignId){throw 'Foreign PnP identity mismatch; B not launched'}
    $foreignToken=Get-PmtToken "$($foreignPnp.InstanceId)|$($foreignPnp.Status)|$($foreignPnp.Present)"
    $before=Get-PmtNetworkSnapshot
    Save-PmtNetworkSnapshot 'before' $before
    if($before.pnp.Count -ne ($initial.pnp.Count+1) -or $foreignToken -cnotin $before.pnp -or $before.adapters.Count -ne ($initial.adapters.Count+1)){throw 'Foreign fixture baseline not confirmed; B not launched'}
    Write-PmtNote 'FOREIGN_WINTUN_BASELINE=True; inactive, distinct exact PnP device'
    $env:PMT_AB_FOREIGN_PNP=$foreignId
    $env:PMT_AB_ROLLBACK_MODE=$Scenario
    $env:PMT_AB_ROLLBACK_GATE=$out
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
            $gateProved=$routesBefore -eq 0 -and $routesDuring -gt 0 -and $dnsDuring -gt 0 -and $ownAdapter -eq 1 -and $foreignToken -cin $active.pnp -and $active.pnp.Count -eq ($before.pnp.Count+1)
            Write-PmtNote "GATE IF=$index XRAY_PID=$childPid OWN_ROUTES_BEFORE=$routesBefore OWN_ROUTES_DURING=$routesDuring DNS_NONEMPTY_DURING=$dnsDuring WINTUN_ACTIVE=$ownAdapter PROVED=$gateProved"
            if($gateProved -and $wfpMode){WfpSnapshot 'active_before_probe' $index}
            if($gateProved){'release' | Set-Content -LiteralPath (Join-Path $out 'RELEASE.txt') -Encoding utf8}
        } catch {Write-PmtNote "GATE_SNAPSHOT=UNKNOWN $($_.Exception.GetType().Name)"}
    } else {Write-PmtNote 'GATE=UNKNOWN no ready checkpoint'}
    if($gateProved -and $wfpMode){WfpExercise}
    if(!$p.WaitForExit(170000)){throw 'UI fixture exceeded deadline; no second B; network state not confirmed'}
    Write-PmtNote "UI_EXIT=$($p.ExitCode)"
    if($wfpMode){WfpEvents "after_rollback"; if(Test-Path "$out/WFP-TIMING.txt"){Get-Content "$out/WFP-TIMING.txt" | Write-Host}}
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
    $saved=$body -match 'AB_SESSION_PNP_SAVED True'
    $repeat=$body -match 'AB_REPEAT_CLEAN_NOOP True'
    $foreignRejected=$body -match 'AB_FOREIGN_ID_REJECTED True'
    $missingRejected=$body -match 'AB_MISSING_ID_REJECTED True'
    $foreignAfter=Get-PnpDevice -InstanceId $foreignId -ErrorAction SilentlyContinue
    $foreignAdapterAfter=Get-NetAdapter -Name $foreignName -IncludeHidden -ErrorAction SilentlyContinue
    $foreignPreserved=$null -ne $foreignAfter -and $foreignAfter.InstanceId -ieq $foreignId -and
        $null -ne $foreignAdapterAfter -and [guid]$foreignAdapterAfter.InterfaceGuid -eq $foreignGuid -and
        $foreignToken -cin $after.pnp -and $after.pnp.Count -eq $before.pnp.Count
    Write-PmtNote "APP_RESTORE=$appRestore ORDINARY_HTTPS=$ordinary EXACT_PNP_SAVED=$saved REPEAT_NOOP=$repeat WRONG_ID_REJECTED=$foreignRejected MISSING_ID_REJECTED=$missingRejected FOREIGN_PRESERVED=$foreignPreserved"
    $scenarioProved=if($Scenario -eq 'fault'){
        $body -match 'AB_CONTROLLED_FAULT expected=True confirmed=True' -and $body -match 'helper=stand-fault-confirmed' -and
            $body -match 'STAND_CONTROLLED_XRAY_EXIT_AFTER_WINTUN' -and $body -notmatch 'AB_UI Connected'
    }else{
        $body -match 'AB_UI Connected proof=True' -and $body -match 'AB_INDEPENDENT_HTTPS True' -and $body -match 'AB_CONTROLLED_FAULT expected=False confirmed=False'
    }
    $stackProved=$body -match "tcp_stack=gvisor"
    $expected=if($env:PMT_AB_WINTUN_FALLBACK -eq '1'){'wintun'}else{'tap'}
    $deviceProved=$body -match "device=$expected"
    Write-PmtNote "SELECTED_DEVICE=$expected PROVED=$deviceProved"
    Write-PmtNote "GVisor_TCP_SELECTED=$stackProved"
    $pass=$deviceProved -and $stackProved -and $gateProved -and $scenarioProved -and $appRestore -and $ordinary -and $saved -and $repeat -and $foreignRejected -and $missingRejected -and $foreignPreserved -and $r -and $d -and $m -and $a -and $n -and $ownRemaining -eq 0 -and $p.ExitCode -eq 0
    Write-PmtNote "SCENARIO_PROVED=$scenarioProved INDEPENDENT_RESTORE=$($r -and $d -and $m -and $a -and $n -and $ownRemaining -eq 0) ACCEPTED=$pass"
    Get-ChildItem $out -Filter '*.txt' | Where-Object {$_.Name -in @('B.txt','AB-summary.txt','NETWORK-ROLLBACK.txt')} | ForEach-Object {Write-Host "== $($_.Name) ==";Get-Content -LiteralPath $_.FullName}
    if(!$pass){throw 'Rollback or required proof not confirmed; no package'}
}
finally {
    if($wfpRule){Remove-NetFirewallRule -Name $wfpRule -ErrorAction Stop;Write-PmtNote 'WFP004_OWN_RULE_REMOVED_IN_FINALLY=True'}
    Remove-Item Env:\PMT_AB_ROLLBACK_MODE,Env:\PMT_AB_ROLLBACK_GATE,Env:\PMT_AB_FOREIGN_PNP -ErrorAction SilentlyContinue
    if($foreignHandle -ne [IntPtr]::Zero){
        [PmtForeignWintun]::WintunCloseAdapter($foreignHandle)
        Write-PmtNote 'FOREIGN_FIXTURE_HANDLE_CLOSED_AFTER_CHECKS (stand only)'
    }
}

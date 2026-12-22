$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
$base=$PSScriptRoot
$out=Join-Path $env:RUNNER_TEMP 'network-doctor'
$bundle=Join-Path $out 'package'
$dest=Join-Path $out 'extracted smoke test'
$delivery=Join-Path $out 'deliver'
New-Item -ItemType Directory -Force $bundle,$dest,$delivery | Out-Null
$exe=Join-Path $bundle 'PomogatorNetworkDoctor.exe'
$csc=Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
& $csc /nologo /target:exe /platform:x64 /optimize+ /codepage:65001 /reference:System.ServiceProcess.dll /resource:"$base\Audit.ps1,Audit.ps1" /out:"$exe" "$base\Doctor.cs"
if($LASTEXITCODE -ne 0 -or -not(Test-Path $exe)){throw 'Build failed'}
Copy-Item "$base\README.ru.txt" $bundle
$zip=Join-Path $delivery 'Pomogator-Windows-Network-Doctor-0.1.0-win-x64.zip'
Compress-Archive -Path "$bundle\*" -DestinationPath $zip -CompressionLevel Optimal
$hash=(Get-FileHash $zip -Algorithm SHA256).Hash.ToLowerInvariant()
$size=(Get-Item $zip).Length
Write-Host "ZIP_SHA256=$hash ZIP_BYTES=$size"
"$hash  Pomogator-Windows-Network-Doctor-0.1.0-win-x64.zip" | Set-Content (Join-Path $delivery 'SHA256.txt') -Encoding ascii
Expand-Archive $zip -DestinationPath $dest
$app=Join-Path $dest 'PomogatorNetworkDoctor.exe'
if((Get-FileHash $app).Hash -ne (Get-FileHash $exe).Hash){throw 'EXE hash differs'}
$os=Get-CimInstance Win32_OperatingSystem
$admin=([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
Write-Host "STAND=$($os.Caption) version=$($os.Version) build=$($os.BuildNumber) elevated=$admin"
$log=Join-Path $delivery 'STAND.txt'
@("Windows: $($os.Caption) $($os.Version) build $($os.BuildNumber)", "commit=$env:GITHUB_SHA", "elevated=$admin","ZIP_SHA256=$hash","ZIP_BYTES=$size","ZIP extraction with Expand-Archive: PASS; EXE hash: PASS") | Set-Content $log -Encoding utf8
# Controlled PowerShell startup probe on CI only; contains no user/network input.
$probe=New-Object Diagnostics.ProcessStartInfo
$probe.FileName=Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe'
$probe.Arguments='-NoLogo -NoProfile -NonInteractive -InputFormat Text -OutputFormat Text -Command "$ProgressPreference=''SilentlyContinue''; & ([scriptblock]::Create([Console]::In.ReadToEnd()))"'
$probe.UseShellExecute=$false
$probe.CreateNoWindow=$true
$probe.RedirectStandardInput=$true
$probe.RedirectStandardOutput=$true
$probe.RedirectStandardError=$true
$probe.StandardOutputEncoding=[Text.Encoding]::UTF8
$probe.StandardErrorEncoding=[Text.Encoding]::UTF8
$pp=[Diagnostics.Process]::Start($probe)
$pp.StandardInput.Write("Write-Output 'CONTROL'; Write-Output 'STATUS=OK'")
$pp.StandardInput.Close()
$po=$pp.StandardOutput.ReadToEndAsync()
$pe=$pp.StandardError.ReadToEndAsync()
if(-not $pp.WaitForExit(10000)){$pp.Kill();throw 'controlled shell timeout'}
Write-Host "CONTROL_STDOUT=$($po.Result)"
# Raw stderr from a constant script, not from the audit. Inspect type/source.
Write-Host "CONTROL_STDERR=$($pe.Result)"
$pp.Dispose()
& $app --self-test
if($LASTEXITCODE -ne 0){throw 'self test failed'}
'Self-test: PASS'|Add-Content $log
function Snapshot {
  $a=[ordered]@{}
  $a.routes=@(Get-NetRoute -PolicyStore ActiveStore | ForEach-Object {"$($_.InterfaceIndex)|$($_.DestinationPrefix)|$($_.NextHop)|$($_.RouteMetric)|$($_.Protocol)"}|Sort-Object)
  $a.dns=@(Get-DnsClientServerAddress|ForEach-Object {"$($_.InterfaceIndex)|$($_.AddressFamily)|$($_.ServerAddresses -join ',')"}|Sort-Object)
  $a.ips=@(Get-NetIPAddress|ForEach-Object {"$($_.InterfaceIndex)|$($_.IPAddress)|$($_.PrefixLength)|$($_.SkipAsSource)"}|Sort-Object)
  $a.adapters=@(Get-NetAdapter -IncludeHidden|ForEach-Object {"$($_.InterfaceGuid)|$($_.ifIndex)|$($_.Status)|$($_.DriverVersion)"}|Sort-Object)
  $a.bindings=@(Get-NetAdapterBinding -Name '*' -IncludeHidden -AllBindings|ForEach-Object {"$($_.InterfaceDescription)|$($_.ComponentID)|$($_.Enabled)"}|Sort-Object)
  $a.ifconfig=@(Get-NetIPInterface|ForEach-Object {"$($_.InterfaceIndex)|$($_.AddressFamily)|$($_.NlMtu)|$($_.InterfaceMetric)|$($_.Forwarding)|$($_.WeakHostSend)|$($_.WeakHostReceive)|$($_.Dhcp)"}|Sort-Object)
  $a.serviceconfig=@(Get-CimInstance Win32_Service|Where-Object {$_.Name -in @('BFE','MpsSvc','WinDefend','nsi','RasMan','SharedAccess','Netman','Dnscache','Dhcp')}|ForEach-Object {"$($_.Name)|$($_.StartMode)|$($_.State)"}|Sort-Object)
  $a.firewall=@(Get-NetFirewallProfile|ForEach-Object {"$($_.Name)|$($_.Enabled)|$($_.DefaultInboundAction)|$($_.DefaultOutboundAction)"}|Sort-Object)
  $a.audit=@(& "$env:WINDIR\System32\auditpol.exe" /get /category:* /r)
  if($LASTEXITCODE -ne 0){throw 'audit state unavailable'}
  $a.catalog=@(& $app --native-winsock|Sort-Object)
  if($LASTEXITCODE -ne 0){throw 'catalog state unavailable'}
  $a.registry=@(foreach($k in @('Tcpip','Tcpip6','RasPppoe','SharedAccess','Winsock2')) {
    $p="HKLM:\SYSTEM\CurrentControlSet\Services\$k\Parameters"
    if(Test-Path $p){$x=Get-Item $p;foreach($n in ($x.GetValueNames()|Sort-Object)){if($x.GetValueKind($n) -in @([Microsoft.Win32.RegistryValueKind]::DWord,[Microsoft.Win32.RegistryValueKind]::QWord)){"$k|$n|$($x.GetValue($n))"}};$x.Close()}
  })
  try {
    $d=Get-MpComputerStatus -ErrorAction Stop
    $a.defender="$($d.AntivirusEnabled)|$($d.RealTimeProtectionEnabled)|$($d.AMServiceEnabled)"
  } catch {$a.defender='UNKNOWN'}
  return $a
}
$before=Snapshot
& $app --batch
if($LASTEXITCODE -ne 0){throw "Audit process exit $LASTEXITCODE"}
$after=Snapshot
foreach($k in $before.Keys){
  if((ConvertTo-Json -Compress -InputObject $before[$k] -Depth 4) -ne (ConvertTo-Json -Compress -InputObject $after[$k] -Depth 4)){throw "Baseline changed: $k"}
  $marker=if($k -eq 'defender' -and $before[$k] -eq 'UNKNOWN'){'UNKNOWN (not available)'}else{'PASS (equal)'}
  Write-Host "BASELINE $k $marker"
  "BASELINE $k $marker"|Add-Content $log
}
$reports=@(Get-ChildItem (Join-Path $dest 'RESULTS') -Filter 'NETWORK-DOCTOR-*.txt')
if($reports.Count -ne 1){throw 'Missing unique report'}
$report=Get-Content $reports[0].FullName -Raw -Encoding utf8
$failed=@()
$sections=@('SYSTEM','SERVICES','ADAPTERS','NDIS','TCPIP','REGISTRY','DRIVERS','ICS','RAS','WINSOCK','WFP','WFP_EVENTS')
foreach($s in $sections){
  if($report -notmatch "(?m)^\[$s\] UTC="){throw "Missing $s"}
  $m=[regex]::Match($report,"(?ms)^\[$s\].*?SECTION_END")
  if(-not $m.Success){throw "Missing end for $s"}
  $status=if($m.Value -match 'STATUS=UNKNOWN'){'UNKNOWN'}elseif($m.Value -match 'STATUS=OK'){'OK'}else{'MISSING'}
  Write-Host "SECTION $s $status"
  "SECTION $s $status"|Add-Content $log
  if($status -ne 'OK'){ foreach($line in ($m.Value -split "`r?`n"|Where-Object {$_ -match 'STATUS=UNKNOWN'})){Write-Host "DETAIL $s $line"} }
  if($s -in @('SYSTEM','SERVICES','ADAPTERS','NDIS','TCPIP','REGISTRY','DRIVERS','WINSOCK','WFP') -and $status -ne 'OK'){$failed+=$s}
}
if($failed.Count -gt 0){throw ('Required stand collectors failed: '+($failed -join ','))}
foreach($marker in @('visible_count=','base_tcp4=True','binding_count=','active_routes_count=','IP4_','UTC_END=')){
  if(-not $report.Contains($marker)){throw "Missing evidence $marker"}
}
if($report -match '(?i)vless://|https?://|\b(?:\d{1,3}\.){3}\d{1,3}\b(?!\.\d)'){
  # OS versions and driver versions may be four dotted numeric fields; actual address privacy tested separately.
  if($report -match '(?i)vless://|https?://|(?:address|next_hop|destination|dns)=\d+\.\d+\.\d+\.\d+'){throw 'Raw address/URL in report'}
}
Copy-Item $reports[0].FullName (Join-Path $delivery 'STAND-NETWORK-DOCTOR.txt')
"Result: PASS (one offline audit; no network request). ICS/RAS and Security event coverage may be UNKNOWN; no Win10/client PPPoE/TAP/Kaspersky reproduction."|Add-Content $log
Write-Host 'STAND_PASS'

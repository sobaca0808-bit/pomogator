# Read-only local inventory; executed from embedded resource, no script file written.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$WarningPreference = 'SilentlyContinue'
$VerbosePreference = 'SilentlyContinue'
[Console]::OutputEncoding = New-Object Text.UTF8Encoding($false)
$script:partial = $false
function D([string]$line) { Write-Output ("D|" + $line) }
function Missing([string]$why) {
  $script:partial = $true
  [Console]::WriteLine("STATUS=UNKNOWN " + $why)
}
function Meta($v) {
  if ($null -eq $v -or [string]::IsNullOrWhiteSpace([string]$v)) { return 'UNKNOWN' }
  $s = [string]$v
  if ($s.Length -gt 120 -or $s -match '[/\\:@\r\n]|\b\d{1,3}(\.\d{1,3}){3}\b') { return '[redacted]' }
  return ($s -replace '[^\p{L}\p{N}\p{M} ._()#-]','_')
}
function Addr($v) {
  if ($null -eq $v -or [string]::IsNullOrWhiteSpace([string]$v)) { return 'UNKNOWN' }
  $s = [string]$v
  $prefixLength = $null
  if ($s.Contains('/')) {
    $parts=$s.Split('/')
    if($parts.Count -ne 2 -or $parts[1] -notmatch '^[0-9]{1,3}$'){return 'UNKNOWN'}
    $s=$parts[0]; $prefixLength=[int]$parts[1]
  }
  if($s.Contains('%') -and $s -notmatch '^[^%]+%[0-9]{1,10}$'){return 'UNKNOWN'}
  $ip = $null
  if (-not [Net.IPAddress]::TryParse($s,[ref]$ip)) { return 'UNKNOWN' }
  $scope=[long]0
  if ([string]$ip.AddressFamily -eq 'InterNetwork') {
    $family=4; $maxPrefix=32
    if($s.Contains('%') -or $s -cne $ip.ToString()){return 'UNKNOWN'}
  } elseif ([string]$ip.AddressFamily -eq 'InterNetworkV6') {
    $family=6; $maxPrefix=128; $scope=[long]$ip.ScopeId
    if($scope -lt 0 -or $scope -gt 4294967295){return 'UNKNOWN'}
    if($s.Contains('%')){
      $zone=$s.Split('%')[1]
      if([long]$zone -gt 4294967295 -or [long]$zone -ne $scope){return 'UNKNOWN'}
    }
  } else { return 'UNKNOWN' }
  $prefix=''
  if($null -ne $prefixLength){if($prefixLength -gt $maxPrefix){return 'UNKNOWN'};$prefix='/'+[string]$prefixLength}
  if ($family -eq 4 -and $ip.Equals([Net.IPAddress]::Any)) { return 'ANY4'+$prefix }
  if ($family -eq 6 -and $scope -eq 0 -and $ip.Equals([Net.IPAddress]::IPv6Any)) { return 'ANY6'+$prefix }
  # The HMAC input includes family and IPv6 zone identity; no raw address/scope output.
  $payload=[byte[]](@([byte]$family)+@($ip.GetAddressBytes()))
  if($family -eq 6){$payload=[byte[]](@($payload)+@([BitConverter]::GetBytes([long]$scope)))}
  $keyBytes=[Convert]::FromBase64String($env:PMT_DOCTOR_KEY)
  if($keyBytes.Length -ne 32){[Array]::Clear($keyBytes,0,$keyBytes.Length);throw 'invalid session key length'}
  $h = $null
  try {
    $h=New-Object Security.Cryptography.HMACSHA256
    $h.Key=$keyBytes
    $hash=[BitConverter]::ToString($h.ComputeHash($payload)).Replace('-','').Substring(0,20)
    $label=if([Net.IPAddress]::IsLoopback($ip)){'LOOPBACK'}else{'IP'}
    return ($label+$family+'_'+$hash+$prefix)
  } finally { if($null -ne $h){$h.Dispose()};[Array]::Clear($keyBytes,0,$keyBytes.Length) }
}
function Ver($v) { if([string]$v -match '^\d{1,8}(\.\d{1,8}){1,4}$'){[string]$v}else{Meta $v} }
function V($v) { if($null -eq $v){'UNKNOWN'} else {Meta $v} }
function Limit($values,[int]$max,[string]$label) {
  if (@($values).Count -gt $max) { Missing "$label capped at $max" }
  $values | Select-Object -First $max
}
# Map network adapter GUID/description internally, never emit names or GUIDs.
function AdapterMap {
  @(Get-NetAdapter -IncludeHidden -ErrorAction Stop)
}
function IfForDesc($adapters,$desc) {
  $a=@($adapters | Where-Object {$_.InterfaceDescription -eq $desc})
  if($a.Count -eq 1){return [string]$a[0].ifIndex}
  return 'UNKNOWN'
}
function NumericReg([string]$path,[string[]]$names,[string]$label) {
  if (-not (Test-Path -LiteralPath $path -ErrorAction Stop)) { D "$label key=ABSENT"; return }
  $k=Get-Item -LiteralPath $path -ErrorAction Stop
  try {
    foreach($n in $names) {
      if($k.GetValueNames() -notcontains $n){D "$label $n=ABSENT(default not inferred)";continue}
      $kind=$k.GetValueKind($n)
      if([string]$kind -notin @('DWord','QWord')){D "$label $n kind=$kind value=UNKNOWN(non-numeric)";continue}
      D "$label $n kind=$kind value=$($k.GetValue($n))"
    }
  } finally { $k.Close() }
}
try {
  switch ($env:PMT_DOCTOR_SECTION) {
    SYSTEM {
      $os=Get-CimInstance Win32_OperatingSystem
      $cv=Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
      D "OS=$(Meta $os.Caption) version=$(Ver $os.Version) build=$(Meta $os.BuildNumber) UBR=$(V $cv.UBR) release=$(Meta $cv.DisplayVersion)"
      D "arch=$(Meta $os.OSArchitecture) PowerShell=$($PSVersionTable.PSVersion)"
    }
    SERVICES {
      $wanted=@('BFE','MpsSvc','WinDefend','wscsvc','RpcSs','nsi','NlaSvc','netprofm','Netman','Dnscache','Dhcp','iphlpsvc','NcbService','RasMan','RasAuto','RemoteAccess','SharedAccess','Wcmsvc','WlanSvc','Tcpip','Tcpip6','AFD','Ndis','nsiproxy','RasPppoe','wfplwfs','klim6','tap0901','wintun')
      $services=@(Get-CimInstance Win32_Service)
      $drivers=@(Get-CimInstance Win32_SystemDriver)
      foreach($n in $wanted) {
        $r=@(($services+$drivers)|Where-Object {$_.Name -eq $n})
        if($r.Count -eq 1){D "$n state=$(V $r[0].State) start=$(V $r[0].StartMode) exit=$(V $r[0].ExitCode)"}
        elseif($r.Count -eq 0){D "$n not enumerated (may be absent)"}
        else {Missing "$n duplicate service record"}
      }
      D 'Stopped/manual services can be normal; no automatic diagnosis.'
    }
    ADAPTERS {
      $a=AdapterMap
      D "NDIS adapters including hidden count=$($a.Count)"
      foreach($x in (Limit $a 500 'adapters')) {
        D "IF=$($x.ifIndex) description=$(Meta $x.InterfaceDescription) status=$(V $x.Status) media=$(V $x.MediaType) physical=$(V $x.HardwareInterface) driver=$(Ver $x.DriverVersion) speed=$(V $x.LinkSpeed)"
      }
      $nip=@([Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces())
      foreach($x in (Limit $nip 500 'IP interfaces')) {
        $i4=$null; $i6=$null
        try{$i4=$x.GetIPProperties().GetIPv4Properties().Index}catch{Missing 'IPv4 interface properties unavailable'}
        try{$i6=$x.GetIPProperties().GetIPv6Properties().Index}catch{Missing 'IPv6 interface properties unavailable'}
        D "IP interface IF4=$(V $i4) IF6=$(V $i6) type=$($x.NetworkInterfaceType) state=$($x.OperationalStatus)"
      }
    }
    NDIS {
      $a=AdapterMap
      $b=@(Get-NetAdapterBinding -Name '*' -IncludeHidden -AllBindings)
      D "binding_count=$($b.Count)"
      foreach($x in (Limit $b 2000 'bindings')) {
        D "IF=$(IfForDesc $a $x.InterfaceDescription) component=$(Meta $x.ComponentID) enabled=$(V $x.Enabled) label=$(Meta $x.DisplayName)"
      }
      $props=@('*IPChecksumOffloadIPv4','*TCPChecksumOffloadIPv4','*TCPChecksumOffloadIPv6','*UDPChecksumOffloadIPv4','*UDPChecksumOffloadIPv6','*LsoV2IPv4','*LsoV2IPv6','*RscIPv4','*RscIPv6','*RSS','*JumboPacket','*FlowControl','*EncapsulatedPacketTaskOffload')
      try {
        $p=@(Get-NetAdapterAdvancedProperty -Name '*' -IncludeHidden -AllProperties | Where-Object {$props -contains $_.RegistryKeyword})
        foreach($x in (Limit $p 1000 'offload properties')) {
          $v=@($x.RegistryValue | ForEach-Object { if(([string]$_) -match '^-?\d{1,12}$'){[string]$_}else{'UNKNOWN'} })
          D "IF=$(IfForDesc $a $x.InterfaceDescription) offload=$($x.RegistryKeyword) value=$($v -join ',')"
        }
      } catch {Missing ('adapter advanced properties '+$_.Exception.GetType().Name)}
      D 'No single component or offload setting proves a defect.'
    }
    TCPIP {
      $i=@(Get-NetIPInterface)
      foreach($x in (Limit $i 600 'IP interfaces')){
        D "IF=$($x.InterfaceIndex) family=$($x.AddressFamily) state=$(V $x.ConnectionState) MTU=$(V $x.NlMtu) metric=$(V $x.InterfaceMetric) auto_metric=$(V $x.AutomaticMetric) forwarding=$(V $x.Forwarding) weak_send=$(V $x.WeakHostSend) weak_receive=$(V $x.WeakHostReceive) DHCP=$(V $x.Dhcp)"
      }
      $a=@(Get-NetIPAddress)
      foreach($x in (Limit $a 800 'addresses')){
        D "IF=$($x.InterfaceIndex) address=$(Addr ($x.IPAddress+'/'+$x.PrefixLength)) origin=$($x.PrefixOrigin) state=$($x.AddressState) skip_source=$($x.SkipAsSource)"
      }
      $r=@(Get-NetRoute -PolicyStore ActiveStore)
      D "active_routes_count=$($r.Count)"
      foreach($x in (Limit $r 2000 'routes')){
        D "IF=$($x.InterfaceIndex) destination=$(Addr $x.DestinationPrefix) next_hop=$(Addr $x.NextHop) metric=$(V $x.RouteMetric) protocol=$(V $x.Protocol)"
      }
      $dns=@(Get-DnsClientServerAddress)
      foreach($x in (Limit $dns 600 'DNS')){
        $servers=@($x.ServerAddresses | ForEach-Object {Addr $_}) -join ','
        D "IF=$($x.InterfaceIndex) family=$(V $x.AddressFamily) dns=$servers"
      }
      try {
        foreach($x in @(Get-NetTCPSetting)){
          D "profile=$(Meta $x.SettingName) auto_tune=$(V $x.AutoTuningLevelLocal) congestion=$(V $x.CongestionProvider) ECN=$(V $x.EcnCapability) timestamps=$(V $x.Timestamps) initialRTO=$(V $x.InitialRtoMs) maxSYNretries=$(V $x.MaxSynRetransmissions)"
        }
        $x=Get-NetOffloadGlobalSetting
        D "global RSS=$(V $x.ReceiveSideScaling) RSC=$(V $x.ReceiveSegmentCoalescing) taskoffload=$(V $x.TaskOffload)"
      } catch {Missing ('TCP settings '+$_.Exception.GetType().Name)}
    }
    REGISTRY {
      NumericReg 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters' @('IPEnableRouter','EnablePMTUDiscovery','EnablePMTUBHDetect','Tcp1323Opts','TcpMaxDataRetransmissions','TcpTimedWaitDelay','DisableTaskOffload','EnableRSS','DefaultTTL','EnableICMPRedirect','GlobalMaxTcpWindowSize') 'Tcpip'
      NumericReg 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters' @('DisabledComponents','EnableICSIPv6') 'Tcpip6'
      NumericReg 'HKLM:\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters' @('EnableRebootPersistConnection','EnableICS') 'ICS'
      NumericReg 'HKLM:\SYSTEM\CurrentControlSet\Services\RasPppoe\Parameters' @('MaxFrameSize','MTU') 'RasPppoe'
      NumericReg 'HKLM:\SYSTEM\CurrentControlSet\Services\Winsock2\Parameters' @('Current_Protocol_Catalog','Current_NameSpace_Catalog') 'Winsock2'
      foreach($x in (Limit (AdapterMap) 500 'registry interfaces')){
        $g=[Guid]::Empty
        if([Guid]::TryParse([string]$x.InterfaceGuid,[ref]$g)){
          NumericReg ('HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\'+$g.ToString('B')) @('EnableDHCP','MTU','TcpAckFrequency','TCPNoDelay','TcpDelAckTicks','InterfaceMetric') "IF=$($x.ifIndex)"
        }
      }
      D 'ABSENT means not explicitly present, not necessarily incorrect. No catalog blobs or connection configuration exported.'
    }
    DRIVERS {
      $p=@(Get-CimInstance Win32_PnPSignedDriver -Filter "DeviceClass='NET' OR DeviceClass='NETSERVICE' OR DeviceClass='NETTRANS' OR DeviceClass='NETCLIENT'")
      D "network PnP signed-driver records=$($p.Count)"
      foreach($x in (Limit $p 800 'driver records')){
        D "device=$(Meta $x.DeviceName) class=$(Meta $x.DeviceClass) provider=$(Meta $x.DriverProviderName) version=$(Ver $x.DriverVersion) reported_signed=$(V $x.IsSigned) signer=$(Meta $x.Signer)"
      }
      $ds=@(Get-CimInstance Win32_SystemDriver | Where-Object {$_.Name -match '^(afd|tcpip6?|ndis|nsiproxy|wfplwfs|wfp|ras|tap|wintun|klim|kneps|netio|wan|npcap|ndiscap|pacer|vwififlt|vmswitch|vmnet|VBoxNet|mpsdrv|fwpkclnt)'})
      foreach($x in (Limit $ds 500 'system driver candidates')){
        D "service=$(Meta $x.Name) state=$(V $x.State) start=$(V $x.StartMode) error=$(V $x.ExitCode)"
      }
      D 'Reported signed is PnP metadata, not fresh cryptographic verification. Driver paths and device instance IDs omitted.'
    }
    ICS {
      $s=Get-Service -Name SharedAccess
      $n=Get-Service -Name Netman
      D "SharedAccess=$($s.Status) Netman=$($n.Status)"
      if($s.Status -ne 'Running' -or $n.Status -ne 'Running'){Missing 'ICS COM query skipped: services not already running; no service activation'}
      else {
        $map=AdapterMap
        $ics=New-Object -ComObject HNetCfg.HNetShare
        try {
          $count=0
          foreach($con in $ics.EnumEveryConnection){
            $count++
            if($count -gt 400){Missing 'ICS enumeration limit';break}
            try {
              $cfg=$ics.INetSharingConfigurationForINetConnection($con)
              $props=$ics.NetConnectionProps($con)
              $id=[Guid]::Empty; $idx='UNKNOWN'
              if([Guid]::TryParse([string]$props.Guid,[ref]$id)){
                $match=@($map|Where-Object { [string]$_.InterfaceGuid -eq $id.ToString() -or [string]$_.InterfaceGuid -eq $id.ToString('B') })
                if($match.Count -eq 1){$idx=$match[0].ifIndex}
              }
              $enabled=$cfg.SharingEnabled
              $role=if($enabled){$cfg.SharingConnectionType}else{'not-shared'}
              D "ICS IF=$idx enabled=$enabled role=$role (0=public,1=private)"
            } catch {Missing ('ICS connection read '+$_.Exception.GetType().Name)}
          }
          D "ICS connections enumerated=$count"
        } finally { if($null -ne $ics){[void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($ics)} }
      }
    }
    WFP_EVENTS {
      D 'Existing Security event metadata only; audit not enabled or changed; ID 5152/5157 can require audit policy. No event payload exported.'
      try {
        $e=@(Get-WinEvent -FilterHashtable @{LogName='Security';Id=5152,5157;StartTime=(Get-Date).AddHours(-24)} -MaxEvents 301)
        if($e.Count -gt 300){Missing 'event sample capped at 300';$e=@($e|Select-Object -First 300)}
        foreach($id in @(5152,5157)) {
          $m=@($e|Where-Object {$_.Id -eq $id})
          D "id=$id sample_count=$($m.Count)"
          if($m.Count -gt 0){D "latest_utc=$($m[0].TimeCreated.ToUniversalTime().ToString('o'))"}
        }
      } catch {
        if($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*'){D 'No matching retained events during selected window';Missing 'audit availability UNKNOWN'}
        else {Missing ('Security log unavailable '+$_.Exception.GetType().Name)}
      }
      D 'No event is not evidence that no filter blocked a packet; no socket attribution.'
    }
    default { Missing 'invalid section' }
  }
} catch { Missing ('collector error '+$_.Exception.GetType().Name+' HResult='+$_.Exception.HResult) }
if (-not $script:partial) { Write-Output 'STATUS=OK' }

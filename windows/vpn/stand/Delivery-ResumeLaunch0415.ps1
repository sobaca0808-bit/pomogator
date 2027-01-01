param([Parameter(Mandatory=$true)][ValidateSet('Extract','Launch','Worker')][string]$Mode)
$ErrorActionPreference='Stop'
$root=(Get-Location).Path
$out=Join-Path $root 'delivery-report'
$dest=Join-Path $root 'explorer-vpn'
$exe=Join-Path $dest 'PomogatorVpn.exe'
$marker=Join-Path $out 'shell-worker.txt'
if($Mode -eq 'Worker'){
    # Ordinary shell launch, no RunAs or unblock. Only the exact publisher-confirmation can be approved by parent.
    try{
        'SHELL_CALL_ENTER' | Set-Content -LiteralPath $marker
        $p=Start-Process -FilePath $exe -WorkingDirectory $dest -PassThru
        "SHELL_CALL_RETURN PID=$($p.Id)" | Add-Content -LiteralPath $marker
        exit 0
    }catch{
        "SHELL_CALL_ERROR $($_.Exception.GetType().Name): $($_.Exception.Message)" | Add-Content -LiteralPath $marker
        exit 1
    }
}
Start-Transcript -Path (Join-Path $out "resume-$Mode.log") -Force
function Gate {
    Write-Host 'DEFENDER_STATUS_QUERY_BEGIN'
    # Retry only unavailable read-only Defender service queries, never a
    # returned disabled protection state or a detection.
    for($attempt=1;$attempt -le 6;$attempt++){
        try {
            $m=Get-MpComputerStatus -ErrorAction Stop
            $p=Get-MpPreference -ErrorAction Stop
            break
        } catch {
            if($attempt -eq 6 -or $_.Exception.Message -notmatch '0x800106ba'){throw}
            Write-Host "DEFENDER_QUERY_UNAVAILABLE retry=$attempt"
            Start-Sleep -Seconds 5
        }
    }
    if(!$m.RealTimeProtectionEnabled -or !$m.AntivirusEnabled -or !$m.OnAccessProtectionEnabled -or !$m.IoavProtectionEnabled -or $p.DisableIOAVProtection -or $p.DisableRealtimeMonitoring -or $p.DisableArchiveScanning -or !$p.DisableAutoExclusions -or $p.PUAProtection -ne 1){throw 'Protection gate lost'}
    foreach($name in @('ExclusionPath','ExclusionExtension','ExclusionProcess','ExclusionIpAddress')){if(@($p.$name|Where-Object {$_}).Count){throw "Defender exclusion present $name"}}
    $since=[DateTime]::Parse((Get-Content (Join-Path $out 'protected-start.txt') -Raw)).ToLocalTime()
    if(@(Get-MpThreatDetection|Where-Object {$_.InitialDetectionTime -ge $since}).Count){throw 'Defender recorded a detection since preflight'}
    Write-Host 'DEFENDER_STATUS_QUERY_PASS'
}
function Zone([string]$file){
    $z=Get-Content -LiteralPath $file -Stream Zone.Identifier -ErrorAction SilentlyContinue
    $m=@($z|Where-Object {$_ -match '^ZoneId=\d+$'})
    if($m.Count -eq 1){return $m[0]}else{return 'ZoneId=NOT_PRESENT_OR_UNKNOWN'}
}
$worker=$null
try{
    Gate
    $info=Get-Content (Join-Path $out 'runtime-package.json') -Raw | ConvertFrom-Json
    $zip=(Get-Content (Join-Path $out 'chrome-runtime-download-path.txt') -Raw).Trim()
    if((Get-FileHash -LiteralPath $zip).Hash.ToLowerInvariant() -ne $info.sha256){throw 'Chrome ZIP identity mismatch'}
    Write-Host "CHROME_ZIP_ZONE $(Zone $zip)"
    if($Mode -eq 'Extract'){
        if(Test-Path -LiteralPath $dest){throw 'Fresh destination required'}
        New-Item $dest -ItemType Directory | Out-Null
        $shell=New-Object -ComObject Shell.Application
        $source=$shell.NameSpace($zip)
        $target=$shell.NameSpace($dest)
        if(!$source -or !$target){throw 'Windows Explorer ZIP namespace unavailable'}
        Write-Host 'EXPLORER_COPYHERE_BEGIN'
        $target.CopyHere($source.Items(),0)
        Write-Host 'EXPLORER_COPYHERE_RETURN'
        $end=(Get-Date).AddSeconds(120)
        do{
            Start-Sleep -Seconds 2
            $n=@(Get-ChildItem -LiteralPath $dest -File -Recurse).Count
            if($n -eq [int]$info.files){break}
        }while((Get-Date) -lt $end)
        if($n -ne [int]$info.files){throw "Explorer extraction incomplete $n/$($info.files)"}
        $count=0
        foreach($line in Get-Content (Join-Path $dest 'SHA256SUMS.txt')){
            if($line -notmatch '^([0-9a-fA-F]{64})  (.+)$'){throw 'Invalid manifest'}
            $h=$Matches[1];$rel=$Matches[2]
            if((Get-FileHash -LiteralPath (Join-Path $dest $rel)).Hash -ne $h){throw "Explorer file hash mismatch $rel"}
            $count++
        }
        if($count -ne [int]$info.files-1){throw 'Manifest count mismatch'}
        if($info.filename -ne 'PomogatorVpn-0.4.18-win-x64.zip'){throw 'ZIP version mismatch'}
        foreach($file in @($exe,(Join-Path $dest 'PomogatorVpn.dll'))){
            $v=[Diagnostics.FileVersionInfo]::GetVersionInfo($file)
            if($v.ProductVersion -notmatch '^0\.4\.18(?:[.+-]|$)' -or $v.FileVersion -notmatch '^0\.4\.18(?:[.+-]|$)'){throw "Extracted version mismatch $file $($v.ProductVersion) $($v.FileVersion)"}
            Write-Host "EXTRACTED_VERSION $([IO.Path]::GetFileName($file)) product=$($v.ProductVersion) file=$($v.FileVersion)"
        }
        Write-Host "EXPLORER_EXTRACT PASS $n files, $count manifest hashes equal; EXE $(Zone $exe)"
        Gate
        return
    }
    # This is a new bounded process on a disposable Windows VM, not the user's PC.
    $session=(Get-Process -Id $PID).SessionId
    Write-Host "DESKTOP session=$session interactive=$([Environment]::UserInteractive) ExplorerSessions=$(@(Get-Process explorer -ErrorAction SilentlyContinue|ForEach-Object {$_.SessionId}) -join ',')"
    if($session -eq 0 -or ![Environment]::UserInteractive){throw 'Interactive Windows desktop unavailable; shell launch not confirmed'}
    $pol=Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' -ErrorAction SilentlyContinue
    $shellPol=Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer' -ErrorAction SilentlyContinue
    Write-Host "SMARTSCREEN policy EnableSmartScreen=$($pol.EnableSmartScreen) ShellSmartScreenLevel=$($pol.ShellSmartScreenLevel) ExplorerSmartScreenEnabled=$($shellPol.SmartScreenEnabled)"
    if($pol.EnableSmartScreen -eq 0 -or $shellPol.SmartScreenEnabled -eq 'Off'){throw 'Explicit SmartScreen disabled; no launch'}
    if(@(Get-Process PomogatorVpn -ErrorAction SilentlyContinue).Count){throw 'Preexisting Pomogator process; no launch'}
    Write-Host "EXE_SHA256 $((Get-FileHash -LiteralPath $exe).Hash) EXE_ZONE $(Zone $exe)"
    $sig=Get-AuthenticodeSignature -LiteralPath $exe
    Write-Host "APPHOST_AUTHENTICODE=$($sig.Status) PUBLISHER=$($sig.SignerCertificate.Subject)"
    Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;
public static class StandWindows {
    public delegate bool EnumProc(IntPtr h, IntPtr p);
    [DllImport("user32.dll")] public static extern bool EnumWindows(EnumProc cb, IntPtr p);
    [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr h);
    [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
    [DllImport("user32.dll",CharSet=CharSet.Unicode)] public static extern int GetWindowText(IntPtr h, StringBuilder t, int c);
    [DllImport("user32.dll",CharSet=CharSet.Unicode)] public static extern int GetClassName(IntPtr h, StringBuilder t, int c);
    [DllImport("kernel32.dll",SetLastError=true)] public static extern bool GetExitCodeProcess(IntPtr hProcess,out uint code);
    public static string[] List() {
        var list=new List<string>();
        EnumWindows((h,p)=>{if(IsWindowVisible(h)){
            uint pid;GetWindowThreadProcessId(h,out pid);
            var title=new StringBuilder(512);var cls=new StringBuilder(128);
            GetWindowText(h,title,title.Capacity);GetClassName(h,cls,cls.Capacity);
            list.Add(pid+"|"+cls.ToString()+"|"+h.ToInt64()+"|"+title.ToString());
        } return true;},IntPtr.Zero);return list.ToArray();
    }
}
'@
    $psi=[System.Diagnostics.ProcessStartInfo]::new()
    $psi.FileName=(Get-Process -Id $PID).Path
    $psi.UseShellExecute=$false # only the monitor worker, NOT the VPN
    $psi.WorkingDirectory=$root
    foreach($arg in @('-NoProfile','-File',$PSCommandPath,'-Mode','Worker')){$psi.ArgumentList.Add($arg)}
    if((Get-FileHash -LiteralPath $exe).Hash -ne $info.apphost_sha256 -or $sig.Status -ne 'NotSigned' -or (Zone $exe) -ne 'ZoneId=3'){throw 'Exact unsigned apphost or retained MOTW identity not verified'}
    Write-Host 'SHELL_WORKER_START'
    $worker=[System.Diagnostics.Process]::Start($psi)
    $end=(Get-Date).AddSeconds(85)
    $app=$null
    $last=''
    $approved=$false
    do{
        Start-Sleep -Seconds 2
        $rows=@()
        $warn=@()
        $standard=@()
        foreach($row in [StandWindows]::List()){
            $parts=$row.Split('|',4)
            $proc=Get-Process -Id ([int]$parts[0]) -ErrorAction SilentlyContinue
            if(!$proc){continue}
            if($proc.ProcessName -in @('PomogatorVpn','smartscreen','consent','OpenWith') -or $parts[3] -match 'SmartScreen|protected your PC|Open File - Security Warning|User Account Control|Windows Security|Security Warning'){
                $rows+= "$($proc.ProcessName)|$($parts[1])|$($parts[3])"
                if($proc.ProcessName -in @('smartscreen','consent','OpenWith') -or $parts[3] -match 'SmartScreen|protected your PC|Open File - Security Warning|User Account Control|Windows Security|Security Warning'){
                    $warn+=$rows[-1]
                    if($proc.Id -eq $worker.Id -and $parts[1] -eq '#32770' -and $parts[3] -eq 'Open File - Security Warning'){$standard+=@{Handle=[long]$parts[2];Pid=$proc.Id}}
                }
            }
        }
        $progress=if(Test-Path -LiteralPath $marker){(Get-Content -LiteralPath $marker -Raw).Trim()}else{'worker marker not yet present'}
        $report=($rows -join '; ')+" worker=$progress"
        if($last -ne $report){Write-Host "LAUNCH_OBSERVED $report";$last=$report}
        if($warn.Count){
            if($approved -or $warn.Count -ne 1 -or $standard.Count -ne 1 -or $progress -ne 'SHELL_CALL_ENTER'){throw 'Actual/unknown protection dialog, repeated warning or block; stop'}
            Gate
            # This is the explicitly authorized plain Run/Cancel publisher confirmation,
            # only if its visible text and exact path prove that classification.
            & "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -File (Join-Path $root 'windows/vpn/stand/Confirm-013StandardLaunch.ps1') -WorkerPid $worker.Id -WindowHandle $standard[0].Handle -ExpectedExe $exe -ExpectedSha $info.apphost_sha256
            if($LASTEXITCODE -ne 0){throw 'Confirmation not conclusively classified; stop'}
            $approved=$true
            Gate
        }
        $apps=@(Get-Process PomogatorVpn -ErrorAction SilentlyContinue|Where-Object {$_.SessionId -eq $session -and $_.Path -eq $exe})
        if($apps.Count -gt 1){throw 'More than one target process'}
        if($apps.Count -eq 1 -and $apps[0].MainWindowHandle -ne 0 -and $apps[0].MainWindowTitle -match 'ПОМОГАТОР VPN 0\.4\.18.*TAP / Wintun'){
            $app=$apps[0];break
        }
        if($worker.HasExited -and $worker.ExitCode -ne 0){throw "Shell worker failed: $progress"}
    }while((Get-Date) -lt $end)
    if(!$app){throw 'No verified main window before deadline; shell may be awaiting security UI or desktop unavailable'}
    Write-Host "APP_WINDOW PASS title=$($app.MainWindowTitle) PID=$($app.Id) exact_path=$($app.Path -eq $exe)"
    # Ordinary Windows PowerShell UI Automation, targeting only verified VPN window and its Save As dialog.
    $reportPath=Join-Path $out 'version-export.txt'
    & "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -File (Join-Path $root 'windows/vpn/stand/recovery015/Verify-RecoveryUi.ps1') -TargetPid $app.Id -ExpectedExe $exe -ReportPath $reportPath -JournalPath (Join-Path $out 'version-journal.txt')
    if($LASTEXITCODE -ne 0){throw 'Version UI/journal/export check failed'}
    # Retain a live process handle before closing. A Get-Process object
    # may expose a null ExitCode after exit; do not treat null as zero.
    $tracked=[System.Diagnostics.Process]::GetProcessById($app.Id)
    try{
        $ownedHandle=$tracked.Handle
        if($ownedHandle -eq [IntPtr]::Zero -or $tracked.MainModule.FileName -ne $exe){throw 'Exact exit-tracking handle unavailable'}
        if(!$tracked.CloseMainWindow()){throw 'Normal close not accepted'}
        if(!$tracked.WaitForExit(20000)){throw 'Normal close not confirmed'}
        [uint32]$code=0
        if(![StandWindows]::GetExitCodeProcess($ownedHandle,[ref]$code)){throw 'Native exit code unavailable; no assumption'}
        Write-Host "APP_EXIT_CODE $code"
        if($code -ne 0){throw "Unexpected ordinary app exit $code"}
    }finally{$tracked.Dispose()}
    Write-Host 'APP_CLOSED PASS'
    Gate
    Write-Host "EXACT_ZIP_ORDINARY_LAUNCH PASS plain_confirmation=$approved"
}catch{Write-Host "BLOCKER $($_.Exception.Message)";throw}
finally{
    # Only stop our diagnostic worker if the ordinary shell call never returned.
    # Never interact with unknown/blocking security UI; no forced VPN or Xray termination.
    if($worker -and !$worker.HasExited){$worker.Kill();$worker.WaitForExit(5000)|Out-Null;Write-Host 'OWN_DIAGNOSTIC_WORKER_STOPPED'}
    Stop-Transcript
}



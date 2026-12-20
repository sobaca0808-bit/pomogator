$ErrorActionPreference='Stop'
$root=(Get-Location).Path
$out=Join-Path $root 'delivery-report'
Start-Transcript -Path (Join-Path $out 'explorer-launch.log') -Force
$process=$null
try{
 $status=Get-MpComputerStatus
 if(!$status.RealTimeProtectionEnabled -or !$status.AntivirusEnabled){throw 'Protection gate lost'}
 if(!(Test-Path (Join-Path $out 'chrome-download-path.txt'))){throw 'No successful Chrome download; will not launch alternate copy'}
 $outer=(Get-Content (Join-Path $out 'chrome-download-path.txt') -Raw).Trim()
 if((Get-FileHash $outer).Hash.ToLowerInvariant() -ne '7b133463071cfc333eb2f32f015ba760a2ad29b9048680c39f990f04c0db94db'){throw 'Original archive mismatch'}
 $shell=New-Object -ComObject Shell.Application
 function NativeExpand([string]$zip,[string]$dest,[int]$count){
    New-Item $dest -ItemType Directory -Force | Out-Null
    $source=$shell.NameSpace($zip)
    $target=$shell.NameSpace($dest)
    if(!$source -or !$target){throw 'Windows Explorer ZIP namespace unavailable'}
    $target.CopyHere($source.Items(),0)
    $end=(Get-Date).AddSeconds(120)
    do{
       Start-Sleep -Seconds 2
       $n=@(Get-ChildItem -LiteralPath $dest -File -Recurse).Count
       if($n -eq $count){break}
    }while((Get-Date) -lt $end)
    if($n -ne $count){throw "Explorer extraction incomplete $n/$count"}
 }
 $stage=Join-Path $root 'explorer-outer'
 NativeExpand $outer $stage 2
 $inner=Join-Path $stage 'PomogatorVpn-0.4.8-B-rollback-win-x64.zip'
 if((Get-FileHash $inner).Hash.ToLowerInvariant() -ne '9528bd2d0a456b00834f6ccfae95557ff669aa12636ed0c7f6763366b76e838c'){throw 'Inner mismatch'}
 $dest=Join-Path $root 'explorer-vpn'
 NativeExpand $inner $dest 511
 foreach($line in Get-Content (Join-Path $dest 'SHA256SUMS.txt')){
    if($line -notmatch '^([0-9a-fA-F]{64})  (.+)$'){throw 'Invalid manifest'}
    $h=$Matches[1];$rel=$Matches[2]
    if((Get-FileHash -LiteralPath (Join-Path $dest $rel)).Hash -ne $h){throw "Explorer file hash mismatch $rel"}
 }
 Write-Host 'EXPLORER_EXTRACT PASS 511 files; all manifest hashes equal'
 $exe=Join-Path $dest 'PomogatorVpn.exe'
 $status=Get-MpComputerStatus
 if(!$status.RealTimeProtectionEnabled -or !$status.AntivirusEnabled){throw 'Protection gate lost'}
 # No elevated override or SmartScreen bypass. Launch using normal shell association.
 $process=Start-Process -FilePath $exe -WorkingDirectory $dest -PassThru
 $end=(Get-Date).AddSeconds(45)
 do{
    Start-Sleep -Seconds 2;$process.Refresh()
    if($process.HasExited){throw "Application quit before window, exit=$($process.ExitCode)"}
    if($process.MainWindowHandle -ne 0){break}
 }while((Get-Date) -lt $end)
 if($process.MainWindowHandle -eq 0){throw 'Application window not confirmed'}
 Write-Host "APP_WINDOW PASS title=$($process.MainWindowTitle) PID=$($process.Id)"
 # No Connect, no credentials. Close normally.
 if(!$process.CloseMainWindow()){throw 'Normal close not accepted'}
 if(!$process.WaitForExit(20000)){throw 'Normal close not confirmed'}
 $process=$null
 Write-Host 'APP_CLOSED PASS'
 if(!(Get-MpComputerStatus).RealTimeProtectionEnabled){throw 'Protection not active after launch'}
}catch{Write-Host "BLOCKER $($_.Exception.Message)";throw}
finally{
 # Do not force any process of the network stack or change network settings.
 Stop-Transcript
}

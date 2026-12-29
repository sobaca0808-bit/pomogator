param([Parameter(Mandatory=$true)][int]$WorkerPid,[Parameter(Mandatory=$true)][long]$WindowHandle,[Parameter(Mandatory=$true)][string]$ExpectedExe,[Parameter(Mandatory=$true)][string]$ExpectedSha)
$ErrorActionPreference='Stop'
# Explicitly limited to the ordinary attachment-publisher confirmation for the
# known test worker in the disposable VM. Never respond to SmartScreen,
# security blocks, antivirus, UAC, or unknown dialogs. No registry/policy/ADS changes.
Add-Type -AssemblyName UIAutomationClient
Add-Type -AssemblyName UIAutomationTypes
$dlg=[System.Windows.Automation.AutomationElement]::FromHandle([IntPtr]$WindowHandle)
if($dlg.Current.ProcessId -ne $WorkerPid -or $dlg.Current.ClassName -ne '#32770' -or $dlg.Current.Name -ne 'Open File - Security Warning'){throw 'Not exact ordinary shell confirmation'}
$worker=Get-Process -Id $WorkerPid
if($worker.ProcessName -ne 'pwsh' -or $worker.SessionId -eq 0){throw 'Wrong dialog owner'}
if((Get-FileHash -LiteralPath $ExpectedExe -Algorithm SHA256).Hash -ne $ExpectedSha){throw 'EXE hash mismatch'}
if((Get-AuthenticodeSignature -LiteralPath $ExpectedExe).Status -ne 'NotSigned'){throw 'Not merely unsigned; signature status unexpected'}
$zone=Get-Content -LiteralPath $ExpectedExe -Stream Zone.Identifier -ErrorAction Stop
if($zone -notcontains 'ZoneId=3'){throw 'Internet zone not verified'}
$AE=[System.Windows.Automation.AutomationElement]
$all=@($dlg.FindAll([System.Windows.Automation.TreeScope]::Descendants,[System.Windows.Automation.Condition]::TrueCondition))
$lines=@($dlg.Current.Name)
foreach($e in $all){
  $lines+=([string]$e.Current.Name)
  $vp=$null
  if($e.TryGetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern,[ref]$vp)){$lines+=([string]$vp.Current.Value)}
}
$prompt=($lines | Where-Object {$_} | Select-Object -Unique) -join "`n"
Write-Host "ORDINARY_SHELL_DIALOG_BEGIN`n$prompt`nORDINARY_SHELL_DIALOG_END"
if($prompt -match '(?i)SmartScreen|protected your PC|Run anyway|blocked|malware|virus|administrator has|policy prevents|threat detected|unwanted app|unsafe app'){throw 'Actual/possible block; stop'}
if($prompt -notmatch '(?i)publisher could not be verified' -or $prompt -notmatch '(?i)Unknown Publisher' -or $prompt -notmatch '(?i)are you sure you want to run this software|do you want to run this file'){throw 'Unclassified dialog; stop'}
# Windows abbreviates both Name and From in this normal attachment dialog.
# Accept only if the two displayed pieces conclusively cover the entire
# exact canonical path, with a nonempty overlapping portion. No merely
# matching basename or guessing what is hidden by the ellipses.
$visible=@($prompt -split "`n")
$nameIndexes=@(for($i=0;$i -lt $visible.Count-1;$i++){if($visible[$i] -ceq 'Name:'){$i}})
$fromIndexes=@(for($i=0;$i -lt $visible.Count-1;$i++){if($visible[$i] -ceq 'From:'){$i}})
if($nameIndexes.Count -ne 1 -or $fromIndexes.Count -ne 1){throw 'Name/From fields ambiguous'}
$nameText=$visible[$nameIndexes[0]+1]
$fromText=$visible[$fromIndexes[0]+1]
$path=[IO.Path]::GetFullPath($ExpectedExe)
$cmp=[StringComparison]::OrdinalIgnoreCase
if([string]::Equals($nameText,$path,$cmp) -or [string]::Equals($fromText,$path,$cmp)){
    Write-Host 'DIALOG_PATH_PROOF full expected path visible'
}else{
    if(!$nameText.StartsWith('...') -or !$fromText.EndsWith('...')){throw 'Path abbreviation not as expected'}
    $suffix=$nameText.Substring(3)
    $prefix=$fromText.Substring(0,$fromText.Length-3)
    if($suffix.Contains('...') -or $prefix.Contains('...') -or !$path.StartsWith($prefix,$cmp) -or !$path.EndsWith($suffix,$cmp) -or $prefix.Length+$suffix.Length -le $path.Length){throw 'Abbreviated paths do not prove full exact target'}
    $overlap=$prefix.Length+$suffix.Length-$path.Length
    if(![string]::Equals($prefix.Substring($prefix.Length-$overlap),$suffix.Substring(0,$overlap),$cmp)){throw 'Displayed path overlap mismatch'}
    $reconstructed=$prefix+$suffix.Substring($overlap)
    if(![string]::Equals($reconstructed,$path,$cmp)){throw 'Reconstructed path mismatch'}
    Write-Host "DIALOG_PATH_PROOF complementary exact displayed ranges cover full path; overlap=$overlap"
}
$run=@($all|Where-Object {$_.Current.ControlType -eq [System.Windows.Automation.ControlType]::Button -and $_.Current.Name -match '^&?Run$'})
$cancel=@($all|Where-Object {$_.Current.ControlType -eq [System.Windows.Automation.ControlType]::Button -and $_.Current.Name -eq 'Cancel'})
if($run.Count -ne 1 -or $cancel.Count -ne 1 -or !$run[0].Current.IsEnabled){throw 'Plain Run/Cancel buttons not uniquely present'}
if($dlg.Current.ProcessId -ne $WorkerPid -or $dlg.Current.Name -ne 'Open File - Security Warning' -or (Get-FileHash -LiteralPath $ExpectedExe).Hash -ne $ExpectedSha){throw 'Dialog/file changed'}
Write-Host 'ORDINARY_UNSIGNED_CONFIRMATION verified exact target and ordinary Run/Cancel; checkbox left unchanged'
$run[0].GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern).Invoke()
Write-Host 'ORDINARY_UNSIGNED_CONFIRMATION RUN_INVOKED_ONCE'

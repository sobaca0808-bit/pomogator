if ($env:GITHUB_ACTIONS -ne 'true') {throw 'Disposable runner only'}
Add-Type -AssemblyName UIAutomationClient,UIAutomationTypes
$root=[Windows.Automation.AutomationElement]::RootElement
function Get-Controls($parent) {
 $parent.FindAll([Windows.Automation.TreeScope]::Descendants,[Windows.Automation.Condition]::TrueCondition)
}
Start-Process "$env:windir\System32\rundll32.exe" -ArgumentList 'shell32.dll,Control_RunDLL inetcpl.cpl,,4'
Start-Sleep -Seconds 3
foreach ($w in $root.FindAll([Windows.Automation.TreeScope]::Children,[Windows.Automation.Condition]::TrueCondition)) {
 Write-Output "NATIVE_UI top $($w.Current.Name)"
 if ($w.Current.Name -notmatch 'Internet (Properties|Options)') {continue}
 foreach($c in Get-Controls $w) {
   Write-Output "NATIVE_UI $($c.Current.AutomationId) $($c.Current.ClassName) $($c.Current.Name)"
 }
 $w.GetCurrentPattern([Windows.Automation.WindowPattern]::Pattern).Close()
}

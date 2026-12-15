if ($env:GITHUB_ACTIONS -ne 'true' -or !$env:PMT_OFFLINE_BROADBAND) {throw 'Disposable runner only'}
$ErrorActionPreference='Stop'
Add-Type -AssemblyName UIAutomationClient,UIAutomationTypes
Add-Type -Namespace PMT -Name UI -MemberDefinition @'
[System.Runtime.InteropServices.DllImport("user32.dll")] public static extern IntPtr SendMessage(IntPtr hwnd,int message,IntPtr w,IntPtr l);
[System.Runtime.InteropServices.DllImport("user32.dll")] public static extern bool PostMessage(IntPtr hwnd,int message,IntPtr w,IntPtr l);
'@
$root=[Windows.Automation.AutomationElement]::RootElement
function Get-Controls($parent) {
 $parent.FindAll([Windows.Automation.TreeScope]::Descendants,[Windows.Automation.Condition]::TrueCondition)
}
function Get-WindowsList {
 $root.FindAll([Windows.Automation.TreeScope]::Children,[Windows.Automation.Condition]::TrueCondition)
}
function Find-Control($parent,$id) {
 (Get-Controls $parent | Where-Object {$_.Current.AutomationId -eq $id} | Select-Object -First 1).Current.NativeWindowHandle
}
function Send-Control($h,$m,$w,$l) { [PMT.UI]::SendMessage([IntPtr]$h,$m,[IntPtr]$w,[IntPtr]$l) }
function Click-Control($h) { [void][PMT.UI]::PostMessage([IntPtr]$h,245,[IntPtr]::Zero,[IntPtr]::Zero); Start-Sleep -Milliseconds 850 }
Start-Process "$env:windir\System32\rundll32.exe" -ArgumentList 'shell32.dll,Control_RunDLL inetcpl.cpl,,4'
Start-Sleep -Seconds 3
$panel=Get-WindowsList | Where-Object {$_.Current.Name -eq 'Internet Properties'} | Select-Object -First 1
if(!$panel){throw 'Missing panel'}
$tree=Find-Control $panel 1559
$count=(Send-Control $tree 0x1105 0 0).ToInt32()
Write-Output "NATIVE_UI count $count"
$item=Send-Control $tree 0x110A 0 0
for($i=0;$i -lt $count;$i++){
 [void](Send-Control $tree 0x110B 9 $item)
 Click-Control (Find-Control $panel 1457)
 $dialogs=@(Get-WindowsList)+@(Get-Controls $panel)
 foreach($d in $dialogs) {
   if($d.Current.ClassName -ne '#32770' -or $d.Current.Name -in @('Connections','Internet Properties','System Properties')){continue}
   Write-Output "NATIVE_UI dialog $($d.Current.Name)"
   foreach($c in Get-Controls $d){Write-Output "NATIVE_UI $($c.Current.AutomationId) $($c.Current.ClassName) $($c.Current.Name)"}
   Click-Control (Find-Control $d 2)
   break
 }
 $item=Send-Control $tree 0x110A 1 $item
}
Click-Control (Find-Control $panel 2)

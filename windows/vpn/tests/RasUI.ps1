if ($env:GITHUB_ACTIONS -ne 'true' -or !$env:PMT_OFFLINE_BROADBAND) {throw 'Disposable runner only'}
$ErrorActionPreference='Stop'
$target=$env:PMT_UI_TARGET
if($target -notin @($env:PMT_OFFLINE_BROADBAND,$env:PMT_UNICODE_BROADBAND) -or $target -notmatch '^PMT-.{5}-[0-9a-f]{32}$'){throw 'Invalid target'}
$done=$false
Add-Type -AssemblyName UIAutomationClient,UIAutomationTypes
Add-Type -Namespace PMT -Name UI -MemberDefinition @'
[System.Runtime.InteropServices.DllImport("user32.dll")] public static extern IntPtr SendMessage(IntPtr hwnd,int message,IntPtr w,IntPtr l);
[System.Runtime.InteropServices.DllImport("user32.dll")] public static extern bool PostMessage(IntPtr hwnd,int message,IntPtr w,IntPtr l);
[System.Runtime.InteropServices.DllImport("user32.dll",EntryPoint="SendMessageW",CharSet=System.Runtime.InteropServices.CharSet.Unicode)] public static extern IntPtr SetText(IntPtr hwnd,int message,IntPtr w,string value);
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
   if($d.Current.Name -ceq "$target settings"){
     $check=Find-Control $d 1570
     if((Send-Control $check 240 0 0).ToInt32() -ne 0){throw 'Already enabled'}
     Click-Control $check
     foreach($field in @(1460,1461)){
       $edit=[IntPtr](Find-Control $d $field)
       $value=if($field -eq 1460){'127.0.0.1'}else{'62004'}
       if([PMT.UI]::SetText($edit,12,[IntPtr]::Zero,$value) -eq [IntPtr]::Zero){throw "SetWindowText failed"}
     }
     Click-Control (Find-Control $d 1)
     $done=$true
   } else { Click-Control (Find-Control $d 2) }
   break
 }
 if($done){break}
 $item=Send-Control $tree 0x110A 1 $item
}
if(!$done){Click-Control (Find-Control $panel 2); throw 'Missing RAS dialog'}
Click-Control (Find-Control $panel 1)
Write-Output 'NATIVE_UI_RESULT OK clicked on named entry'

param([Parameter(Mandatory=$true)][int]$TargetPid,[Parameter(Mandatory=$true)][string]$ExpectedExe,[Parameter(Mandatory=$true)][string]$ReportPath,[Parameter(Mandatory=$true)][string]$JournalPath)
$ErrorActionPreference='Stop'
Add-Type -AssemblyName UIAutomationClient
Add-Type -AssemblyName UIAutomationTypes
$proc=Get-Process -Id $TargetPid
if($proc.Path -ne $ExpectedExe -or $proc.MainWindowHandle -eq 0){throw 'Wrong target for version UI check'}
$root=[System.Windows.Automation.AutomationElement]::RootElement
$main=[System.Windows.Automation.AutomationElement]::FromHandle($proc.MainWindowHandle)
$AE=[System.Windows.Automation.AutomationElement]
$desc=[System.Windows.Automation.TreeScope]::Descendants
function ByName([string]$name){return [System.Windows.Automation.PropertyCondition]::new($AE::NameProperty,$name)}
function ById([string]$id){return [System.Windows.Automation.PropertyCondition]::new($AE::AutomationIdProperty,$id)}
if($main.Current.Name -notmatch '^ПОМОГАТОР VPN 0\.4\.13.*TAP / Wintun'){throw 'Title version mismatch'}
$label=$main.FindFirst($desc,(ByName 'Версия 0.4.13'))
if(!$label){throw 'Version label 0.4.13 not found'}
Write-Host "VERSION_UI title=$($main.Current.Name) label=$($label.Current.Name)"
$panel=$main.FindFirst($desc,(ByName 'Результаты проверок и журнал'))
if(!$panel){throw 'Diagnostics panel unavailable'}
$expand=$panel.GetCurrentPattern([System.Windows.Automation.ExpandCollapsePattern]::Pattern)
$expand.Expand()
Start-Sleep -Seconds 1
$log=$main.FindFirst($desc,(ByName 'Журнал событий'))
if(!$log){throw 'Journal unavailable'}
$logPattern=$log.GetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern)
if($logPattern.Current.Value -notmatch '(?m)ПОМОГАТОР VPN 0\.4\.13\s*$'){throw 'Journal version mismatch'}
Write-Host 'VERSION_JOURNAL PASS 0.4.13'
[IO.File]::WriteAllText($JournalPath,$logPattern.Current.Value,[Text.Encoding]::UTF8)
$button=$main.FindFirst($desc,(ByName 'Экспорт отчёта'))
if(!$button){throw 'Export button unavailable'}
if(Test-Path -LiteralPath $ReportPath){throw 'Report destination already exists'}
if(!$button.Current.IsEnabled){throw 'Export button disabled'}
try{$button.GetCurrentPattern([System.Windows.Automation.ScrollItemPattern]::Pattern).ScrollIntoView()}catch{}
$button.GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern).Invoke()
Add-Type @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;
public static class RecoveryGuiWindows {
    private delegate bool EnumCallback(IntPtr hwnd,IntPtr data);
    [DllImport("user32.dll")]private static extern bool EnumWindows(EnumCallback callback,IntPtr data);
    [DllImport("user32.dll")]private static extern uint GetWindowThreadProcessId(IntPtr hwnd,out uint pid);
    [DllImport("user32.dll",CharSet=CharSet.Unicode)]private static extern int GetWindowText(IntPtr hwnd,StringBuilder buffer,int length);
    [DllImport("user32.dll",CharSet=CharSet.Unicode)]private static extern int GetClassName(IntPtr hwnd,StringBuilder buffer,int length);
    [DllImport("user32.dll")]private static extern bool IsWindowVisible(IntPtr hwnd);
    public static IntPtr[] Dialogs(uint pid) {
        var result=new List<IntPtr>();
        EnumWindows((hwnd,_)=>{uint p;GetWindowThreadProcessId(hwnd,out p);
            if(p==pid && IsWindowVisible(hwnd)) {
                var c=new StringBuilder(128);GetClassName(hwnd,c,c.Capacity);
                if(c.ToString()=="#32770")result.Add(hwnd);
            }
            return true;
        },IntPtr.Zero);return result.ToArray();
    }
}
'@
$deadline=(Get-Date).AddSeconds(12)
$dialog=$null
do{
  foreach($handle in [RecoveryGuiWindows]::Dialogs($TargetPid)){
    $w=[System.Windows.Automation.AutomationElement]::FromHandle($handle)
    Write-Host "LOCAL_DIALOG $($w.Current.Name)"
    if($w.Current.Name -match '^(Save As|Save|Сохранение|Сохранить как)'){
      if($dialog){throw 'Ambiguous save dialog'};$dialog=$w
    }else{throw "Unexpected modal dialog: $($w.Current.Name)"}
  }
  if($dialog){break}
  Start-Sleep -Milliseconds 500
}while((Get-Date) -lt $deadline)
if(!$dialog){throw 'Expected export Save As dialog not found'}
$edit=$dialog.FindFirst($desc,[System.Windows.Automation.AndCondition]::new((ById '1001'),[System.Windows.Automation.PropertyCondition]::new($AE::ControlTypeProperty,[System.Windows.Automation.ControlType]::Edit)))
$save=$dialog.FindFirst($desc,(ById '1'))
if(!$edit -or !$save -or $save.Current.Name -notmatch '^(Save|Сохранить)$'){throw 'Known Save As controls unavailable'}
$edit.GetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern).SetValue($ReportPath)
$save.GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern).Invoke()
$deadline=(Get-Date).AddSeconds(10)
while(!(Test-Path -LiteralPath $ReportPath) -and (Get-Date) -lt $deadline){Start-Sleep -Milliseconds 500}
if(!(Test-Path -LiteralPath $ReportPath)){throw 'Report not written'}
$header=Get-Content -LiteralPath $ReportPath -TotalCount 1
if($header -ne 'ПОМОГАТОР VPN 0.4.13'){throw "Export header mismatch: $header"}
Write-Host "VERSION_EXPORT PASS $header"

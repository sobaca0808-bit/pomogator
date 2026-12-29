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
# The verified Win32 dialog exposes duplicate/non-Button UIA elements on
# this runner. Inspect actual visible enabled native button HWNDs instead.
# Click is a single ordinary native Button activation, never a response to
# a SmartScreen/AV/policy denial. Keep the Ask checkbox untouched.
Add-Type @'
using System;
using System.Collections.Generic;
using System.Text;
using System.Runtime.InteropServices;
public static class VerifiedShellButtons {
    public sealed class Item {
        public IntPtr Handle;
        public string Name;
        public int Id;
        public bool Enabled;
    }
    private delegate bool EnumProc(IntPtr h, IntPtr p);
    [DllImport("user32.dll")]private static extern bool EnumChildWindows(IntPtr h, EnumProc cb, IntPtr p);
    [DllImport("user32.dll")]private static extern bool IsWindowVisible(IntPtr h);
    [DllImport("user32.dll")]private static extern bool IsWindowEnabled(IntPtr h);
    [DllImport("user32.dll")]private static extern bool IsChild(IntPtr parent,IntPtr h);
    [DllImport("user32.dll")]private static extern uint GetWindowThreadProcessId(IntPtr h,out uint pid);
    [DllImport("user32.dll")]private static extern int GetDlgCtrlID(IntPtr h);
    [DllImport("user32.dll",CharSet=CharSet.Unicode)]private static extern int GetClassName(IntPtr h,StringBuilder name,int n);
    [DllImport("user32.dll",CharSet=CharSet.Unicode,SetLastError=true,EntryPoint="SendMessageTimeoutW")]
    private static extern IntPtr ReadText(IntPtr h,uint msg,UIntPtr w,StringBuilder text,uint flags,uint timeout,out UIntPtr result);
    [DllImport("user32.dll",SetLastError=true,EntryPoint="SendMessageTimeoutW")]
    private static extern IntPtr ButtonClick(IntPtr h,uint msg,UIntPtr w,IntPtr l,uint flags,uint timeout,out UIntPtr result);
    [DllImport("user32.dll")]private static extern bool SetForegroundWindow(IntPtr h);
    [DllImport("user32.dll")]private static extern IntPtr GetForegroundWindow();
    public static Item[] List(IntPtr dialog,uint expectedPid){
        var items=new List<Item>();
        EnumChildWindows(dialog,(h,p)=>{
            uint owner;GetWindowThreadProcessId(h,out owner);
            var cls=new StringBuilder(128);
            GetClassName(h,cls,cls.Capacity);
            if(owner!=expectedPid || !IsWindowVisible(h) || cls.ToString()!="Button") return true;
            var text=new StringBuilder(512);UIntPtr result;
            if(ReadText(h,0x000D,(UIntPtr)(uint)text.Capacity,text,2,1000,out result)==IntPtr.Zero)
                return true;
            items.Add(new Item{Handle=h,Name=text.ToString().Replace("&",""),Id=GetDlgCtrlID(h),Enabled=IsWindowEnabled(h)});
            return true;
        },IntPtr.Zero);
        return items.ToArray();
    }
    public static bool InvokeRun(IntPtr dialog,IntPtr button,uint pid){
        uint owner;GetWindowThreadProcessId(dialog,out owner);
        if(owner!=pid || !IsWindowVisible(dialog))return false;
        GetWindowThreadProcessId(button,out owner);
        if(owner!=pid || !IsChild(dialog,button) || !IsWindowVisible(button) || !IsWindowEnabled(button))return false;
        var list=List(dialog,pid);
        int runCount=0,cancelCount=0;
        bool exact=false;
        foreach(var b in list){
            if(b.Name=="Run"){runCount++;if(b.Handle==button && b.Enabled)exact=true;}
            if(b.Name=="Cancel" && b.Enabled)cancelCount++;
        }
        if(!exact || runCount!=1 || cancelCount!=1)return false;
        SetForegroundWindow(dialog);
        if(GetForegroundWindow()!=dialog)return false;
        UIntPtr result;
        return ButtonClick(button,0x00F5,UIntPtr.Zero,IntPtr.Zero,2,5000,out result)!=IntPtr.Zero;
    }
}
'@
$native=@([VerifiedShellButtons]::List([IntPtr]$WindowHandle,[uint32]$WorkerPid))
foreach($b in $native){Write-Host "NATIVE_DIALOG_BUTTON name=$($b.Name) id=$($b.Id) enabled=$($b.Enabled)"}
$run=@($native|Where-Object {$_.Name -ceq 'Run'})
$cancel=@($native|Where-Object {$_.Name -ceq 'Cancel'})
if($run.Count -ne 1 -or $cancel.Count -ne 1 -or !$run[0].Enabled -or !$cancel[0].Enabled){throw 'Native Run/Cancel controls not uniquely enabled; stop'}
if($dlg.Current.ProcessId -ne $WorkerPid -or $dlg.Current.Name -ne 'Open File - Security Warning' -or (Get-FileHash -LiteralPath $ExpectedExe).Hash -ne $ExpectedSha){throw 'Dialog/file changed'}
Write-Host 'ORDINARY_UNSIGNED_CONFIRMATION verified exact target and ordinary native Run/Cancel; checkbox left unchanged'
if(![VerifiedShellButtons]::InvokeRun([IntPtr]$WindowHandle,$run[0].Handle,[uint32]$WorkerPid)){throw 'Ordinary control activation unavailable or uncertain; no retry'}
Write-Host 'ORDINARY_UNSIGNED_CONFIRMATION RUN_INVOKED_ONCE'

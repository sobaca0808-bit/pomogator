# ND-001 A04 static AST inspection. Never dot-source/invoke the audited script.
# Only this read-only test script runs under stock Windows PowerShell.
param([Parameter(Mandatory=$true)][string]$Source)
$ErrorActionPreference='Stop'
$commands = @{
  'D'=@();'Missing'=@();'Meta'=@();'Addr'=@();'Ver'=@();'V'=@();'Limit'=@();'AdapterMap'=@();'IfForDesc'=@();'NumericReg'=@()
  'Write-Output'=@();'New-Object'=@('ComObject');'Select-Object'=@('First');'ForEach-Object'=@();'Where-Object'=@();'Get-Date'=@()
  'Get-CimInstance'=@('Filter');'Get-ItemProperty'=@();'Test-Path'=@('LiteralPath','ErrorAction');'Get-Item'=@('LiteralPath','ErrorAction');'Get-Service'=@('Name')
  'Get-NetAdapter'=@('IncludeHidden','ErrorAction');'Get-NetAdapterBinding'=@('Name','IncludeHidden','AllBindings');'Get-NetAdapterAdvancedProperty'=@('Name','IncludeHidden','AllProperties')
  'Get-NetIPInterface'=@();'Get-NetIPAddress'=@();'Get-NetRoute'=@('PolicyStore');'Get-DnsClientServerAddress'=@();'Get-NetTCPSetting'=@();'Get-NetOffloadGlobalSetting'=@()
  'Get-WinEvent'=@('FilterHashtable','MaxEvents')
}
$functions=@('D','Missing','Meta','Addr','Ver','V','Limit','AdapterMap','IfForDesc','NumericReg')
$methods=@('WriteLine','IsNullOrWhiteSpace','Contains','Split','TryParse','Equals','IsLoopback','FromBase64String','ToString','ComputeHash','GetAddressBytes','Replace','Substring','Dispose','GetValueNames','GetValueKind','GetValue','Close','GetIPProperties','GetIPv4Properties','GetIPv6Properties','GetAllNetworkInterfaces','INetSharingConfigurationForINetConnection','NetConnectionProps','FinalReleaseComObject','AddHours','ToUniversalTime','GetType','GetBytes','Clear')
$types=@('Console','Net.IPAddress','Convert','BitConverter','Guid','Runtime.InteropServices.Marshal','Net.NetworkInformation.NetworkInterface','string','string[]','int','ref','void','long','byte','byte[]','Array')
function Inspect([System.Management.Automation.Language.Ast]$ast) {
  $issues = New-Object 'System.Collections.Generic.List[string]'
  $seenCommands = @{}; $seenMethods=@{}; $seenTypes=@{}
  foreach($node in $ast.FindAll({param($n) $true},$true)) {
    $where='line '+$node.Extent.StartLineNumber
    if($node -is [System.Management.Automation.Language.CommandAst]) {
      $name=$node.GetCommandName()
      if($node.InvocationOperator -ne [System.Management.Automation.Language.TokenKind]::Unknown) { $issues.Add("$where invocation operator forbidden") }
      if([string]::IsNullOrEmpty($name) -or -not $commands.ContainsKey($name)) { $issues.Add("$where non-allowlisted or dynamic command");continue }
      $seenCommands[$name]=1
      foreach($arg in $node.CommandElements) {
        if($arg -is [System.Management.Automation.Language.CommandParameterAst] -and $commands[$name] -notcontains $arg.ParameterName) { $issues.Add("$where non-allowlisted parameter for $name") }
        if($arg -is [System.Management.Automation.Language.VariableExpressionAst] -and $arg.Splatted) { $issues.Add("$where splatted arguments forbidden") }
      }
      if($name -eq 'New-Object' -and @('New-Object Text.UTF8Encoding($false)','New-Object Security.Cryptography.HMACSHA256','New-Object -ComObject HNetCfg.HNetShare') -cnotcontains $node.Extent.Text) { $issues.Add("$where non-allowlisted New-Object type/COM") }
      if($name -eq 'Get-CimInstance') {
        $class=$node.CommandElements[1]
        if($class -isnot [System.Management.Automation.Language.StringConstantExpressionAst] -or @('Win32_OperatingSystem','Win32_Service','Win32_SystemDriver','Win32_PnPSignedDriver') -notcontains $class.Value){$issues.Add("$where non-allowlisted CIM class")}
      }
    }
    elseif($node -is [System.Management.Automation.Language.InvokeMemberExpressionAst]) {
      $member=$node.Member
      if($member -isnot [System.Management.Automation.Language.StringConstantExpressionAst] -or $methods -notcontains $member.Value) { $issues.Add("$where non-allowlisted or dynamic member invocation") }
      else {
        $seenMethods[$member.Value]=1
        if($member.Value -eq 'Clear' -and $node.Extent.Text -cne '[Array]::Clear($keyBytes,0,$keyBytes.Length)'){$issues.Add("$where non-allowlisted Clear target")}
        if($member.Value -eq 'GetBytes' -and $node.Extent.Text -cne '[BitConverter]::GetBytes([long]$scope)'){$issues.Add("$where non-allowlisted GetBytes target")}
      }
    }
    elseif($node -is [System.Management.Automation.Language.TypeExpressionAst] -or $node -is [System.Management.Automation.Language.TypeConstraintAst]) {
      $name=$node.TypeName.FullName
      if($types -notcontains $name) {$issues.Add("$where non-allowlisted type $name")}
      else {$seenTypes[$name]=1}
    }
    elseif($node -is [System.Management.Automation.Language.RedirectionAst]) {$issues.Add("$where redirection forbidden")}
    elseif($node -is [System.Management.Automation.Language.FunctionDefinitionAst]) {
      if($functions -notcontains $node.Name){$issues.Add("$where non-allowlisted function definition")}
    }
    elseif($node -is [System.Management.Automation.Language.AssignmentStatementAst]) {
      $left=$node.Left
      if($left -is [System.Management.Automation.Language.VariableExpressionAst]) {
        $name=$left.VariablePath.UserPath
        if($name -match ':' -and $name -ne 'script:partial'){$issues.Add("$where non-local assigned variable")}
      }
      elseif(@('[Console]::OutputEncoding','$h.Key') -cnotcontains $left.Extent.Text) {$issues.Add("$where non-allowlisted assignment target")}
    }
  }
  return [pscustomobject]@{Issues=@($issues.ToArray());Commands=@($seenCommands.Keys|Sort-Object);Methods=@($seenMethods.Keys|Sort-Object);Types=@($seenTypes.Keys|Sort-Object)}
}
function Parse-Text([string]$text) {
  $tokens=$null; $errors=$null
  $ast=[System.Management.Automation.Language.Parser]::ParseInput($text,[ref]$tokens,[ref]$errors)
  if(@($errors).Count -ne 0){throw 'synthetic fixture syntax invalid'}
  return Inspect $ast
}
# All strings are synthetic static inputs, never executed.
$fixtures=@(
  @{id='allowed-read';text='Get-NetRoute -PolicyStore ActiveStore';allowed=$true},
  @{id='allowed-local';text='$x=2; D "value=$x"';allowed=$true},
  @{id='mutation';text='Set-NetIPAddress';allowed=$false},
  @{id='dynamic-command';text='& $command';allowed=$false},
  @{id='dot-source';text='. .\other.ps1';allowed=$false},
  @{id='remote-cim';text='Get-CimInstance Win32_Service -ComputerName test';allowed=$false},
  @{id='remote-abbrev';text='Get-CimInstance Win32_Service -Comp test';allowed=$false},
  @{id='unlisted-class';text='Get-CimInstance Win32_UserAccount';allowed=$false},
  @{id='remote-adapter';text='Get-NetAdapter -CimSession test';allowed=$false},
  @{id='redirect';text='D "x" > result.txt';allowed=$false},
  @{id='unknown-com';text='New-Object -ComObject Other.Test';allowed=$false},
  @{id='unknown-type';text='New-Object System.Net.WebClient';allowed=$false},
  @{id='file-write';text='[IO.File]::WriteAllText("x","x")';allowed=$false},
  @{id='environment-write';text='$env:PATH="test"';allowed=$false},
  @{id='dynamic-member';text='$obj.$method()';allowed=$false},
  @{id='shadow-function';text='function Get-NetRoute { D "x" }';allowed=$false},
  @{id='splat';text='Get-NetAdapter @params';allowed=$false},
  @{id='shell';text='cmd.exe /c echo test';allowed=$false},
  @{id='clear-session-key';text='[Array]::Clear($keyBytes,0,$keyBytes.Length)';allowed=$true},
  @{id='clear-other-object';text='$obj.Clear()';allowed=$false},
  @{id='scope-bytes';text='[BitConverter]::GetBytes([long]$scope)';allowed=$true},
  @{id='other-bytes';text='$obj.GetBytes()';allowed=$false}
)
$passed=0
foreach($f in $fixtures){
  $res=Parse-Text $f.text
  $good=($res.Issues.Count -eq 0) -eq $f.allowed
  if(-not $good){throw "AST fixture $($f.id) failed: $($res.Issues -join '; ')"}
  $passed++;Write-Host "AST_FIXTURE $($f.id) PASS"
}
Write-Host "AST_FIXTURES=$passed/$($fixtures.Count)"
# Exact bytes + ParseFile only; do not invoke, import, or dot-source the target.
$sourcePath=(Get-Item -LiteralPath $Source -ErrorAction Stop).FullName
Write-Host "SOURCE_SHA256=$((Get-FileHash -LiteralPath $sourcePath -Algorithm SHA256).Hash) PS=$($PSVersionTable.PSVersion)"
$tokens=$null;$errors=$null
$ast=[System.Management.Automation.Language.Parser]::ParseFile($sourcePath,[ref]$tokens,[ref]$errors)
if(@($errors).Count -ne 0){foreach($e in $errors){Write-Host "PARSE_ERROR line=$($e.Extent.StartLineNumber) id=$($e.ErrorId)"};throw 'candidate syntax errors'}
Write-Host "SYNTAX_PASS tokens=$($tokens.Count)"
$r=Inspect $ast
Write-Host "COMMANDS=$($r.Commands -join ',')"
Write-Host "MEMBERS=$($r.Methods -join ',')"
Write-Host "TYPES=$($r.Types -join ',')"
if($r.Issues.Count -ne 0){foreach($e in $r.Issues){Write-Host "AST_ISSUE $e"};throw 'AST allowlist review required'}
Write-Host 'AST_ALLOWLIST_PASS (structural checks only, not a proof of behaviour or module trust)'
# A08: inspect only file existence/hash for known inbox module manifests.
# Do not discover/import modules using the inherited PSModulePath or execute the collector.
$moduleMap=@{
  'CimCmdlets'='Get-CimInstance';'Microsoft.PowerShell.Management'='Get-ItemProperty,Test-Path,Get-Item,Get-Service';'Microsoft.PowerShell.Utility'='Write-Output,New-Object,Select-Object,Get-Date';'Microsoft.PowerShell.Diagnostics'='Get-WinEvent';'NetAdapter'='Get-NetAdapter,Get-NetAdapterBinding,Get-NetAdapterAdvancedProperty';'NetTCPIP'='Get-NetIPInterface,Get-NetIPAddress,Get-NetRoute,Get-NetTCPSetting,Get-NetOffloadGlobalSetting';'DnsClient'='Get-DnsClientServerAddress'
}
$exists=0
foreach($m in @($moduleMap.Keys|Sort-Object)){
  $p=Join-Path $PSHOME "Modules\$m\$m.psd1"
  if(Test-Path -LiteralPath $p -PathType Leaf){$exists++;Write-Host "MODULE_MANIFEST $m PRESENT SHA256=$((Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash)"}
  else{Write-Host "MODULE_MANIFEST $m UNKNOWN (expected path not present)"}
}
Write-Host "MANIFESTS_PRESENT=$exists/$($moduleMap.Count); no module-import or signature claim"
Write-Host 'TARGET_SCRIPT_NOT_EXECUTED; NO_PROTECTION_CHANGES'

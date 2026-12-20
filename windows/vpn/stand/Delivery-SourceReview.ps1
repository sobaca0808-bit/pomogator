$ErrorActionPreference='Stop'
$root=(Get-Location).Path
$out=Join-Path $root 'delivery-report'
Start-Transcript -Path (Join-Path $out 'source-review.log') -Force
try {
 $source='1f11513743ea5a3dc3054ac33029c0ac6b880f20'
 $changes=@(git diff --name-only $source HEAD -- windows/vpn/app windows/vpn/core windows/vpn/scripts windows/vpn/native windows/vpn/probe)
 if($LASTEXITCODE -ne 0 -or $changes.Count){throw "Unexpected production changes: $changes"}
 Write-Host "PRODUCTION_SOURCE_IDENTICAL $source"
 # A reference in production code prevents excluding the helper; docs, tests and standalone observer excluded.
 $matches=@(git grep -n -i -E 'AckCheck' -- windows/vpn/app windows/vpn/core)
 $rc=$LASTEXITCODE
 if($rc -eq 0){$matches|Write-Host;throw 'Runtime references an external diagnostic helper'}
 if($rc -ne 1){throw "git grep failure $rc"}
 Write-Host 'NO_RUNTIME_REFERENCES_TO_AckCheck'
 $probe=@(git grep -n -i 'WindowsProbe' -- windows/vpn/app windows/vpn/core)
 if($LASTEXITCODE -ne 0 -or !($probe -match 'LocalData.cs:.*Path.Combine')){throw 'WindowsProbe production dependency not verified'}
 $probe|Write-Host
 Write-Host 'WINDOWSPROBE_RETAINED production independent proxy check'
 $version=(dotnet --version).Trim();Write-Host "SDK $version"
 if($version -ne '8.0.428'){throw 'Wrong SDK for reproducibility control'}
 $PSNativeCommandUseErrorActionPreference=$true
 dotnet build windows/vpn/app/PomogatorVpn.csproj -t:Rebuild -c Release -p:TunAbUiFixture=false "-p:SourceRevisionId=$source" -o candidate-build
 foreach($name in @('PomogatorVpn.dll','Core.dll')){
   $file=Join-Path $root "candidate-build/$name"
   $old=Join-Path $root "candidate-expanded/$name"
   $h=(Get-FileHash $file).Hash
   $expected=(Get-FileHash $old).Hash
   Write-Host "REBUILD_COMPARE $name rebuilt=$h original=$expected equal=$($h -eq $expected) (non-equality alone is not malware evidence)"
 }
 # No rebuilt binary is substituted into the package.
 Write-Host 'REBUILD_FOR_PROVENANCE_ONLY; no rebuilt DLL delivered'
}finally{Stop-Transcript}

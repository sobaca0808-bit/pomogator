using System.IO;
using System.Net;
using System.Security.Cryptography;
using Pomogator.Vpn;

static void Check(bool ok,string name)
{
    if(!ok)throw new Exception("FAIL "+name);
    Console.WriteLine("PASS "+name);
}
static byte[] Hash(string path)=>SHA256.HashData(File.ReadAllBytes(path));
var root=Path.Combine(Path.GetTempPath(),"pmt-stale-"+Guid.NewGuid().ToString("N"));
Directory.CreateDirectory(root);
string path=Path.Combine(root,"tun-recovery.dpapi"), profiles=Path.Combine(root,"profiles.dpapi");
var peer=IPAddress.Parse("192.0.2.1"); // route lookup only, no request
var baseline=TunWindows.Capture(peer);
var seed=new TunRecovery(Guid.NewGuid(),peer.ToString(),baseline,TunConfig.Routes(peer),UseTap:true);
var good="STORE|ActiveStore|1\n0.0.0.0/0|10.0.0.1|20|10\nSTORE|PersistentStore|0\n";
Check(TunWindows.SessionRoutesAbsent(good,seed.InstalledRoutes!),"route-valid");
Check(!TunWindows.SessionRoutesAbsent(good.Replace("10.0.0.1","198.18.240.2"),seed.InstalledRoutes!),"route-tap-residue");
Check(!TunWindows.SessionRoutesAbsent(good.Replace("STORE|PersistentStore|0","STORE|PersistentStore|1\n198.18.240.1/32|0.0.0.0|0|22"),seed.InstalledRoutes!),"route-persistent-residue");
Check(!TunWindows.SessionRoutesAbsent(good.Replace("0.0.0.0/0|10.0.0.1|20",seed.InstalledRoutes![0]+"|0.0.0.0|0"),seed.InstalledRoutes!),"route-wintun-residue");
Check(!TunWindows.SessionRoutesAbsent(good.Replace("PersistentStore|0","PersistentStore|1"),seed.InstalledRoutes!),"route-truncation");
Check(!TunWindows.SessionRoutesAbsent(good.Replace("ActiveStore|1","ActiveStore|2"),seed.InstalledRoutes!),"route-bad-count");
Check(!TunWindows.SessionRoutesAbsent(good.Replace("10.0.0.1","bad"),seed.InstalledRoutes!),"route-malformed");
Check(TunWindows.SessionRoutesAbsent(good.Replace("0.0.0.0/0",seed.InstalledRoutes![0]),seed.InstalledRoutes!),"foreign-route-not-owned");

TunRecovery? own=null,foreign=null;
try
{
    // Save an independent DPAPI profile marker only in this test directory.
    LocalData.Save(profiles,new[]{ "not-a-real-profile" });
    var profileHash=Hash(profiles);
    Check((await StaleTunRecovery.Review(path,true)).State==StaleTunState.Missing,"missing");
    LocalData.Save(path,seed);
    var original=Hash(path);
    var clean=await StaleTunRecovery.Review(path,true);
    Check(clean.State==StaleTunState.AlreadyClean && clean.ArchivePath!=null && !File.Exists(path) &&
          Hash(clean.ArchivePath).SequenceEqual(original),"unarmed-archive-exact-encrypted");
    Check((await StaleTunRecovery.Review(path,true)).State==StaleTunState.Missing,"repeat-noop");
    LocalData.Save(path,seed);
    var lockedHash=Hash(path);
    using(var locked=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read))
    {
        var blocked=await StaleTunRecovery.Review(path,true);
        Check(blocked.State==StaleTunState.Unknown && File.Exists(path) && Hash(path).SequenceEqual(lockedHash),"archive-failure-retains");
    }
    File.Delete(path); // own test file only
    File.WriteAllBytes(path,new byte[]{1,2,3,4});
    Check((await StaleTunRecovery.Review(path,true)).State==StaleTunState.Unknown && File.Exists(path),"corrupt-retained");
    File.Delete(path);
    var legacyNode=System.Text.Json.JsonSerializer.SerializeToNode(seed)!.AsObject();
    legacyNode.Remove(nameof(TunRecovery.DeviceLaunchAttempted));
    File.WriteAllBytes(path,ProtectedData.Protect(System.Text.Json.JsonSerializer.SerializeToUtf8Bytes(legacyNode),null,DataProtectionScope.CurrentUser));
    var oldHash=Hash(path);
    Check((await StaleTunRecovery.Review(path,true)).Code=="legacy-launch-state-missing" && Hash(path).SequenceEqual(oldHash),"legacy-missing-arm-flag-not-guessed");
    File.Delete(path);
    // Official pinned/signed driver via existing production setup code, on disposable runner only.
    Check(await TapDriverSetup.EnsureAsync(()=>true,Console.WriteLine,CancellationToken.None),"signed-tap-preflight");
    foreign=await TunWindows.CreateTap(seed with {Id=Guid.NewGuid(),DeviceLaunchAttempted=true},CancellationToken.None);
    own=await TunWindows.CreateTap(seed with {Id=Guid.NewGuid(),DeviceLaunchAttempted=true},CancellationToken.None);
    Check(foreign.PnpInstanceId!=null && own.PnpInstanceId!=null && foreign.PnpInstanceId!=own.PnpInstanceId &&
          foreign.TapGuid!=own.TapGuid && TunWindows.Find(foreign)!=null && TunWindows.Find(own)!=null,"two-distinct-real-tap-devices");
    // Simulate legacy unknown record while an unrelated TAP really exists.
    LocalData.Save(path,seed with {DeviceLaunchAttempted=true,CoreExitConfirmed=false});
    var legacyHash=Hash(path);
    Check((await StaleTunRecovery.Review(path,true)).Code=="original-device-absence-unconfirmed" && Hash(path).SequenceEqual(legacyHash),"ambiguous-legacy-preserved");
    // Reproduce the exact legacy absence error with real unrelated TAPs.
    var legacyClean=seed with {DeviceLaunchAttempted=true}; // exact 0.4.13 schema: missing core-exit flag
    var legacy013=System.Text.Json.JsonSerializer.SerializeToNode(legacyClean)!.AsObject();
    legacy013.Remove(nameof(TunRecovery.CoreExitConfirmed));
    File.WriteAllBytes(path,ProtectedData.Protect(System.Text.Json.JsonSerializer.SerializeToUtf8Bytes(legacy013),null,DataProtectionScope.CurrentUser));
    original=Hash(path);
    var legacyReview=await StaleTunRecovery.Review(path,true);
    Check(legacyReview.State==StaleTunState.AlreadyClean && legacyReview.ArchivePath!=null &&
        Hash(legacyReview.ArchivePath).SequenceEqual(original) && TunWindows.Find(foreign)!=null &&
        TunWindows.Find(own)!=null,"legacy-confirmed-clean-foreign-tap-preserved");
    LocalData.Save(path,legacyClean with {Before=legacyClean.Before with {Dns=new[]{"192.0.2.222"}}});
    original=Hash(path);
    Check((await StaleTunRecovery.Review(path,true)).State==StaleTunState.Unknown &&
        Hash(path).SequenceEqual(original),"legacy-altered-baseline-retained");
    // Wrong ID must not permit recovery or be silently archived.
    var wrong=own with {PnpInstanceId=foreign.PnpInstanceId};
    LocalData.Save(path,wrong);
    Check((await StaleTunRecovery.Review(path,true)).State==StaleTunState.Unknown && File.Exists(path),"wrong-pnp-preserved");
    Check(!await TunWindows.Recover(wrong) && TunWindows.Find(foreign)!=null && TunWindows.Find(own)!=null,"wrong-pnp-removal-refused");
    LocalData.Save(path,own);
    Check((await StaleTunRecovery.Review(path,true)).State==StaleTunState.OwnedResidual && File.Exists(path),"owned-residual-no-auto-delete");
    Check(await TunWindows.Recover(own,Console.WriteLine) && TunWindows.Clean(own) && TunWindows.Find(foreign)!=null,"exact-own-removal-foreign-preserved");
    // Regression: the exact session has just disappeared, but the helper
    // recorded a transient failure. Fresh read-only proof must archive it.
    var late=own with {CleanupFailure="device-still-present",CoreExitConfirmed=true};
    // Simulate an exact residual Connection registration after real PnP removal.
    // The test owns this GUID and creates only its former registry key.
    var orphanKey=@"SYSTEM\CurrentControlSet\Control\Network\{4D36E972-E325-11CE-BFC1-08002BE10318}\"+own.TapGuid!.Value.ToString("B");
    using(var existing=Microsoft.Win32.Registry.LocalMachine.OpenSubKey(orphanKey))
        Check(existing==null,"removed-test-device-registration-absent");
    try
    {
        using(var reg=Microsoft.Win32.Registry.LocalMachine.CreateSubKey(orphanKey+@"\Connection"))
        {
            reg.SetValue("Name",TunConfig.Adapter(own.Id));
            reg.SetValue("PnpInstanceID",own.PnpInstanceId!);
        }
        LocalData.Save(path,late with {CoreExitConfirmed=null});
        original=Hash(path);
        // Recreate the parent preflight core still running after helper exit.
        // On the disposable stand, start only the bundled, exact engine with
        // a loopback-only inbound, then stop that exact process before review.
        var enginePath=Path.Combine(AppContext.BaseDirectory,"xray-tun.exe");
        var engineConfig=Path.Combine(root,"recovery-core.json");
        var listenPort=Xray.FreePort();
        File.WriteAllText(engineConfig,System.Text.Json.JsonSerializer.Serialize(new {
            log=new {loglevel="none"},
            inbounds=new[]{new {listen="127.0.0.1",port=listenPort,protocol="http"}},
            outbounds=new[]{new {protocol="blackhole"}}
        }));
        var start=new System.Diagnostics.ProcessStartInfo(enginePath) {
            UseShellExecute=false,CreateNoWindow=true
        };
        start.ArgumentList.Add("run");
        start.ArgumentList.Add("-config");
        start.ArgumentList.Add(engineConfig);
        using(var reference=System.Diagnostics.Process.Start(start) ?? throw new Exception("Test core failed"))
        {
            try
            {
                await Task.Delay(350);
                Check(!reference.HasExited,"real-preflight-core-running");
                var blocked=await StaleTunRecovery.Review(path,true);
                Check(blocked.Code=="original-device-absence-unconfirmed" &&
                    Hash(path).SequenceEqual(original) && TunWindows.Find(foreign)!=null,
                    "live-preflight-core-retains-orphan-record");
            }
            finally
            {
                if(!reference.HasExited)reference.Kill();
                Check(reference.WaitForExit(10000),"exact-test-preflight-core-stopped");
            }
        }
        var orphan=await StaleTunRecovery.Review(path,true);
        using(var reg=Microsoft.Win32.Registry.LocalMachine.OpenSubKey(orphanKey+@"\Connection"))
            Check(orphan.State==StaleTunState.AlreadyClean && orphan.ArchivePath!=null &&
                Hash(orphan.ArchivePath).SequenceEqual(original) && reg!=null &&
                TunWindows.Find(foreign)!=null,"exact-orphan-record-archived-registry-and-foreign-unchanged");
        LocalData.Save(path,late with {CoreExitConfirmed=false});
        original=Hash(path);
        Check((await StaleTunRecovery.Review(path,true)).State==StaleTunState.Unknown &&
            Hash(path).SequenceEqual(original),"orphan-without-core-exit-retained");
    }
    finally {Microsoft.Win32.Registry.LocalMachine.DeleteSubKeyTree(orphanKey,false);}
    LocalData.Save(path,late);
    original=Hash(path);
    var final=await StaleTunRecovery.ReviewCompletedSession(path,late);
    Check(final.State==StaleTunState.AlreadyClean && final.ArchivePath!=null && !File.Exists(path) &&
          Hash(final.ArchivePath).SequenceEqual(original) && TunWindows.Find(foreign)!=null,"completed-stop-late-pnp-archive-exact");
    Check((await StaleTunRecovery.ReviewCompletedSession(path,late)).State==StaleTunState.Missing,"completed-stop-repeat-noop");
    foreach(var blocked in new[]{
        late with {CoreExitConfirmed=false,CleanupFailure="owned-core-exit-unconfirmed"},
        late with {CoreExitConfirmed=null},
        late with {CleanupFailure="session-recovery-record-mismatch"},
        late with {PnpInstanceId=null},
        late with {Before=late.Before with {Dns=new[]{"192.0.2.222"}}}
    })
    {
        LocalData.Save(path,blocked);
        original=Hash(path);
        Check((await StaleTunRecovery.ReviewCompletedSession(path,blocked)).State==StaleTunState.Unknown &&
              File.Exists(path) && Hash(path).SequenceEqual(original) && TunWindows.Find(foreign)!=null,"completed-stop-unknown-retained");
    }
    LocalData.Save(path,late with {PnpInstanceId=foreign.PnpInstanceId});
    original=Hash(path);
    Check((await StaleTunRecovery.ReviewCompletedSession(path,late)).State==StaleTunState.Unknown &&
          Hash(path).SequenceEqual(original) && TunWindows.Find(foreign)!=null,"completed-stop-swapped-id-refused");
    // The original GUID is gone; a foreign device is bound to the saved PnP ID.
    // With confirmed prior engine exit and exact clean baseline, archive only
    // the old record. The foreign device must remain untouched.
    var reused=late with {PnpInstanceId=foreign.PnpInstanceId};
    LocalData.Save(path,reused);
    original=Hash(path);
    var reusedReview=await StaleTunRecovery.Review(path,true);
    Check(reusedReview.State==StaleTunState.AlreadyClean && reusedReview.ArchivePath!=null &&
        Hash(reusedReview.ArchivePath).SequenceEqual(original) && TunWindows.Find(foreign)!=null,
        "foreign-pnp-reuse-preserved-and-old-record-archived");
    var phase=new ConnectionState();
    phase.Begin();
    foreach(var check in Enum.GetValues<Pomogator.Vpn.Check>())phase.Record(check,CheckResult.Passed);
    phase.Confirm(DateTimeOffset.Now,false);
    phase.BeginStop();
    phase.End(false,recoveryPending:true);
    Check(phase.Phase==Phase.RecoveryPending && !phase.Active && phase.Result(Pomogator.Vpn.Check.Https)==CheckResult.Passed &&
          StatusPresentation.For(phase.Phase).Label.Contains("восстановление"),"successful-traffic-pending-recovery-is-not-connect-error");
    phase.ConfirmRecovery();
    Check(phase.Phase==Phase.Disconnected,"pending-recovery-confirmed");
    phase.Begin();
    phase.End(true,recoveryPending:true);
    Check(phase.Phase==Phase.Error,"genuine-error-retained");
    Check(!MainWindow.PeerDnsRequiresReconnect(true,true,0),"rotating-dns-healthy-pinned-vless-continues");
    Check(!MainWindow.PeerDnsRequiresReconnect(true,true,3),"rotating-dns-authenticated-https-remains-confirmed");
    Check(!MainWindow.PeerDnsRequiresReconnect(true,false,1),"rotating-dns-single-probe-failure-does-not-stop");
    Check(!MainWindow.PeerDnsRequiresReconnect(true,false,2),"rotating-dns-second-probe-failure-does-not-stop");
    Check(MainWindow.PeerDnsRequiresReconnect(true,false,3),"rotating-dns-and-repeated-https-failure-reconnect");
    Check(!MainWindow.PeerDnsRequiresReconnect(false,false,3),"unchanged-dns-existing-health-policy");
    Check(MainWindow.UseDiagnosticWindow(true,true,true),"diagnostic-window-by-default");
    Check(!MainWindow.UseDiagnosticWindow(true,true,false),"continuous-only-explicit-and-all-gates");
    Check(MainWindow.UseDiagnosticWindow(true,false,false),"continuous-denied-when-old-checks-failed");
    Check(!MainWindow.UseDiagnosticWindow(false,true,true),"failed-example-does-not-open-diagnostic-window");
    var diagnostic=new TunEngineDiagnostic();
    diagnostic.Read("failed to retrieve response for fixture-secret");
    diagnostic.Read("failed to lookup IP fixture-secret");
    diagnostic.Read("failed to handle DOH response fixture-secret");
    var messages=diagnostic.TakeEvents();
    Check(messages.Length==2 && messages.Any(x=>x=="сбой DNS-over-HTTPS × 1") &&
          messages.Any(x=>x=="сбой DNS-запроса (транспорт не подтверждён) × 2") &&
          messages.All(x=>!x.Contains("fixture-secret")),"dns-diagnostic-no-overclaim-or-secret");
    var oldBaseline=own with {Before=own.Before with {Uplink=987654,UplinkId=Guid.NewGuid().ToString()}};
    LocalData.Save(path,oldBaseline);
    original=Hash(path);
    clean=await StaleTunRecovery.Review(path,true);
    Check(clean.State==StaleTunState.AlreadyClean && clean.ArchivePath!=null && !File.Exists(path) &&
          Hash(clean.ArchivePath).SequenceEqual(original) && TunWindows.Find(foreign)!=null,"stale-known-id-archive-changed-uplink-foreign-preserved");
    Check((await StaleTunRecovery.Review(path,true)).State==StaleTunState.Missing,"second-review-noop");
    Check(Hash(profiles).SequenceEqual(profileHash),"profile-file-unchanged");
    // Prepare actual application startup only on this new CI user profile.
    Check(!File.Exists(LocalData.TunRecovery) && !File.Exists(LocalData.Profiles),"fresh-ui-user-data");
    Console.WriteLine("UI_DATA_UNTOUCHED");
}
finally
{
    // Only the two exact test-owned instances, never any enumerated candidate.
    if(own!=null && !TunWindows.Clean(own))await TunWindows.Recover(own,Console.WriteLine);
    if(foreign!=null)Check(await TunWindows.Recover(foreign,Console.WriteLine) && TunWindows.Clean(foreign),"control-device-cleaned-after-proof");
    Directory.Delete(root,true);
}
Console.WriteLine("RECOVERY_STAND_PASS");



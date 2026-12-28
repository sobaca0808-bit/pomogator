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
    LocalData.Save(path,seed with {DeviceLaunchAttempted=true});
    var legacyHash=Hash(path);
    Check((await StaleTunRecovery.Review(path,true)).State==StaleTunState.Unknown && Hash(path).SequenceEqual(legacyHash),"ambiguous-legacy-preserved");
    // Wrong ID must not permit recovery or be silently archived.
    var wrong=own with {PnpInstanceId=foreign.PnpInstanceId};
    LocalData.Save(path,wrong);
    Check((await StaleTunRecovery.Review(path,true)).State==StaleTunState.Unknown && File.Exists(path),"wrong-pnp-preserved");
    Check(!await TunWindows.Recover(wrong) && TunWindows.Find(foreign)!=null && TunWindows.Find(own)!=null,"wrong-pnp-removal-refused");
    LocalData.Save(path,own);
    Check((await StaleTunRecovery.Review(path,true)).State==StaleTunState.OwnedResidual && File.Exists(path),"owned-residual-no-auto-delete");
    Check(await TunWindows.Recover(own,Console.WriteLine) && TunWindows.Clean(own) && TunWindows.Find(foreign)!=null,"exact-own-removal-foreign-preserved");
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
    Directory.CreateDirectory(Path.GetDirectoryName(LocalData.TunRecovery)!);
    LocalData.Save(LocalData.TunRecovery,oldBaseline);
    Console.WriteLine("UI_STALE_PREPARED");
}
finally
{
    // Only the two exact test-owned instances, never any enumerated candidate.
    if(own!=null && !TunWindows.Clean(own))await TunWindows.Recover(own,Console.WriteLine);
    if(foreign!=null)Check(await TunWindows.Recover(foreign,Console.WriteLine) && TunWindows.Clean(foreign),"control-device-cleaned-after-proof");
    Directory.Delete(root,true);
}
Console.WriteLine("RECOVERY_STAND_PASS");

using System.Diagnostics;
using System.IO;
using System.Security.Cryptography;
using System.Text.Json;

namespace Pomogator.Vpn;

internal enum StaleTunState { Missing, AlreadyClean, OwnedResidual, Unknown }
internal sealed record StaleTunReview(StaleTunState State, TunRecovery? Record = null, string? Code = null, string? ArchivePath = null);

internal static class StaleTunRecovery
{
    // Do not infer identity or kill a process. Another possible helper merely
    // makes automatic handling unsafe; a new inspection can be requested later.
    private static bool NoOtherPomogator()
    {
        try
        {
            bool other=false;
            foreach(var p in Process.GetProcessesByName("PomogatorVpn"))
                using(p) { if(p.Id!=Environment.ProcessId && !p.HasExited)other=true; }
            return !other;
        }
        catch(Exception){return false;}
    }

    // The production caller holds the application's exclusive instance lock.
    // The archive remains DPAPI encrypted, in the same directory; no overwrite.
    // Test callers use a disposable file, never the owner's profiles.
    // Called only after the parent has joined the helper. A previous PnP failure
    // is not proof of present residue; a fresh exact identity/route/baseline check is.
    // Never override a missing identity, mismatched record or unconfirmed core exit.
    internal static async Task<StaleTunReview> ReviewCompletedSession(string path, TunRecovery expected)
    {
        if (!MayRecheckCompletedSession(expected))
            return new(StaleTunState.Unknown, Code:"stop-ownership-or-core-unconfirmed");
        var review=await Review(path,true,expected,requireBaseline:true);
        if(review.State!=StaleTunState.Unknown || review.Code is not ("pnp-state-unconfirmed" or "original-device-absence-unconfirmed" or "session-alias-registration-present" or "route-residue-or-incomplete-table" or "route-inspection-timeout"))return review;
        await Task.Delay(750); // one bounded retry for asynchronous Windows PnP convergence
        return await Review(path,true,expected,requireBaseline:true);
    }

    private static bool MayRecheckCompletedSession(TunRecovery record) =>
        (!record.DeviceLaunchAttempted || record.CoreExitConfirmed==true &&
         TunWindows.SessionInstance(record,record.PnpInstanceId) && TunWindows.ExpectedGuid(record)!=Guid.Empty) &&
        record.CleanupFailure is (null or "device-still-present" or "device-remove-failed" or
            "pnp-state-unconfirmed" or "session-pnp-state-changed" or "session-pnp-ownership-mismatch" or
            "pnp-cleanup-unconfirmed");

    private static bool SameCompletedPlan(TunRecovery expected,TunRecovery actual) =>
        expected.Id==actual.Id && expected.UseTap==actual.UseTap && expected.TapGuid==actual.TapGuid &&
        expected.Peer==actual.Peer && expected.InstalledDns==actual.InstalledDns &&
        expected.DeviceLaunchAttempted==actual.DeviceLaunchAttempted &&
        expected.CleanupFailure==actual.CleanupFailure && expected.CoreExitConfirmed==actual.CoreExitConfirmed &&
        string.Equals(expected.PnpInstanceId,actual.PnpInstanceId,StringComparison.OrdinalIgnoreCase) &&
        expected.Before.SourceIpv4==actual.Before.SourceIpv4 &&
        TunWindows.MatchesBaseline(expected.Before,actual.Before) &&
        TunWindows.MatchesBaseline(actual.Before,expected.Before) &&
        (expected.InstalledRoutes??[]).SequenceEqual(actual.InstalledRoutes??[]);

    internal static async Task<StaleTunReview> Review(string path, bool archiveClean, TunRecovery? expected = null,
        bool requireBaseline = false)
    {
        try
        {
            if(!File.Exists(path))return new(StaleTunState.Missing,Code:"no-record");
            if(!NoOtherPomogator())return new(StaleTunState.Unknown,Code:"possible-other-helper");
            byte[] original=File.ReadAllBytes(path);
            var plain=ProtectedData.Unprotect(original,null,DataProtectionScope.CurrentUser);
            TunRecovery? record;
            try
            {
                using var document=JsonDocument.Parse(plain);
                if(document.RootElement.ValueKind!=JsonValueKind.Object ||
                    !document.RootElement.TryGetProperty(nameof(TunRecovery.DeviceLaunchAttempted),out var armed) ||
                    armed.ValueKind is not (JsonValueKind.True or JsonValueKind.False))
                    return new(StaleTunState.Unknown,Code:"legacy-launch-state-missing");
                record=JsonSerializer.Deserialize<TunRecovery>(plain);
            }
            finally {CryptographicOperations.ZeroMemory(plain);}
            if(record==null)return new(StaleTunState.Unknown,Code:"record-invalid");
            if(expected!=null && (expected.Id!=record.Id || expected.UseTap!=record.UseTap ||
                expected.TapGuid!=record.TapGuid || expected.Peer!=record.Peer ||
                !string.Equals(expected.PnpInstanceId,record.PnpInstanceId,StringComparison.OrdinalIgnoreCase)))
                return new(StaleTunState.Unknown,Code:"record-session-changed");
            if(requireBaseline && (expected==null || !MayRecheckCompletedSession(record) ||
                !SameCompletedPlan(expected,record)))
                return new(StaleTunState.Unknown,Code:"completed-record-mismatch");
            string? detail=null;
            var state=await TunWindows.InspectStale(record,code=>detail=code);
            if(requireBaseline && state==StaleTunState.AlreadyClean &&
                !TunWindows.MatchesBaseline(record.Before,TunWindows.Capture(System.Net.IPAddress.Parse(record.Peer))))
                return new(StaleTunState.Unknown,Code:"original-network-unconfirmed");
            if(!NoOtherPomogator() || !File.Exists(path) || !File.ReadAllBytes(path).AsSpan().SequenceEqual(original))
                return new(StaleTunState.Unknown,Code:"record-or-helper-changed");
            if(state!=StaleTunState.AlreadyClean)
                return new(state,record,state==StaleTunState.OwnedResidual?"exact-owned-device":detail??"identity-or-route-unconfirmed");
            if(!archiveClean)return new(state,record,"already-clean");
            string archive=path+".restored-"+Guid.NewGuid().ToString("N");
            File.Move(path,archive,overwrite:false);
            return new(state,record,"archived-already-clean",archive);
        }
        catch(Exception){return new(StaleTunState.Unknown,Code:"record-read-or-archive-unconfirmed");}
    }
}


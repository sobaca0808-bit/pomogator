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
    internal static async Task<StaleTunReview> Review(string path, bool archiveClean, TunRecovery? expected = null)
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
            var state=await TunWindows.InspectStale(record);
            if(!NoOtherPomogator() || !File.Exists(path) || !File.ReadAllBytes(path).AsSpan().SequenceEqual(original))
                return new(StaleTunState.Unknown,Code:"record-or-helper-changed");
            if(state!=StaleTunState.AlreadyClean)
                return new(state,record,state==StaleTunState.OwnedResidual?"exact-owned-device":"identity-or-route-unconfirmed");
            if(!archiveClean)return new(state,record,"already-clean");
            string archive=path+".restored-"+Guid.NewGuid().ToString("N");
            File.Move(path,archive,overwrite:false);
            return new(state,record,"archived-already-clean",archive);
        }
        catch(Exception){return new(StaleTunState.Unknown,Code:"record-read-or-archive-unconfirmed");}
    }
}

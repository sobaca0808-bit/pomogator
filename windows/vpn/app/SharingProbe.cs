using System.Runtime.InteropServices;

namespace Pomogator.Vpn;

internal enum SharingState { Unknown, Off, Active }

internal static class SharingProbe
{
    internal static bool PreferTunnel(bool supported, SharingState sharing) =>
        supported && sharing == SharingState.Off;

    // Read only. Never assume that lack of access means sharing is off.
    internal static SharingState Read()
    {
        object? manager = null;
        try
        {
            var type = Type.GetTypeFromProgID("HNetCfg.HNetShare");
            if (type == null || (manager = Activator.CreateInstance(type)) == null) return SharingState.Unknown;
            dynamic sharing = manager;
            bool seen = false;
            foreach (dynamic connection in sharing.EnumEveryConnection)
            {
                dynamic config = sharing.INetSharingConfigurationForINetConnection[connection];
                if (config.SharingEnabled) return SharingState.Active;
                seen = true;
            }
            return seen ? SharingState.Off : SharingState.Unknown;
        }
        catch (Exception) { return SharingState.Unknown; }
        finally { if (manager != null && Marshal.IsComObject(manager)) Marshal.ReleaseComObject(manager); }
    }
}

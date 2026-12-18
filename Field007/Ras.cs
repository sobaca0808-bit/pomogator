using System.Runtime.InteropServices;

namespace Pomogator.Vpn;

internal static class RasProxyScope
{
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode, Pack = 4)]
    private struct Connection
    {
        internal int Size;
        internal IntPtr Handle;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 257)] internal string Entry;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 17)] internal string DeviceType;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 129)] internal string Device;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] internal string PhoneBook;
        internal int SubEntry;
        internal Guid EntryId;
        internal int Flags, LuidLow, LuidHigh;
        internal Guid Correlation;
    }

    internal static string? Active()
    {
        int size = Marshal.SizeOf<Connection>(), bytes = size;
        var buffer = Marshal.AllocHGlobal(size);
        try
        {
            Marshal.WriteInt32(buffer, size);
            var result = RasEnumConnections(buffer, ref bytes, out var count);
            if (result == 603 && bytes > size && bytes <= size * 64)
            {
                buffer = Marshal.ReAllocHGlobal(buffer, (IntPtr)bytes);
                Marshal.WriteInt32(buffer, size);
                result = RasEnumConnections(buffer, ref bytes, out count);
            }
            if(result!=0||count<0||count>bytes/size)return "не измерено";
            return Enumerable.Range(0,count).Any(i=>string.Equals(Marshal.PtrToStructure<Connection>(buffer+i*size).DeviceType,"PPPoE",StringComparison.OrdinalIgnoreCase))?"да":"нет";
        }catch{return "не измерено";}finally{Marshal.FreeHGlobal(buffer);}
    }
    [DllImport("rasapi32.dll", EntryPoint = "RasEnumConnectionsW")]
    private static extern int RasEnumConnections(IntPtr connections, ref int bytes, out int count);
}

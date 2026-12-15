using System.ComponentModel;
using System.Runtime.InteropServices;

namespace Pomogator.Vpn;

internal sealed class WinInet(string? connection = null) : IProxySettings
{
    // A null connection selects LAN. A RAS entry selects only that entry's proxy settings.
    private const uint PerConnectionOption = 75;
    private const uint Flags = 1, Server = 2, Bypass = 3, Pac = 4, FlagsUi = 10;

    private struct Option
    {
        internal uint Id;
        internal IntPtr Value;
    }

    private struct OptionList
    {
        internal uint Size;
        internal IntPtr Connection;
        internal uint Count;
        internal uint ErrorOption;
        internal IntPtr Options;
    }

    private struct EffectiveOptions
    {
        internal int AutoDetect;
        internal IntPtr Pac;
        internal IntPtr Proxy;
        internal IntPtr Bypass;
    }

    [DllImport("wininet.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr InternetOpenW(string agent, uint access, IntPtr server, IntPtr bypass, uint flags);
    [DllImport("wininet.dll", EntryPoint = "InternetQueryOptionA", ExactSpelling = true, SetLastError = true)]
    private static extern bool QuerySession(IntPtr session, uint option, IntPtr buffer, ref uint size);
    [DllImport("wininet.dll")]
    private static extern bool InternetCloseHandle(IntPtr session);

    // Independent PRECONFIG session. Query its loaded INTERNET_PROXY_INFO before
    // opening any network socket. A direct session must never satisfy the check.
    internal static System.Net.WebProxy SessionProxy(int port)
    {
        _ = ProxyControl.VerifiedWindowsProxy(ReadEffective(), port);
        var session = InternetOpenW("PomogatorVpn", 0, IntPtr.Zero, IntPtr.Zero, 0);
        if (session == IntPtr.Zero) Fail();
        try
        {
            uint size = 0;
            QuerySession(session, 38, IntPtr.Zero, ref size);
            if (size < 3 * IntPtr.Size || size > 1048576) Fail();
            var buffer = Marshal.AllocHGlobal((int)size);
            try
            {
                if (!QuerySession(session, 38, buffer, ref size)) Fail();
                var access = Marshal.ReadInt32(buffer);
                if (access != 3) throw new VpnError($"WinINet PRECONFIG не выбрал прокси (тип {access}).", Check.Https);
                string Field(int n) => Marshal.PtrToStringAnsi(Marshal.ReadIntPtr(buffer, n * IntPtr.Size)) ?? "";
                var address = Field(1);
                if (Environment.GetEnvironmentVariable("POMOGATOR_TEST_WININET") == "1")
                    Console.WriteLine($"PRECONFIG length={address.Length} loopback={address.Contains("127.0.0.1")} port={address.Contains(port.ToString())} scheme={address.Contains("://")} map={address.Contains('=')}");
                return ProxyControl.VerifiedWindowsProxy(new ProxyState(ProxyState.ExplicitProxy, address, Field(2), ""), port);
            }
            finally { Marshal.FreeHGlobal(buffer); }
        }
        finally { InternetCloseHandle(session); }
    }

    internal static ProxyState ReadEffective()
    {
        var options = new EffectiveOptions();
        try
        {
            if (!WinHttpGetIEProxyConfigForCurrentUser(out options)) Fail();
            var proxy = Marshal.PtrToStringUni(options.Proxy) ?? "";
            var bypass = Marshal.PtrToStringUni(options.Bypass) ?? "";
            var pac = Marshal.PtrToStringUni(options.Pac) ?? "";
            var flags = ProxyState.Direct |
                (proxy.Length != 0 ? ProxyState.ExplicitProxy : 0) |
                (pac.Length != 0 ? ProxyState.AutomaticScript : 0) |
                (options.AutoDetect != 0 ? ProxyState.AutoDetect : 0);
            return new ProxyState(flags, proxy, bypass, pac);
        }
        finally
        {
            if (options.Pac != IntPtr.Zero) GlobalFree(options.Pac);
            if (options.Proxy != IntPtr.Zero) GlobalFree(options.Proxy);
            if (options.Bypass != IntPtr.Zero) GlobalFree(options.Bypass);
        }
    }

    public ProxyState Read() => ReadOptions(FlagsUi);
    private ProxyState ReadOptions(uint flags)
    {
        var options = new[] { new Option { Id = flags }, new Option { Id = Server },
            new Option { Id = Bypass }, new Option { Id = Pac } };
        var list = Build(options);
        try
        {
            var size = list.Size;
            if (!InternetQueryOption(IntPtr.Zero, PerConnectionOption, ref list, ref size)) Fail();
            for (var i = 0; i < options.Length; i++) options[i] = Marshal.PtrToStructure<Option>(At(list, i));
            return new ProxyState(unchecked((uint)options[0].Value.ToInt64()), Text(options[1]), Text(options[2]), Text(options[3]));
        }
        finally
        {
            for (var i = 1; i < options.Length; i++)
            {
                var pointer = Marshal.PtrToStructure<Option>(At(list, i)).Value;
                if (pointer != IntPtr.Zero) GlobalFree(pointer);
            }
            Marshal.FreeHGlobal(list.Options);
            Marshal.FreeHGlobal(list.Connection);
        }
    }

    // WinINet only. No raw registry construction. The original DIRECT entry
    // remains disabled until its own endpoint has been read back exactly.
    internal ProxyState WriteField(ProxyState desired, bool address, Action<string> log)
    {
        if(string.IsNullOrEmpty(connection)) throw new InvalidOperationException();
        var value=address ? Marshal.StringToHGlobalUni(desired.Server) : new IntPtr(desired.Flags);
        OptionList list=default;
        try
        {
            list=Build(new[]{new Option { Id=address?Server:Flags, Value=value }});
            var label=address?"адрес":"флаг";
            if(!InternetSetOption(IntPtr.Zero,PerConnectionOption,ref list,list.Size))
            {
                var code=Marshal.GetLastWin32Error();
                log($"RAS · {label} · ошибка Windows {code}, индекс {list.ErrorOption}");
                throw new Win32Exception(code);
            }
            void Inspect(string stage)
            {
                var saved=Read();
                var current=ReadOptions(Flags);
                using var profiles=Microsoft.Win32.Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Internet Settings\Connections");
                var exists=profiles?.GetValue(connection) is byte[];
                log($"RAS · {label} · {stage} · профиль HKCU {exists} · сохранено {saved==desired}, рабочие параметры совпали {current==desired}, флаги {saved.Flags}/{current.Flags}, адрес совпал {saved.Server==desired.Server}");
            }
            Inspect("до уведомления");
            Refresh();
            Inspect("после уведомления");
            Thread.Sleep(250);
            Inspect("после ожидания");
            return Read();
        }
        finally
        {
            Marshal.FreeHGlobal(list.Connection);
            Marshal.FreeHGlobal(list.Options);
            if(address) Marshal.FreeHGlobal(value);
        }
    }

    internal static void Refresh()
    {
        // INTERNET_OPTION_PROXY_SETTINGS_CHANGED broadcasts the new proxy to WinINet sessions.
        // Old WinINet implementations may only accept SETTINGS_CHANGED and REFRESH.
        _ = Notify(IntPtr.Zero, 95, IntPtr.Zero, 0);
        if (!Notify(IntPtr.Zero, 39, IntPtr.Zero, 0) || !Notify(IntPtr.Zero, 37, IntPtr.Zero, 0)) Fail();
    }

    public void Write(ProxyState state) => WriteOptions(state, false);

    // Independent WinINet A entry point for legacy RAS providers. Refuse lossy
    // conversion so that a similarly named phonebook entry can never be selected.
    internal void WriteLegacy(ProxyState state)
    {
        if (string.IsNullOrWhiteSpace(connection)) throw new VpnError("Нет имени RAS.");
        WriteOptions(state, true);
    }

    private void WriteOptions(ProxyState state, bool legacy)
    {
        IntPtr Encode(string text)
        {
            if (!legacy) return Marshal.StringToHGlobalUni(text);
            var bytes = Marshal.StringToHGlobalAnsi(text);
            if (Marshal.PtrToStringAnsi(bytes) == text) return bytes;
            Marshal.FreeHGlobal(bytes);
            throw new VpnError("Имя или настройки RAS не представимы в кодировке Windows.");
        }
        var server = IntPtr.Zero;
        var bypass = IntPtr.Zero;
        var entry = IntPtr.Zero;
        OptionList list = default;
        try
        {
            server = Encode(state.Server);
            bypass = Encode(state.Bypass);
            if (legacy) entry = Encode(connection!);
            list = Build(new[] {
                new Option { Id = Flags, Value = new IntPtr(state.Flags) },
                new Option { Id = Server, Value = server },
                new Option { Id = Bypass, Value = bypass }
            });
            if (legacy)
            {
                Marshal.FreeHGlobal(list.Connection);
                list.Connection = entry;
                entry = IntPtr.Zero;
            }
            if (!(legacy ? InternetSetOptionA(IntPtr.Zero, PerConnectionOption, ref list, list.Size) :
                InternetSetOption(IntPtr.Zero, PerConnectionOption, ref list, list.Size))) Fail();
            Refresh();
        }
        finally
        {
            Marshal.FreeHGlobal(entry);
            Marshal.FreeHGlobal(list.Options);
            Marshal.FreeHGlobal(list.Connection);
            Marshal.FreeHGlobal(server);
            Marshal.FreeHGlobal(bypass);
        }
    }

    [DllImport("wininet.dll", EntryPoint = "InternetSetOptionA", ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool InternetSetOptionA(IntPtr internet, uint option, ref OptionList list, uint size);

    private OptionList Build(Option[] options)
    {
        var list = new OptionList { Connection = Marshal.StringToHGlobalUni(connection), Size = (uint)Marshal.SizeOf<OptionList>(), Count = (uint)options.Length,
            Options = Marshal.AllocHGlobal(Marshal.SizeOf<Option>() * options.Length) };
        for (var i = 0; i < options.Length; i++) Marshal.StructureToPtr(options[i], At(list, i), false);
        return list;
    }

    private static IntPtr At(OptionList list, int index) => IntPtr.Add(list.Options, index * Marshal.SizeOf<Option>());
    private static string Text(Option option) => Marshal.PtrToStringUni(option.Value) ?? "";
    private static void Fail() => throw new Win32Exception(Marshal.GetLastWin32Error());

    [DllImport("wininet.dll", EntryPoint = "InternetQueryOptionW", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool InternetQueryOption(IntPtr internet, uint option, ref OptionList list, ref uint size);

    [DllImport("wininet.dll", EntryPoint = "InternetSetOptionW", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool InternetSetOption(IntPtr internet, uint option, ref OptionList list, uint size);

    [DllImport("wininet.dll", EntryPoint = "InternetSetOptionW", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool Notify(IntPtr internet, uint option, IntPtr buffer, uint size);

    [DllImport("winhttp.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool WinHttpGetIEProxyConfigForCurrentUser(out EffectiveOptions options);

    [DllImport("kernel32.dll")]
    private static extern IntPtr GlobalFree(IntPtr memory);
}

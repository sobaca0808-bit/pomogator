using System.Net;
using System.Text.RegularExpressions;

namespace Pomogator.Vpn;

public sealed record ProxyState(uint Flags, string Server, string Bypass, string Pac)
{
    public const uint Direct = 1;
    public const uint ExplicitProxy = 2;
    public const uint AutomaticScript = 4;
    public const uint AutoDetect = 8;

    public bool InUse => (Flags & (ExplicitProxy | AutomaticScript)) != 0 || Pac.Length != 0;

    internal ProxyState ForLoopback(int port) => this with { Flags = Direct | ExplicitProxy, Server = $"127.0.0.1:{port}" };
}

public sealed record ProxyRecovery(ProxyState Before, ProxyState Applied, string? Connection = null, string? ActiveRas = null, ProxyRecovery? Lan = null, bool Legacy = false, byte[]? RasOriginal = null, byte[]? RasInstalled = null, ProxyState? PendingAddress = null, Guid? SessionId = null);

public enum RestoreResult { Restored, AlreadyRestored, ChangedElsewhere }

public interface IProxySettings
{
    ProxyState Read();
    void Write(ProxyState state);
}

public static class ProxyControl
{
    public static WebProxy VerifiedWindowsProxy(ProxyState effective, int port)
    {
        var server = $"127.0.0.1:{port}";
        var configured = effective.Server.Trim();
        var https = configured.Contains('=')
            ? configured.Split(';', StringSplitOptions.TrimEntries)
                .Where(item => item.StartsWith("https=", StringComparison.OrdinalIgnoreCase))
                .Select(item => item[6..]).ToArray()
            : new[] { configured };
        if ((effective.Flags & ProxyState.ExplicitProxy) == 0 ||
            (effective.Flags & (ProxyState.AutoDetect | ProxyState.AutomaticScript)) != 0 ||
            effective.Pac.Length != 0 || https.Length != 1 ||
            !(https[0] == server || https[0] == "http://" + server))
            throw new VpnError("Windows не подтвердила наш прокси для активного подключения.", Check.Https);
        var bypass = effective.Bypass.Split([';', ' ', '\t'], StringSplitOptions.RemoveEmptyEntries);
        return new WebProxy("http://" + server) {
            BypassProxyOnLocal = bypass.Contains("<local>", StringComparer.OrdinalIgnoreCase),
            BypassList = bypass.Where(item => !item.Equals("<local>", StringComparison.OrdinalIgnoreCase))
                .Select(item => "^" + (item.Contains("://") ? "" : "[^:]+://") +
                    Regex.Escape(item).Replace(@"\*", ".*") + @"(?::\d+)?$").ToArray()
        };
    }

    public static ProxyRecovery Prepare(IProxySettings settings, int port)
    {
        var before = settings.Read();
        if (before.InUse)
            throw new VpnError("В Windows уже включён прокси или автоматический сценарий. Оставьте локальный режим или освободите системный прокси в другом приложении.");
        return new ProxyRecovery(before, before.ForLoopback(port));
    }

    // The caller holds an exclusive per-user lock and has saved an encrypted recovery record.
    public static void Apply(IProxySettings settings, ProxyRecovery recovery)
    {
        if (!TryApply(settings, recovery, () => {}, _ => {}))
            throw new VpnError("WinINet вернул прежние параметры после записи.");
    }

    // Only a verified no-op can authorize trying another settings scope.
    public static bool TryApply(IProxySettings settings, ProxyRecovery change, Action refresh, Action<string> log)
    {
        if (settings.Read() != change.Before)
            throw new VpnError("Настройки прокси изменились после проверки. Запись отменена.");
        settings.Write(change.Applied);
        for (int i = 0; i < 4; i++)
        {
            var value = settings.Read();
            if (value == change.Applied) { log("WinINet подтвердил запись, чтение №" + (i + 1)); return true; }
            if (value != change.Before)
                throw new VpnError($"WinINet вернул другие параметры. Флаги {value.Flags}, адрес совпал: {value.Server == change.Applied.Server}, обход совпал: {value.Bypass == change.Applied.Bypass}, PAC совпал: {value.Pac == change.Applied.Pac}. Запись остановлена.");
            if (i == 0) { log("WinINet вернул прежнее значение. Обновляем параметры Windows."); refresh(); }
            if (i < 3) Thread.Sleep(100 << i);
        }
        return false;
    }

    public static bool ApplyPair(IProxySettings lan, IProxySettings ras, ProxyRecovery plan,
        Action refresh, Action<string> log, Func<bool> sameConnection)
    {
        var local = plan.Lan ?? throw new InvalidOperationException();
        if (!sameConnection() || ras.Read() != plan.Before || lan.Read() != local.Before)
            throw new VpnError("Параметры подключения изменились до записи.");
        if (!TryApply(lan, local, refresh, log))
            throw new VpnError("Windows не применила прокси LAN.");
        if (!sameConnection() || lan.Read() != local.Applied)
            throw new VpnError("Соединение изменилось при настройке LAN.");
        var state = ras.Read();
        if (state == plan.Applied) { log("PPPoE унаследовало прокси LAN."); return true; }
        if (state != plan.Before)
            throw new VpnError("Настройки PPPoE изменены извне. Перезапись отменена.");
        log("Применяем идентичный адрес прокси к активному PPPoE.");
        return TryApply(ras, plan, refresh, log);
    }

    // A recovery record is an authorization to undo exactly a previous local proxy
    // transaction, not a general-purpose settings import. Older DPAPI records have
    // no SessionId; they still have to pass every structural and current-state check.
    public static void ValidateRecovery(ProxyRecovery plan)
    {
        static int CheckPlan(ProxyRecovery item)
        {
            if (item.Before.InUse || item.Before.Pac.Length != 0 ||
                (item.Before.Flags & ~(ProxyState.Direct | ProxyState.AutoDetect)) != 0 ||
                !IPEndPoint.TryParse(item.Applied.Server, out var end) ||
                !end.Address.Equals(IPAddress.Loopback) || end.Port == 0 ||
                item.Applied != item.Before.ForLoopback(end.Port) ||
                item.PendingAddress is { } pending && pending != (item.Before with { Server = item.Applied.Server }) ||
                item.SessionId == Guid.Empty)
                throw new VpnError("Запись восстановления прокси не подтверждает собственную безопасную транзакцию. Запись сохранена.");
            return end.Port;
        }
        var port = CheckPlan(plan);
        if (plan.Lan is { } lan)
        {
            if (lan.Lan != null || lan.Connection != null || lan.ActiveRas != null ||
                lan.Legacy || lan.RasOriginal != null || lan.RasInstalled != null || lan.PendingAddress != null ||
                lan.SessionId != plan.SessionId || CheckPlan(lan) != port)
                throw new VpnError("Запись восстановления LAN не соответствует текущей транзакции.");
        }
    }

    public static RestoreResult RestorePair(IProxySettings primary, IProxySettings lan, ProxyRecovery plan)
    {
        ValidateRecovery(plan);
        // Restore LAN last. A Windows connection may inherit the LAN state.
        RestoreResult a, b = RestoreResult.AlreadyRestored;
        try { a = Restore(primary, plan); }
        finally { if (plan.Lan is { } local) b = Restore(lan, local); }
        if (a == RestoreResult.ChangedElsewhere || b == RestoreResult.ChangedElsewhere)
            return RestoreResult.ChangedElsewhere;
        if (primary.Read() != plan.Before || plan.Lan is { } saved && lan.Read() != saved.Before)
            throw new VpnError("Не подтверждено восстановление обеих областей WinINet.");
        return a == RestoreResult.Restored || b == RestoreResult.Restored ? RestoreResult.Restored : RestoreResult.AlreadyRestored;
    }

    public static RestoreResult Restore(IProxySettings settings, ProxyRecovery recovery)
    {
        ValidateRecovery(recovery);
        var current = settings.Read();
        if (current == recovery.Before) return RestoreResult.AlreadyRestored;
        if (current != recovery.Applied && current != recovery.PendingAddress) return RestoreResult.ChangedElsewhere;
        settings.Write(recovery.Before);
        if (settings.Read() != recovery.Before)
            throw new VpnError("Windows не подтвердила восстановление прокси. Сохранена запись восстановления.");
        return RestoreResult.Restored;
    }
}

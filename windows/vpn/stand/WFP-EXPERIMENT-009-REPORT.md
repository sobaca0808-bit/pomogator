# ПОМОГАТОР VPN 0.4.13 — эксперимент №009
Дата: 29.12.2026 (МСК). Изолированные GitHub-hosted Windows Server 2022 Datacenter 10.0.20348, два независимых runner. [CI](https://github.com/sobaca0808-bit/pomogator/actions/runs/52396986460), коммит 078cf1a9150eac556a8848c91c783386f1266199.
[Штатное отключение](https://github.com/sobaca0808-bit/pomogator/actions/runs/52396986460/job/162075555954), [данные](https://github.com/sobaca0808-bit/pomogator/actions/runs/52396986460/artifacts/18091723239).
[Авария активного ядра](https://github.com/sobaca0808-bit/pomogator/actions/runs/52396986460/job/162075556429), [данные](https://github.com/sobaca0808-bit/pomogator/actions/runs/52396986460/artifacts/18091289045).

## Результат
Оба jobs SUCCESS, оба `ACCEPTED=True`. Точный двигатель B из №008 SHA-256 `461b46cfc78b16e43cd80d22c2a04f5ccf63c8e8066509241779bdad5109fecc`; повторно не компилировался. Исходный ZIP №008/A SHA-256 `9050a8fb161388ca6c22ff05455106a1b37ff23a52954f9f0538edaa71e464bf`. TAP 9.27.0.0, CAT Valid, установлен штатным кодом. Ветка из отчёта №008, версия окна/managed metadata 0.4.13. Сетевой код и правила WFP B не изменены. Дополнения к C# только при TUN_AB_UI, кроме номера версии; оснастка отделена от полевой сборки.

| Проверка | Штатный | Авария активного Xray |
|---|---|---|
| HTTPS VLESS до TAP | HTTP200 + данные, 189 ms | HTTP200 + данные, 202 ms |
| DNS UDP через TAP | ответ IPv4, 5 ms | ответ IPv4, 7 ms |
| HTTPS TUN без системного прокси | TLS с проверенным именем, HTTP200, 182 ms | TLS с проверенным именем, HTTP200, 199 ms |
| Дополнительный GET: TAP IF24 | HTTP200, 1265 bytes, 2360 ms; local port54051 | HTTP200, 1265 bytes, 2361 ms; local port62440 |
| Путь | EXAMPLE_CAPTURE_RESULT match=True cleanup=True raw_removed=True; EXAMPLE_PATH MATCH, ETW EventsLost/LogBuffersLost/RealTimeBuffersLost=0; peer scope=True, route IF14 | то же, другой сокет |
| Независимый curl без прокси | 3/3, точное тело 1265 bytes | 3/3, точное тело 1265 bytes |
| WFP новое правило | count1, точный physical LUID | count1, точный physical LUID |
| Прямое TCP подключение через физический IF14, чужой процесс | до CONNECTED, при TAP SOCKET_ERROR, WFP filter82157 non-peer default deny, port54939, app+tuple+window true, после CONNECTED | до CONNECTED, при TAP SOCKET_ERROR, WFP filter82714 non-peer default deny, port53311, app+tuple+window true, после CONNECTED |
| Восстановление/обычный HTTPS | True | True |
| Полевая 10054 | UNKNOWN | UNKNOWN |

Транспорт действительно VLESS raw TLS с одноразовым UUID и временным сертификатом; штатное окно и реальный TAP/WFP/gVisor. Сервер VLESS Xray слушает nonloopback IPv4 **на той же VM**, с маршрутом к HTTP/DNS fixture только от authenticated stand-vless inbound. Readiness inbound blackhole. HTTPS fixture на документационном IPv4 198.51.100.10, частная цепочка сертификата с проверкой имени и цепочки; доверие Windows не менялось. Дополнительные проверки отвергают неправильное имя и чужую цепочку. Не публичный сервер и не пользовательский профиль REALITY; DNS в fixture специально перенаправлен, не подтверждение внешнего DNS/DoH. В журнале legacy слова WINTUN означают прежние подписи, а SELECTED_DEVICE=tap PROVED=True и tcp_stack=gvisor device=tap — фактический адаптер. В обоих: 
- HTTPS TUN Xray TUN ↑/↓ 523/2770, transport VLESS ↑/↓ 549/2772; не трактовать внутренний счётчик как приложение (приложение прочло 1265).
- EXAMPLE_PEER ESTABLISHED с точным источником и маршрутом14; это не наблюдение пакета внешнего сервера на физическом NIC. Сопоставление WFP отрицательного контроля точное, история WFP LOSS=UNKNOWN.
- VLESS до/через TAP доказан в контролируемой схеме; №008 отдельно проверил реальный **внешний** HTTPS endpoint через Xray без VLESS. Совместное испытание удалённого VLESS и TAP отсутствует.

## Автоматический откат при активной аварии
После действительного `AB_UI Connected proof=True` и независимого HTTPS на втором runner:
```
AB_RUNTIME_FAULT_BEGIN connected=True exact_image=True if=24 pid=1048
AB_RUNTIME_FAULT_EXIT expected=True confirmed=True
AB_RUNTIME_FAULT_MONITOR True helperStopped=False ready=False
AB_EXPECTED_RUNTIME_WARNING (stand modal only suppressed)
AB_RUNTIME_FAULT_AUTO_RESTORED True
AB_RESTORE True phase=Error
```
Только в TUN_AB_UI вызвана остановка единственного подтверждённого дочернего xray-tun.exe. Штатный Monitor обнаружил потерю готовности, восстановление запустилось без ручного StopFromUi. Диалог ожидаемого отказа подавлен только стендовой компиляцией для автоматического испытания; в полевой версии исходное предупреждение сохранено. Проверка не имитирует убийство всего приложения или потерю питания, не обещает отсутствие утечек во время переходного интервала аварии.

В обоих сценариях после завершения: ROUTES 36/36, DNS 10/10, INTERFACE_SETTINGS 10/10, ADAPTERS 2/2, PNP 2/2; сравнение полных мультимножеств MATCH=True, OWN_TEMP_ROUTES_AFTER=0. APP_RESTORE/ORDINARY_HTTPS/EXACT_PNP_SAVED/REPEAT_NOOP/WRONG_ID_REJECTED/MISSING_ID_REJECTED/FOREIGN_PRESERVED=True. Чужой созданный только для стенда неактивный Wintun сохранён в момент проверки. Удалён после проверок через собственный handle. Защита Defender изначально realtime/on-access false в образах runner; штатный gate обеспечил включение перед испытаниями, после все пять показателей true. Не отключалась защита, не добавлялись исключения. На пользовательском ПК ничего не запускалось, main не менялся.
 
```
EXPERIMENT009 scenario=normal VLESS_FIXTURE_ONLY=True INNER_HTTPS=True PHYSICAL_CANARY=True RESTORE=True ACCEPTED=True FIELD_10054=UNKNOWN
EXPERIMENT009 scenario=active-fault VLESS_FIXTURE_ONLY=True INNER_HTTPS=True PHYSICAL_CANARY=True RESTORE=True ACCEPTED=True FIELD_10054=UNKNOWN
```
Отдельная доставка обычного ZIP 0.4.13: разрешена техническая сборка после двух функциональных PASS; требуется Defender, Chrome Safe Browsing, Explorer, обычный запуск без обхода предупреждений. Не считать полевую 10054 устранённой. Полевой запуск только по отдельному согласованию. PPPoE, ICS, UBoost, Kaspersky, удалённая REALITY, Wintun fallback, Windows 10/11 физический ПК не проверены в №009.

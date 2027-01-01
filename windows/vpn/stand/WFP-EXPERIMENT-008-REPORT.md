# ПОМОГАТОР VPN — эксперимент №008: точечное разрешение внешней повторной авторизации Xray
Дата завершения: 29.12.2026 (МСК). Изолированная GitHub-hosted Windows Server 2022 Datacenter 10.0.20348. Ветка `test/0412-wfp-experiment-008`; коммит испытания `6ddca27b628a2bd39c6997da296fc39441f797a0`.
[Журнал CI](https://github.com/sobaca0808-bit/pomogator/actions/runs/52391623962/job/162057364062) • [обезличенные доказательства](https://github.com/sobaca0808-bit/pomogator/actions/runs/52391623962/artifacts/18088984681) • [внутренний проверенный двигатель, НЕ релиз](https://github.com/sobaca0808-bit/pomogator/actions/runs/52391623962/artifacts/18091720218).

## Результат
**WFP008_AB_PROVEN=True.** Дефект внешнего TCP в лабораторном сценарии №007/008 исправлен точечным правилом. Подтверждены HTTPS-ответ и тело, блокирование двух посторонних прямых подключений, независимое блокирующее правило Windows и штатное восстановление. Это не доказательство исправления полевой 10054. VLESS, внутренний HTTPS через TUN, PPPoE, UDP, IPv6, аварийное завершение в №008 не испытывались; потери истории WFP UNKNOWN. Полевая сборка не публикуется.

## Единственное изменение сетевой политики
Патч `windows/vpn/stand/Apply-Wfp008.py` применяется после №004 к точному архиву исходников SHA-256 `e8c82d17ed142fb8523d801a452da4e5228c10fbd7e4e5c6fe92fa3078c37e9f`. Один отдельный мягкий permit (flags=0, weightXray=6) на ALE_AUTH_CONNECT_V4 с восемью одновременно обязательными условиями: IS_REAUTHORIZE, точный ALE_APP_ID уже выбранного canonical Xray image, TCP, точный удалённый IPv4 и порт, точный исходный IPv4, LOCAL_INTERFACE и ARRIVAL_INTERFACE равные подтверждённому uplink LUID. NEXTHOP не требуется именно в этом дополнительном правиле повторной авторизации. Не добавляется для UDP или PPP; IPv6 не меняется. Старые правила первичной авторизации, redirector, №004 для внутреннего TAP, peer/non-peer default deny и другие WFP-подуровни не изменены. Условие локального эфемерного порта в правиле не фиксируется: сохраняется узкий endpoint/app/interface scope; порты измеряются в фактических испытаниях. 
Первый CI [52390701305](https://github.com/sobaca0808-bit/pomogator/actions/runs/52390701305) остановился до компиляции и сетевых попыток: защитная проверка формы вызова обнаружила, что исходник канонизирует AppID через ids[len(ids)-1]. Исправлена только точка вставки (один существующий canonical вызов, без дополнительного разрешения legacy identity). Повторный запуск полностью успешен. Go 1.27.3. Пять именованных Go-тестов PASS (включая четыре подслучая нового теста TCP/UDP Ethernet/PPP), нативный WFP тест PASS.
Исходный архив A SHA-256 `9050a8fb161388ca6c22ff05455106a1b37ff23a52954f9f0538edaa71e464bf`, A xray-tun.exe SHA-256 `da1fb43d4bf25ea4c768aa930df370fd4b8c0b8722c01eb696cc9d4c172bf310`.
B xray-tun.exe SHA-256 `461b46cfc78b16e43cd80d22c2a04f5ccf63c8e8066509241779bdad5109fecc`. B собран из закреплённого исходника с №004 и новым правилом, отдельным идентификатором сборки. Тот же runner, фиксированный IPv4 httpbin.org/delay/8, строгая TLS-проверка имени и цепочки, идентичный способ запроса с уникальным nonce, signed TAP 9.27.0.0 CAT Valid; TAP IF23, uplink IF14, peer route14, DNS/public route23. Запрос идёт через локальный аутентифицированный CONNECT и scoped TCP relay Xray: не является реальным VLESS или внутренним TUN HTTPS. Не используется профиль пользователя. 

## A/B
| Проверка | A, исходный | B, новое правило |
|---|---|---|
| До TAP: TLS, HTTP200 и тело | 330 байт, nonce=True, 8008.5 ms | 330 байт, nonce=True, 8009.3 ms |
| Новый WFP permit | нет | 1, ID84485, action 0x1002, weight6, conditions8, LOCAL=ARRIVAL=1689399699963904 (physical uplink LUID) |
| Активный TAP: внешний TCP | A1:54271 → A2:443, PID8056, ESTABLISHED | A1:51031 → A2:443, PID3168, SYN_SENT и ESTABLISHED |
| TLS | TLS1.3, GET передан | TLS1.3, GET передан |
| Результат приложения | EndOfStreamException 0x80070026 при чтении HTTPS-ответа | HTTP200, тело 330 байт, echo nonce=True, первый байт через 8009.7 ms |
| Drop на связанном сокете | 83753 Xray peer default deny, inbound reauth reason3 | история: 0 совпадающих drop, потери UNKNOWN |
| Штатный откат | PASS | PASS |

A: окно FILETIME 134429680837365423–134429680917785651; TCP state=5 на 134429680837564072. WFP:
```
WFP007_EVENT ft=134429680917749919 app_match=True source=A1 peer=A2:443 port=54271 type=3 flags=1919 classify_drop=True filter=83753 layer_id=48 direction=14592 reauth_reason=3 reauth_flag=True
WFP004_NATIVE_FILTER id=83753 name=Xray TUN: peer default deny layer={C38D57D1-05A7-4C33-904F-7FBCEEE60E82} provider=NONE action=0x1001 conditions=1 weight=4
WFP008_JOIN stage=ACTIVE exact_observed_tuple=True filter=83753 lookup_count=1 layer=48 direction=14592 reauth_reason=3 reauth_flag=True port=54271
ACTIVE FAIL phase=https-response EndOfStreamException 0x80070026
```
Drop ~3.5732 ms до конца попытки, а не до доказанной точной метки возврата ошибки. Два дополнительных события filter=0 UNKNOWN. 515 TCP samples, errors0.
B: окно FILETIME 134429681041433189–134429681121847845; state=5 на 134429681041679810; QPC write 5592325700, first-byte 5672422969, frequency 10000000 Hz. 513 TCP samples, errors0.
```
ACTIVE_RESULT HTTP=200 BODY_BYTES=330 REQUEST_ECHO=True delayed_ms=8009.7 PASS=True
WFP007_ENUM status=0 seen=36 peer_events=0 peer_drops=0 missing_header=0 capped=False losses=UNKNOWN stage=ACTIVE
```
Не утверждать, что значения всех условий конкретного входящего пакета сняты или потерь нет. Контраст функциональный и подтверждённый положительным A drop, совпадением tuple+app ID+времени, фактическим новым правилом B и ответом B.

## Отрицательные проверки
До B прямые TCP handshakes к обоим проверяемым адресам без полезной нагрузки успешны. При B другой процесс (PowerShell) привязан к физическому IPv4, попытки с назначенными портами 51036 (точный peer) и 51037 (другой peer) получили WinSock 10013, собственные Xray peer/non-peer default deny IDs84493/84494, точные appID/tuple/port. `FOREIGN_CANARIES_PASS=True`. Это тест двух прямых исходящих попыток, не полный тест всех утечек/сетевых протоколов или реавторизации всех чужих Established потоков.
На новом B сокете A1:51039 → A2:443, PID3168, TLS1.3 и GET переданы. Стенд добавил только временное блокирующее правило Windows для точного image/IPv4/портов и удалил его по своему имени после сбора доказательства. WFP event ft=134429681215490535, app_match=True, filter85147 (provider Windows, action block, Xray=False), direction14592, reauth_reason3; оконное сопоставление True. EndOfStreamException, VETO_HTTPS_PASS=False, INDEPENDENT_VETO=True, OWN_VETO_RULE_REMOVED=True. Это демонстрирует действие независимого запрета в проверенном сценарии, не глобальную гарантию всех сторонних фильтров.
 
## Восстановление и защита
В A и B STOP_RESULT clean=True recovery_record_absent=True, ROUTES 31/31 DNS 8/8 INTERFACE_SETTINGS 8/8 ADAPTERS 1/1 PNP 1/1, все MATCH=True, REMOVED=0 ADDED=0. После каждого ORDINARY_HTTPS_STATUS=200 CURL_EXIT=0. Защита Defender на первоначальном runner не гарантировалась (realtime/on-access false), штатный protection gate включил и проверил её до испытания; после все пять показателей true: antivirus, real-time, on-access, behavior, IOAV. Сканы A/B без зарегистрированных обнаружений. Защита не отключалась, исключения не добавлялись; аудит не изменялся. Только временное отдельное **блокирующее** правило для отрицательного контроля на VM. Main и ПК Эдварда не изменены.

```
EXPERIMENT008 variant=A CONTROL_VALID=True OUTER_HTTPS_PASS=False PEER_DENY=True FOREIGN_CANARIES=False INDEPENDENT_VETO=False RESTORED=True FIELD_10054=UNKNOWN RELEASE=False
EXPERIMENT008 variant=B CONTROL_VALID=True OUTER_HTTPS_PASS=True PEER_DENY=False FOREIGN_CANARIES=True INDEPENDENT_VETO=True RESTORED=True FIELD_10054=UNKNOWN RELEASE=False
WFP008_AB_PROVEN=True FIELD_10054=UNKNOWN RELEASE=False
```
A FOREIGN_CANARIES=False/INDEPENDENT_VETO=False означают, что отрицательные контроли предназначались только B и в A не проводились.

## Следующий этап №009
На основе проверенного хеша B, без расширения правил: проверить реальный VLESS и внутренний HTTPS (HTTP200 и тело, подтверждённый TAP, не только локальный прокси), одно штатное и одно контролируемое аварийное отключение с точным сравнением сети/PnP. Отдельно проверять фактические границы leak protection, не объявлять полевой 10054 исправленным. Если приёмка пройдёт, подготовить 0.4.13 для отдельного согласованного полевого испытания. 

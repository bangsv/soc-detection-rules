# Поведенческое сопоставление артефактов

Кроме того, перечисленные артефакты можно приблизительно сопоставить с фреймворком MITRE ATT&CK, чтобы проводить анализ на основе поведения:

 - [TA0002 - Выполнение](#ta0002-execution)
 - [TA0003 - Закрепление](#ta0003-persistence)
 - [TA0008 - Боковое перемещение](#ta0008-lateral-movement)

## TA0002 Выполнение
Приведённые ниже артефакты относятся к тактике [выполнения](https://attack.mitre.org/tactics/TA0002/). MITRE определяет выполнение следующим образом:

> ...техники, в результате применения которых контролируемый противником код выполняется на локальной или удалённой системе. 

Перечисленные ниже артефакты могут оказаться полезными для выявления случаев выполнения на конечной точке:

| Тип артефакта | Артефакт |
| - | - |
| Файловая система | [Prefetch](execution/prefetch.md) |
| Журнал событий | [Security/4688: A new process has been created](execution/evtx-4688-process-created.md) |
| Реестр/Память | [ShimCache](execution/shimcache.md) |
| Реестр | [AmCache.hve](execution/amcache.md) |
| Файловая система | [Scheduled Task Files](persistence/task-scheduler-files.md) |
| Журнал событий | [TaskScheduler/Operational Log](persistence/task-scheduler-operational-log.md) |
| Реестр/Файловая система | [SRUM Database](execution/srum-db.md) |
| Файловая система | [Program Compatibility Assistant (PCA) - PcaAppLaunchDic.txt](execution/program-compatibility-assistant.md) |
| Реестр | [Background Activity Montitor](execution/bam-dam.md) |
| Файловая система | [Detection History Files](file-activity/detectionhistory.md) |
| Файловая система | [Program Compatibility Assistant (PCA) - PcaAppLaunchDic.txt](execution/program-compatibility-assistant.md) |
| Реестр | [Tracing Registry Keys](network/tracing-keys.md) |
| Журнал событий | [Microsoft-Windows-Shell-Core/Operational/9707: Command Execution Started](execution/evtx-9707-shell-core.md) |
| Файловая система | [AutomaticDestinations Jumplists](file-activity/automatic-destinations.md) |
| Файловая система | [Windows Error Reporting Files (.WER)](execution/wer-files.md) |


## TA0003 Закрепление
Приведённые ниже артефакты относятся к [действиям по закреплению](https://attack.mitre.org/tactics/TA0003/). MITRE определяет закрепление следующим образом:

> Закрепление — это техники, которые противник использует для сохранения доступа к системам после перезагрузок, смены учётных данных и других прерываний, способных прервать этот доступ. 

Перечисленные ниже артефакты могут оказаться полезными для выявления случаев закрепления на конечной точке:

| Тип артефакта | Артефакт |
| - | - |
| Реестр | [Run/RunOnce Keys](persistence/reg-run-runonce.md) |
| Журнал событий | [TaskScheduler/Operational Log](persistence/task-scheduler-operational-log.md) |
| Файловая система | [Scheduled Task Files](persistence/task-scheduler-files.md) |
| Журнал событий | [Security/4720: A user account was created](account/evtx-4720-account-created.md) |
| Журнал событий | [WMI-Activity/Operational/5861: New WMI Event Consumer](persistence/evtx-5861-event-consumer-created.md) |
| Реестр | [Image File Execution Options](persistence/image-file-execution-options.md) |
| Журнал событий | [Microsoft-Windows-Shell-Core/Operational/9707: Command Execution Started](execution/evtx-9707-shell-core.md) |
| Реестр | [Services Registry Keys](persistence/registry-services.md) |
| Журнал событий | [Security/7045: Service Installed](persistence/evtx-7045-service-install.md) |
| Реестр | [Image File Execution Options](persistence/image-file-execution-options.md) |
| Журнал событий | [Microsoft-Windows-Shell-Core/Operational/9707: Command Execution Started](execution/evtx-9707-shell-core.md) |

## TA0008 Боковое перемещение
Приведённые ниже артефакты относятся к [действиям по боковому перемещению](https://attack.mitre.org/tactics/TA0008/). MITRE определяет боковое перемещение следующим образом:

> техники, которые противник использует для входа в удалённые системы в сети и управления ими.

Перечисленные ниже артефакты могут оказаться полезными для выявления случаев бокового перемещения к конечной точке или от неё:

| Тип артефакта | Артефакт |
| - | - |
| Журнал событий | [TaskScheduler/Operational Log](persistence/task-scheduler-operational-log.md) |
| Файловая система | [Scheduled Task Files](persistence/task-scheduler-files.md) |
| Журнал событий | [Security/4778: Session reconnected](network/evtx-4778-session-reconnected.md) |
| Журнал событий | [TerminalServices-RDPClient/Operational/1024: RDP ClientActiveX is trying to connect to the server](network/evtx-1024-rdp-activex.md) |
| Журнал событий | [Security/4648: Logon using explicit credentials](account/evtx-4648-explicit-credentials.md) |
| Журнал событий | [Security/4624: An account was successfully logged on](account/evtx-4624-successful-logon.md) |
| Журнал событий | [Security/4625: An account failed to log on](account/evtx-4625-failed-logon.md) |
| Файловая система | [RDP Persistent Bitmap Cache](network/rdp-bitmap-cache.md) |
| Реестр | [Terminal Server Client Registry Keys](network/terminal-server-client-keys.md) |
| Журнал событий | [Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational/1149](network/terminal-services-remote-1149.md) |
| Журнал событий | [Microsoft-Windows-TerminalServices-LocalSessionManager/Operational/21: Session logon succeeded](network/terminal-services-local-21.md) |
| Журнал событий | [Microsoft-Windows-TerminalServices-LocalSessionManager/Operational/24: Session has been disconnected](network/terminal-services-local-24.md) |

<p align="right">(<a href="#readme-top">back to top</a>)</p>

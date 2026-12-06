# Артефакты по задачам — часть 1

## Выполнение

Артефакты выполнения могут предоставить следующие сведения:

### Выполнение — параметры командной строки
>Какая командная строка использовалась для запуска этого процесса?

 - [Security/4688: A new process has been created](execution/evtx-4688-process-created.md)
 - [Scheduled Task Files](persistence/task-scheduler-files.md)
 - [TaskScheduler/Operational Log](persistence/task-scheduler-operational-log.md)
 - [Detection History Files](file-activity/detectionhistory.md)
 - [Microsoft-Windows-Shell-Core/Operational/9707: Command Execution Started](execution/evtx-9707-shell-core.md)
- [winget Activity](/user-activity/winget.md)

### Выполнение — первый запуск
>Когда этот исполняемый файл был впервые запущен?
 - [Prefetch](execution/prefetch.md)
 - [AmCache.hve](execution/amcache.md)
 - [Scheduled Task Files](persistence/task-scheduler-files.md)
 - [TaskScheduler/Operational Log](persistence/task-scheduler-operational-log.md)
 - [Microsoft-Windows-PowerShell/Operational/4104: PowerShell Script Block Logging](execution/evtx-4104-script-block-logging.md)
 - [AutomaticDestinations Jumplists](file-activity/automatic-destinations.md)

### Выполнение — последний запуск
>Когда этот исполняемый файл запускался в последний раз?
 - [Prefetch](execution/prefetch.md)
 - [Scheduled Task Files](persistence/task-scheduler-files.md)
 - [TaskScheduler/Operational Log](persistence/task-scheduler-operational-log.md)
 - [Background Activity Montitor](execution/bam-dam.md)
 - [Program Compatibility Assistant (PCA) - PcaAppLaunchDic.txt](execution/program-compatibility-assistant.md)
 - [AutomaticDestinations Jumplists](file-activity/automatic-destinations.md)

### Выполнение — разрешения / учётная запись
>Какие разрешения имеет процесс?
>Какая учётная запись запустила процесс?
 - [Security/4688: A new process has been created](execution/evtx-4688-process-created.md)
 - [Scheduled Task Files](persistence/task-scheduler-files.md)
 - [Background Activity Montitor](execution/bam-dam.md)
 - [SRUM Database](execution/srum-db.md)
 - [Microsoft-Windows-Shell-Core/Operational/9707: Command Execution Started](execution/evtx-9707-shell-core.md)
 - [AutomaticDestinations Jumplists](file-activity/automatic-destinations.md)

### Выполнение — дерево процессов
>Как возник этот процесс? Что его запустило? Доступен ли ProcessID?
 - [Security/4688: A new process has been created](execution/evtx-4688-process-created.md)
 - [Microsoft-Windows-PowerShell/Operational/4104: PowerShell Script Block Logging](execution/evtx-4104-script-block-logging.md)
 - [TerminalServices-RDPClient/Operational/1024: RDP ClientActiveX is trying to connect to the server](network/evtx-1024-rdp-activex.md)
 - [Microsoft-Windows-Shell-Core/Operational/9707: Command Execution Started](execution/evtx-9707-shell-core.md)

### Выполнение — время
>Когда был запущен этот процесс?
 - [Security/4688: A new process has been created](execution/evtx-4688-process-created.md)
 - [Scheduled Task Files](persistence/task-scheduler-files.md)
 - [TaskScheduler/Operational Log](persistence/task-scheduler-operational-log.md)
 - [Microsoft-Windows-Shell-Core/Operational/9707: Command Execution Started](execution/evtx-9707-shell-core.md)

### Выполнение — свидетельства выполнения
>Был ли запущен процесс?
 - [AmCache.hve](execution/amcache.md)
 - [Background Activity Montitor](execution/bam-dam.md)
 - [Security/4688: A new process has been created](execution/evtx-4688-process-created.md)
 - [Prefetch](execution/prefetch.md)
 - [ShimCache](execution/shimcache.md)
 - [SRUM Database](execution/srum-db.md)
 - [Detection History Files](file-activity/detectionhistory.md)
 - [Scheduled Task Files](persistence/task-scheduler-files.md)
 - [TaskScheduler/Operational Log](persistence/task-scheduler-operational-log.md)
 - [Program Compatibility Assistant (PCA) - PcaAppLaunchDic.txt](execution/program-compatibility-assistant.md)
 - [Tracing Registry Keys](network/tracing-keys.md)
 - [Microsoft-Windows-Shell-Core/Operational/9707: Command Execution Started](execution/evtx-9707-shell-core.md)
 - [Security/5156: The Windows Filtering Platform has permitted a connection](network/evtx-5156-wfp-permitted.md)
 - [AutomaticDestinations Jumplists](file-activity/automatic-destinations.md)
 - [Windows Error Reporting Files (.WER)](execution/wer-files.md)

<p align="right">(<a href="#readme-top">back to top</a>)</p>

## Активность учётной записи

Артефакты активности учётной записи могут предоставить следующие сведения:
### Учётная запись — время создания
> Когда была создана эта учётная запись?
 - [SAM Hive](account/sam-hive.md)
 - [Security/4720: A user account was created](account/evtx-4720-account-created.md)

### Учётная запись — членство в группах
> В какие группы входит эта учётная запись?
 - [SAM Hive](account/sam-hive.md)
 - [Group Membership Registry Key](account/group-membership-key.md)

### Учётная запись — последний вход
> Когда эта учётная запись последний раз входила в систему?
 - [SAM Hive](account/sam-hive.md)

### Учётная запись — история входов
> Выявление конкретных случаев входа в учётную запись
 - [Security/4778: Session reconnected](network/evtx-4778-session-reconnected.md)
 - [Security/4648: Logon using explicit credentials](account/evtx-4648-explicit-credentials.md)
 - [Security/4624: An account was successfully logged on](account/evtx-4624-successful-logon.md)
 - [Security/4625: An account failed to log on](account/evtx-4625-failed-logon.md)

### Учётная запись — Logon ID
> Некоторые виды активности можно связать с сеансами входа с помощью `Logon ID`
 - [Security/4688: A new process has been created](execution/evtx-4688-process-created.md)
 - [Security/4720: A user account was created](account/evtx-4720-account-created.md)
 - [Security/4778: Session reconnected](network/evtx-4778-session-reconnected.md)
 - [Security/4648: Logon using explicit credentials](account/evtx-4648-explicit-credentials.md)
 - [Security/4624: An account was successfully logged on](account/evtx-4624-successful-logon.md)

### Учётная запись — относительный идентификатор (RID)
> Каков [Relative Identifier](https://en.wikipedia.org/wiki/Relative_identifier) этой учётной записи?
 - [SAM Hive](account/sam-hive.md)

### Учётная запись — идентификатор безопасности (SID)
> Каков [Security Identifier](https://en.wikipedia.org/wiki/Security_Identifier) этой учётной записи?
 - [SAM Hive](account/sam-hive.md)
 - [Security/4720: A user account was created](account/evtx-4720-account-created.md)
 - [Security/4778: Session reconnected](network/evtx-4778-session-reconnected.md)
 - [TerminalServices-RDPClient/Operational/1024: RDP ClientActiveX is trying to connect to the server](network/evtx-1024-rdp-activex.md)
 - [Security/4648: Logon using explicit credentials](account/evtx-4648-explicit-credentials.md)
 - [Security/4624: An account was successfully logged on](account/evtx-4624-successful-logon.md)
 - [Security/4625: An account failed to log on](account/evtx-4625-failed-logon.md)
 - [WMI-Activity/Operational/5861: New WMI Event Consumer](persistence/evtx-5861-event-consumer-created.md)
 - [SRUM Database](execution/srum-db.md)
 - [ProfileList](account/profile-list-key.md)
 - [Microsoft-Windows-PowerShell/Operational/4104: PowerShell Script Block Logging](execution/evtx-4104-script-block-logging.md)
 - [Recycle Bin $I/$R Files](file-activity/recycle-bin-files.md)
 - [Background Activity Montitor](execution/bam-dam.md)
 - [Microsoft-Windows-Shell-Core/Operational/9707: Command Execution Started](execution/evtx-9707-shell-core.md)
 - [Security/7045: Service Installed](persistence/evtx-7045-service-install.md)

### Учётная запись — имя пользователя
> Определение имени пользователя, связанного с конкретным SID, или артефактов, в которых предполагается найти имя пользователя
 - [ProfileList](account/profile-list-key.md)
 - [AutomaticDestinations Jumplists](file-activity/automatic-destinations.md)
 - [Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational/1149](network/terminal-services-remote-1149.md)
 - [Microsoft-Windows-TerminalServices-LocalSessionManager/Operational/21: Session logon succeeded](network/terminal-services-local-21.md)
 - [Microsoft-Windows-TerminalServices-LocalSessionManager/Operational/24: Session has been disconnected](network/terminal-services-local-24.md)

<p align="right">(<a href="#readme-top">back to top</a>)</p>

## Файловая активность

Артефакты файловой активности могут предоставить следующие сведения:

### Файл — создание
> Когда был создан файл?
 - [Zone.Identifier](file-activity/zone-identifier.md)
 - [USN Journal](file-activity/usn-journal.md)

### Файл — удаление
> Когда был удалён файл?
 - [USN Journal](file-activity/usn-journal.md)
 - [Recycle Bin $I/$R Files](file-activity/recycle-bin-files.md)

### Файл — хеш
> Каков хеш этого файла?
 - [AmCache.hve](execution/amcache.md)
 - [Detection History Files](file-activity/detectionhistory.md)

### Файл — последнее изменение
> Когда файл был изменён в последний раз?
 - [ShimCache](execution/shimcache.md)
 - [USN Journal](file-activity/usn-journal.md)

### Файл — источник
> Откуда появился этот файл?
 - [Zone.Identifier](file-activity/zone-identifier.md)

### Файл — путь
> Где находится файл?
 - [ShimCache](execution/shimcache.md)
 - [AmCache.hve](execution/amcache.md)
 - [Run/RunOnce Keys](persistence/reg-run-runonce.md)
 - [USN Journal](file-activity/usn-journal.md)
 - [Scheduled Task Files](persistence/task-scheduler-files.md)
 - [TaskScheduler/Operational Log](persistence/task-scheduler-operational-log.md)
 - [Background Activity Montitor](execution/bam-dam.md)
 - [SRUM Database](execution/srum-db.md)
 - [Detection History Files](file-activity/detectionhistory.md)
 - [Image File Execution Options](persistence/image-file-execution-options.md)
 - [Program Compatibility Assistant (PCA) - PcaAppLaunchDic.txt](execution/program-compatibility-assistant.md)
 - [Microsoft-Windows-PowerShell/Operational/4104: PowerShell Script Block Logging](execution/evtx-4104-script-block-logging.md)
 - [Recycle Bin $I/$R Files](file-activity/recycle-bin-files.md)
 - [Services Registry Keys](persistence/registry-services.md)
 - [Security/7045: Service Installed](persistence/evtx-7045-service-install.md)
 - [Security/5156: The Windows Filtering Platform has permitted a connection](network/evtx-5156-wfp-permitted.md)
 - [AutomaticDestinations Jumplists](file-activity/automatic-destinations.md)
 - [Windows Error Reporting Files (.WER)](execution/wer-files.md)
 - [Microsoft Office TrustRecords Registry Keys](/file-activity/trustrecords-registry-key.md)

### Файл — размер
> Каков размер файла на диске?
 - [ShimCache](execution/shimcache.md)
 - [USN Journal](file-activity/usn-journal.md)
 - [Recycle Bin $I/$R Files](file-activity/recycle-bin-files.md)


<p align="right">(<a href="#readme-top">back to top</a>)</p>

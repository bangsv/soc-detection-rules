# Артефакты по задачам — часть 2

## Сетевая активность

Артефакты сетевой активности могут предоставить следующую информацию:

### Сетевая активность — признаки сетевой активности
> Есть ли признаки сетевой активности?
 - [TerminalServices-RDPClient/Operational/1024: RDP ClientActiveX пытается подключиться к серверу](network/evtx-1024-rdp-activex.md)
 - [Tracing Registry Keys](network/tracing-keys.md)
 - [Microsoft-Windows-WLAN-AutoConfig/Operational/8001: успешное подключение к беспроводной сети](network/evtx-8001-wlan-connect.md)
 - [Microsoft-Windows-WLAN-AutoConfig/Operational/8003: успешное отключение от беспроводной сети](network/evtx-8003-wlan-disconnect.md)
 - [Security/5156: Windows Filtering Platform разрешила подключение](network/evtx-5156-wfp-permitted.md)
 - [Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational/1149](network/terminal-services-remote-1149.md)
 - [Microsoft-Windows-TerminalServices-LocalSessionManager/Operational/21: вход в сеанс выполнен успешно](network/terminal-services-local-21.md)
 - [Microsoft-Windows-TerminalServices-LocalSessionManager/Operational/24: сеанс отключён](network/terminal-services-local-24.md)
 - [RDP Bitmap Cache](network/rdp-bitmap-cache.md)
 - [Terminal Server Client Registry Keys](network/terminal-server-client-keys.md)

### Сетевая активность — идентификация назначения
> Можно ли идентифицировать назначение этой активности?
 - [TerminalServices-RDPClient/Operational/1024: RDP ClientActiveX пытается подключиться к серверу](network/evtx-1024-rdp-activex.md)
 - [Security/4648: вход с явно указанными учётными данными](account/evtx-4648-explicit-credentials.md)
 - [Security/5156: Windows Filtering Platform разрешила подключение](network/evtx-5156-wfp-permitted.md)

### Сетевая активность — идентификация источника
> Можно ли идентифицировать источник этой активности?
 - [TaskScheduler/Operational Log](persistence/task-scheduler-operational-log.md)
 - [Task Scheduler Files](persistence/task-scheduler-files.md)
 - [Security/4778: сеанс переподключён](network/evtx-4778-session-reconnected.md)
 - [Security/4624: учётная запись успешно вошла в систему](account/evtx-4624-successful-logon.md)
 - [Security/4625: не удалось выполнить вход в систему для учётной записи](account/evtx-4625-failed-logon.md)
 - [Security/5156: Windows Filtering Platform разрешила подключение](network/evtx-5156-wfp-permitted.md)
 - [Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational/1149](network/terminal-services-remote-1149.md)
 - [Microsoft-Windows-TerminalServices-LocalSessionManager/Operational/21: вход в сеанс выполнен успешно](network/terminal-services-local-21.md)
 - [Microsoft-Windows-TerminalServices-LocalSessionManager/Operational/24: сеанс отключён](network/terminal-services-local-24.md)

### Сетевая активность — объём передачи
> Можно ли определить объём отправленных или полученных данных?
 - [SRUM Database](execution/srum-db.md)

### Сетевая активность — активность браузера
> Артефакты, обеспечивающие общий криминалистический анализ активности браузера на конечной точке
 - [places.sqlite](browser/firefox-places-sqlite.md)

<p align="right">(<a href="#readme-top">back to top</a>)</p>

### Сетевая активность — активность брандмауэра
> Артефакты, обеспечивающие общий криминалистический анализ событий, относящихся к брандмауэру Windows
 - [Microsoft-Windows-Windows Firewall With Advanced Security/Firewall/2004: добавлено правило брандмауэра](network/evtx-2004-firewall.md)
 - [Microsoft-Windows-Windows Firewall With Advanced Security/Firewall/2071: правило брандмауэра добавлено](network/evtx-2071-firewall-windows-11.md)
 - [Microsoft-Windows-Windows Firewall With Advanced Security/Firewall/2005: правило брандмауэра изменено](network/evtx-2005-firewall.md)
 - [Microsoft-Windows-Windows Firewall With Advanced Security/Firewall/2073: правило брандмауэра изменено](network/evtx-2073-firewall-windows-11.md)
 - [Microsoft-Windows-Windows Firewall With Advanced Security/Firewall/2006: правило брандмауэра удалено](network/evtx-2006-firewall.md)
 - [Microsoft-Windows-Windows Firewall With Advanced Security/Firewall/2052: правило брандмауэра удалено](network/evtx-2052-firewall-windows-11.md)
 - [Security/5156: Windows Filtering Platform разрешила подключение](network/evtx-5156-wfp-permitted.md)

<p align="right">(<a href="#readme-top">back to top</a>)</p>

### Сетевая активность — активность беспроводных соединений
> Артефакты, содержащие признаки активности беспроводной сети
 - [Microsoft-Windows-WLAN-AutoConfig/Operational/8001: успешное подключение к беспроводной сети](network/evtx-8001-wlan-connect.md)
 - [Microsoft-Windows-WLAN-AutoConfig/Operational/8003: успешное отключение от беспроводной сети](network/evtx-8003-wlan-disconnect.md)

<p align="right">(<a href="#readme-top">back to top</a>)</p>

## Активность браузера

Артефакты сетевой активности могут предоставить следующую информацию:

### Активность браузера — история
 - [Firefox places.sqlite Database](browser/firefox-places-sqlite.md)

### Активность браузера — закладки
 - [Firefox places.sqlite Database](browser/firefox-places-sqlite.md)
 
<p align="right">(<a href="#readme-top">back to top</a>)</p>

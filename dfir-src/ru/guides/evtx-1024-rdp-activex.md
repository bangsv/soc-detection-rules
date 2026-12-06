# TerminalServices-RDPClient/Operational/1024: RDP ClientActiveX пытается подключиться к серверу
Данное событие, записываемое в канал TerminalServices-RDPClient/Operational, регистрируется при попытке установить сеанс RDP с удалённой конечной точкой.

> [!IMPORTANT]  
> Это событие записывается на **исходной** конечной точке.

### Поведенческие индикаторы
 - [x] Поведение — горизонтальное перемещение (TA0008)

### Ценность для анализа
 - [x] Выполнение — дерево процессов
 - [x] Учётная запись — идентификатор безопасности (SID)
 - [x] Сетевая активность — свидетельства сетевой активности
 - [x] Сетевая активность — идентификация назначения

## Доступность в операционных системах
 - [x] Windows 11
 - [x] Windows 10
 - [x] Windows 8
 - [x] Windows 7
 - [x] Windows Vista

## Расположение артефакта
- `%SystemRoot%\System32\Winevt\Logs\Microsoft-Windows-TerminalServices-RDPClient%4Operational.evtx`

## Интерпретация артефакта
Данный артефакт позволяет получить IP-адрес (или имя хоста) **назначения** для *предпринятого* сеанса RDP. Он также содержит SID пользователя, инициировавшего *предпринятое* подключение, и ProcessID, связанный с этой активностью.

## Ограничения
Это событие записывается независимо от успеха или неудачи сеанса RDP, поэтому его необходимо сопоставлять с другими событиями, например [4624: An account was successfully logged on](/account/evtx-4624-successful-logon.md) на хосте назначения.

Если это доступно, успешная аутентификация по RDP подтверждается событием `TerminalServices-RDPClient/Operational/1027: Connected to domain`. Для сопоставления этих двух Event ID сравните значения их поля `Correlation ActivityID`.

При завершении сеанса RDP — из-за неудачного подключения, неудачной аутентификации или ручного закрытия сеанса — должны быть записаны события `TerminalServices-RDPClient/Operational/1105: The multi-transport connection has been disconnected` и `TerminalServices-RDPClient/Operational/1026: RDP ClientActiveX has been disconnected`; их также можно сопоставить по полю `Correlation ActivityID`. Это позволяет определить интервал времени, в течение которого сеанс RDP был активен.

## Пример
В следующем примере пользователь с SID `S-1-5-21-3471133136-2963561160-3931775028-1001` предпринял попытку подключения по RDP к системе с IP-адресом `192.168.116.74`. Подключение не удалось, в результате чего было записано событие `TerminalServices-RDPClient/Operational/1026: RDP ClientActiveX has been disconnected` с тем же значением `Correlation ActivityID` — `{780cf827-0ed1-4f4b-924c-3b14e7660000}`.

```
- <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
- <System>
  <Provider Name="Microsoft-Windows-TerminalServices-ClientActiveXCore" Guid="{28aa95bb-d444-4719-a36f-40462168127e}" /> 
  <EventID>1024</EventID> 
  <Version>0</Version> 
  <Level>4</Level> 
  <Task>101</Task> 
  <Opcode>10</Opcode> 
  <Keywords>0x4000000000000000</Keywords> 
  <TimeCreated SystemTime="2023-07-14T14:06:31.9398747Z" /> 
  <EventRecordID>1641</EventRecordID> 
  <Correlation ActivityID="{780cf827-0ed1-4f4b-924c-3b14e7660000}" /> 
  <Execution ProcessID="11136" ThreadID="3624" /> 
  <Channel>Microsoft-Windows-TerminalServices-RDPClient/Operational</Channel> 
  <Computer>HLPC01</Computer> 
  <Security UserID="S-1-5-21-3471133136-2963561160-3931775028-1001" /> 
  </System>
- <EventData>
  <Data Name="Name">Server Name</Data> 
  <Data Name="Value">192.168.116.74</Data> 
  <Data Name="CustomLevel">Info</Data> 
  </EventData>
  </Event>
```

```
- <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
- <System>
  <Provider Name="Microsoft-Windows-TerminalServices-ClientActiveXCore" Guid="{28aa95bb-d444-4719-a36f-40462168127e}" /> 
  <EventID>1026</EventID> 
  <Version>0</Version> 
  <Level>4</Level> 
  <Task>101</Task> 
  <Opcode>11</Opcode> 
  <Keywords>0x4000000000000000</Keywords> 
  <TimeCreated SystemTime="2023-07-14T14:06:33.6543161Z" /> 
  <EventRecordID>1643</EventRecordID> 
  <Correlation ActivityID="{780cf827-0ed1-4f4b-924c-3b14e7660000}" /> 
  <Execution ProcessID="11136" ThreadID="3624" /> 
  <Channel>Microsoft-Windows-TerminalServices-RDPClient/Operational</Channel> 
  <Computer>HLPC01</Computer> 
  <Security UserID="S-1-5-21-3471133136-2963561160-3931775028-1001" /> 
  </System>
- <EventData>
  <Data Name="Name">Disconnect Reason</Data> 
  <Data Name="Value">1</Data> 
  <Data Name="CustomLevel">Info</Data> 
  </EventData>
  </Event>
```
<sup><sub>Этот пример получен на Windows 10, версия 10.0.19044, сборка 19044</sub></sup>

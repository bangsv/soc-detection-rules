# Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational/1149
Данное событие записывается в канал Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational, когда устанавливается подключение RDP.

> [!WARNING]
> Это событие не указывает на то, что состоялся сеанс RDP, успешно прошедший проверку подлинности; оно свидетельствует лишь о том, что канал установлен для выполнения попытки подключения по RDP.

> [!IMPORTANT]  
> Это событие записывается на **целевой** конечной точке.

### Поведенческие индикаторы
 - [x] Поведение — горизонтальное перемещение (TA0008)

### Ценность для анализа
 - [x] Учётная запись — имя пользователя
 - [x] Сетевая активность — свидетельство сетевой активности
 - [x] Сетевая активность — идентификация источника

## Доступность в операционных системах
 - [x] Windows 11
 - [x] Windows 10
 - [x] Windows 8
 - [x] Windows 7
 - [x] Windows Vista
 - [x] Windows Server 2019
 - [x] Windows Server 2016
 - [x] Windows Server 2012 R2
 - [x] Windows Server 2012
 - [x] Windows Server 2008 R2
 - [x] Windows Server 2008

## Расположение артефакта
- `%SystemRoot%\System32\Winevt\Logs\Microsoft-Windows-TerminalServices-RemoteConnectionManager%4Operational.evtx`

## Интерпретация артефакта
### Учётная запись — имя пользователя
Данное событие содержит только имя пользователя, для которого подключение RDP пыталось установить сеанс. Значение расположено в XML-пути `UserData\EventXML\Param1`.

### Сетевая активность — свидетельство сетевой активности
Наличие данного события указывает на то, что к системе, на которой записано это событие, было установлено подключение RDP.

### Сетевая активность — идентификация источника
Данный артефакт может предоставить **исходный** IP-адрес RDP-*подключения*. Эти сведения находятся в XML-пути `UserData\EventXML\Param3` события.

### Сопоставление по ActivityID
Данное событие содержит ActivityID, доступный в XML-пути `System\Correlation ActivityID`. Его можно использовать для сопоставления активности с другими записанными событиями, относящимися к этой активности, например:

 - [Microsoft-Windows-TerminalServices-LocalSessionManager/Operational/21: Session logon succeeded](/network/terminal-services-local-21.md)

## Ограничения
Данное событие записывается независимо от успеха или неудачи сеанса RDP, поэтому его необходимо сопоставлять с другими событиями, например:

 - [4624: An account was successfully logged on](/account/evtx-4624-successful-logon.md)
 - [Microsoft-Windows-TerminalServices-LocalSessionManager/Operational/21: Session logon succeeded](/network/terminal-services-local-21.md)

## Пример
```
- <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
- <System>
  <Provider Name="Microsoft-Windows-TerminalServices-RemoteConnectionManager" Guid="{c76baa63-ae81-421c-b425-340b4b24157f}" /> 
  <EventID>1149</EventID> 
  <Version>0</Version> 
  <Level>4</Level> 
  <Task>0</Task> 
  <Opcode>0</Opcode> 
  <Keywords>0x1000000000000000</Keywords> 
  <TimeCreated SystemTime="2023-07-12T12:01:19.3418899Z" /> 
  <EventRecordID>241</EventRecordID> 
  <Correlation ActivityID="{f4206c2f-b0bf-4c54-aad2-c7d2769b0000}" /> 
  <Execution ProcessID="10680" ThreadID="14208" /> 
  <Channel>Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational</Channel> 
  <Computer>HLPC01</Computer> 
  <Security UserID="S-1-5-20" /> 
  </System>
- <UserData>
- <EventXML xmlns="Event_NS">
  <Param1>john.doe</Param1> 
  <Param2 /> 
  <Param3>192.168.180.57</Param3> 
  </EventXML>
  </UserData>
  </Event>
```
<sup><sub>Этот пример получен на Windows 10, версия 10.0.19044, сборка 19044</sub></sup>

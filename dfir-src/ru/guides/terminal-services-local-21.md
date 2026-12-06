# Microsoft-Windows-TerminalServices-LocalSessionManager/Operational/21: Session logon succeeded
Данное событие записывается в канал Microsoft-Windows-TerminalServices-LocalSessionManager/Operational, когда подключение RDP успешно проходит проверку подлинности.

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
- `%SystemRoot%\System32\Winevt\Logs\Microsoft-Windows-TerminalServices-LocalSessionManager%4Operational.evtx`

## Интерпретация артефакта
### Учётная запись — имя пользователя
Данное событие содержит только имя пользователя и домен, для которых подключение RDP пыталось установить сеанс. Значение расположено в XML-пути `UserData\EventXML\User`.

### Сетевая активность — свидетельство сетевой активности
Наличие данного события указывает на то, что подключение RDP было установлено и прошло проверку подлинности в системе, на которой записано это событие.

### Сетевая активность — идентификация источника
Данный артефакт может предоставить **исходный** IP-адрес сеанса RDP. Эти сведения находятся в XML-пути `UserData\EventXML\Address` события.

### Сопоставление по SessionID
Данное событие содержит Session ID, доступный в XML-пути `UserData\EventXML\SessionID`. Его можно использовать для сопоставления активности с другими событиями, записанными в этом канале.

### Сопоставление по ActivityID
Данное событие содержит ActivityID, доступный в XML-пути `System\Correlation ActivityID`. Его можно использовать для сопоставления активности с другими записанными событиями, относящимися к этой активности, например:

 - [Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational/1149](/network/terminal-services-remote-1149.md) для определения момента установления подключения

### Определение временной шкалы активности RDP
Совместно с [Microsoft-Windows-TerminalServices-LocalSessionManager/Operational/24: Session logon succeeded](/network/terminal-services-local-24.md), сопоставляя поле `SessionID` обоих событий, можно определить время начала и завершения сеанса RDP.

## Пример
```
- <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
- <System>
  <Provider Name="Microsoft-Windows-TerminalServices-LocalSessionManager" Guid="{5d896912-022d-40aa-a3a8-4fa5515c76d7}" /> 
  <EventID>21</EventID> 
  <Version>0</Version> 
  <Level>4</Level> 
  <Task>0</Task> 
  <Opcode>0</Opcode> 
  <Keywords>0x1000000000000000</Keywords> 
  <TimeCreated SystemTime="2023-07-12T12:01:05.5944806Z" /> 
  <EventRecordID>1520</EventRecordID> 
  <Correlation ActivityID="{f4204024-08a2-45cd-951b-f756f64b0000}" /> 
  <Execution ProcessID="1440" ThreadID="18112" /> 
  <Channel>Microsoft-Windows-TerminalServices-LocalSessionManager/Operational</Channel> 
  <Computer>HLPC01</Computer> 
  <Security UserID="S-1-5-18" /> 
  </System>
- <UserData>
- <EventXML xmlns="Event_NS">
  <User>HLPC01\john.doe</User> 
  <SessionID>4</SessionID> 
  <Address>192.168.180.57</Address> 
  </EventXML>
  </UserData>
  </Event>
```
<sup><sub>Этот пример получен на Windows 10, версия 10.0.19044, сборка 19044</sub></sup>

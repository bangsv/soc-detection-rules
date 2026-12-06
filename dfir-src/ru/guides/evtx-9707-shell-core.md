# Microsoft-Windows-Shell-Core/Operational/9707: Command Execution Started
Данное событие указывает, что задача входа в систему, находящаяся в [Run/RunOnce Keys](/persistence/reg-run-runonce.md), была выполнена.

### Поведенческие индикаторы
 - [x] Поведение — выполнение (TA0002)
 - [x] Поведение — закрепление (TA0003)

### Ценность для анализа
 - [x] Учётная запись — идентификатор безопасности (SID)
 - [x] Выполнение — параметры командной строки
 - [x] Выполнение — разрешения / учётная запись
 - [x] Выполнение — дерево процессов
 - [x] Выполнение — свидетельство выполнения
 - [x] Выполнение — время

## Доступность в операционных системах
 - [x] Windows 11
 - [x] Windows 10
 - [x] Windows 8
 - [x] Windows 7
 - [x] Windows Vista


## Расположение артефакта
- `%SystemRoot%\System32\Winevt\Logs\Microsoft-Windows-Shell-Core%4Operational.evtx`

## Интерпретация артефакта

### Учётная запись — идентификатор безопасности (SID)
Поле `System/Security/UserID` данного события содержит [идентификатор безопасности (SID)](/README.md/#account---security-identifier-sid) учётной записи, инициировавшей выполнение команды.

### Выполнение — параметры командной строки
Полные параметры командной строки выполненной команды будут доступны в поле `EventData/Command` данного события.

### Выполнение — дерево процессов
Идентификаторы процесса и потока выполненной команды будут доступны в полях `System/Execution/ProcessID` и `System/Execution/ThreadID` данного события соответственно.

### Выполнение — свидетельство выполнения
Наличие данного события указывает, что указанная команда была выполнена и что запись либо существует как [Run Key](/persistence/reg-run-runonce.md), либо существовала как [RunOnce Key](/persistence/reg-run-runonce.md).

### Выполнение — время
Метка времени события указывает время выполнения команды.

## Пример
В системе из примера существует следующая ветвь реестра:

```
Path: HKEY_CURRENT_USER\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\exampletask
Value: "C:\Temp\example.exe" -silent
```

При входе пользователя в систему регистрируется следующее событие `Microsoft-Windows-Shell-Core/Operational/9707`:

```
- 
<Event
	xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
-   <System>
		<Provider Name="Microsoft-Windows-Shell-Core" Guid="{30336ed4-e327-447c-9de0-51b652c86108}" />
		<EventID>9707</EventID>
		<Version>0</Version>
		<Level>4</Level>
		<Task>9707</Task>
		<Opcode>1</Opcode>
		<Keywords>0x2000000004010000</Keywords>
		<TimeCreated SystemTime="2023-04-30T15:57:41.0345751Z" />
		<EventRecordID>21933</EventRecordID>
		<Correlation />
		<Execution ProcessID="5072" ThreadID="11548" />
		<Channel>Microsoft-Windows-Shell-Core/Operational</Channel>
		<Computer>HLPC01</Computer>
		<Security UserID="S-1-5-21-3471133136-2963561160-3931775028-1001" />
	</System>
-   <EventData>
		<Data Name="Command">example.exe" -silent</Data>
	</EventData>
</Event>
```

<sup><sub>Этот пример получен на Windows 10, версия 10.0.19044, сборка 19044</sub></sup>

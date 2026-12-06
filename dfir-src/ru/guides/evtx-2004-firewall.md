# Microsoft-Windows-Windows Firewall With Advanced Security/Firewall/2004: добавлено правило брандмауэра
Данное событие указывает, что в брандмауэр Windows было добавлено новое правило.

> [!NOTE]
> В последних сборках Windows 11 это событие заменено новым Event ID — [Microsoft-Windows-Windows Firewall With Advanced Security/Firewall/2071: Firewall Rule Added](/network/evtx-2071-firewall-windows-11.md).

### Ценность для анализа
 - [x] Учётная запись — идентификатор безопасности (SID)
 - [x] Выполнение — полный путь
 - [x] Выполнение — разрешения / учётная запись
 - [x] Выполнение — дерево процессов
 - [x] Выполнение — свидетельство выполнения
 - [x] Сетевая активность — активность брандмауэра

## Доступность в операционных системах
 - [x] Windows 11 (⚠️ Event ID изменён на 2071)
 - [x] Windows 10
 - [x] Windows 8
 - [x] Windows 7
 - [x] Windows Vista

## Расположение артефакта
- `%SystemRoot%\System32\Winevt\Logs\Microsoft-Windows-Windows Firewall With Advanced Security%4Firewall.evtx`

## Интерпретация артефакта
### Учётная запись — идентификатор безопасности (SID)
Поля `System/Security/UserID` и `EventData/ModifyingUser` данного события содержат [идентификатор безопасности (SID)](/README.md/#account---security-identifier-sid) учётной записи, которая добавила новое правило брандмауэра.

### Выполнение — полный путь
Полный путь к образу процесса, который добавил новое правило брандмауэра, доступен в поле `EventData/ModifyingApplication` данного события.

### Выполнение — разрешения / учётная запись
Поля `System/Security/UserID` и `EventData/ModifyingUser` данного события содержат [идентификатор безопасности (SID)](/README.md/#account---security-identifier-sid) учётной записи, которая добавила новое правило брандмауэра.

### Выполнение — дерево процессов
Идентификаторы процесса и потока, создавших новое правило брандмауэра, доступны в полях `System/Execution/ProcessID` и `System/Execution/ThreadID` соответственно.

### Выполнение — свидетельство выполнения
Наличие данного события указывает, что исполняемый файл, указанный в поле `EventData/ModifyingApplication` этого события, был запущен.

### Сетевая активность — активность брандмауэра
Наличие данного события указывает, что конфигурация брандмауэра была изменена путём добавления нового правила. Это может свидетельствовать об активности злоумышленника. Существует множество легитимных процессов, например `svchost.exe`, которые изменяют брандмауэр Windows, поэтому данное событие следует сопоставлять с другими.

### Дополнительные поля
В данном событии доступны следующие дополнительные поля:

| XML Path                  | Интерпретация                                                            |
| ------------------------- | ------------------------------------------------------------------------- |
| EventData/RuleId          | GUID нового правила брандмауэра                                          |
| EventData/RuleName        | Имя правила брандмауэра в том виде, в каком оно отображается в брандмауэре Windows      |
| EventData/Direction       | 1 — для входящих правил, 2 — для исходящих                              |
| EventData/Profiles        | Профили (Private/Domain/Public), к которым применяется правило.               |
| EventData/Active          | 0 — для отключённых правил, 1 — для включённых                              |
| EventData/Action          | 3 — разрешить, 2 — блокировать                                               |
| EventData/SecurityOptions | 0 — нет, 1 — требуется проверка подлинности                               |
| EventData/ApplicationPath | Если правило применяется только к определённому приложению, оно указывается здесь |
| EventData/ServiceName     | Если правило применяется только к определённой службе, она указывается здесь     |


## Пример — Windows 10
На тестовой системе новое правило брандмауэра Windows было добавлено из командной строки, что привело к записи следующего события:

```
- 
<Event
	xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
-   <System>
		<Provider Name="Microsoft-Windows-Windows Firewall With Advanced Security" Guid="{d1bc9aff-2abf-4d71-9146-ecb2a986eb85}" />
		<EventID>2004</EventID>
		<Version>0</Version>
		<Level>4</Level>
		<Task>0</Task>
		<Opcode>0</Opcode>
		<Keywords>0x8000020000000000</Keywords>
		<TimeCreated SystemTime="2023-05-04T17:01:45.8409961Z" />
		<EventRecordID>6661</EventRecordID>
		<Correlation />
		<Execution ProcessID="2352" ThreadID="19044" />
		<Channel>Microsoft-Windows-Windows Firewall With Advanced Security/Firewall</Channel>
		<Computer>HLPC01</Computer>
		<Security UserID="S-1-5-19" />
	</System>
-   <EventData>
		<Data Name="RuleId">{8736B31E-8792-452E-8D2D-C45621F236AF}</Data>
		<Data Name="RuleName">Open SSH Port 22</Data>
		<Data Name="Origin">1</Data>
		<Data Name="ApplicationPath" />
		<Data Name="ServiceName" />
		<Data Name="Direction">1</Data>
		<Data Name="Protocol">6</Data>
		<Data Name="LocalPorts">22</Data>
		<Data Name="RemotePorts">*</Data>
		<Data Name="Action">3</Data>
		<Data Name="Profiles">2147483647</Data>
		<Data Name="LocalAddresses">*</Data>
		<Data Name="RemoteAddresses">*</Data>
		<Data Name="RemoteMachineAuthorizationList" />
		<Data Name="RemoteUserAuthorizationList" />
		<Data Name="EmbeddedContext" />
		<Data Name="Flags">1</Data>
		<Data Name="Active">1</Data>
		<Data Name="EdgeTraversal">0</Data>
		<Data Name="LooseSourceMapped">0</Data>
		<Data Name="SecurityOptions">0</Data>
		<Data Name="ModifyingUser">S-1-5-21-3471133136-2963561160-3931775028-1001</Data>
		<Data Name="ModifyingApplication">C:\Windows\System32\netsh.exe</Data>
		<Data Name="SchemaVersion">542</Data>
		<Data Name="RuleStatus">65536</Data>
		<Data Name="LocalOnlyMapped">0</Data>
	</EventData>
</Event>
```

<sup><sub>Этот пример получен на Windows 10, версия 10.0.19044, сборка 19044</sub></sup>

Для создания нового правила брандмауэра была выполнена следующая команда:

```
netsh advfirewall firewall add rule name="Open SSH Port 22" dir=in action=allow protocol=TCP localport=22 remoteip=any
```

## Пример — Windows 11
Та же команда, выполненная в системе Windows 11, приводит к записи следующего события:

```
- 
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
-   <System>
		<Provider Name="Microsoft-Windows-Windows Firewall With Advanced Security" Guid="{d1bc9aff-2abf-4d71-9146-ecb2a986eb85}" />
		<EventID>2071</EventID>
		<Version>0</Version>
		<Level>4</Level>
		<Task>0</Task>
		<Opcode>0</Opcode>
		<Keywords>0x8000020000000000</Keywords>
		<TimeCreated SystemTime="2023-09-27T01:09:12.7137288Z" />
		<EventRecordID>545</EventRecordID>
		<Correlation />
		<Execution ProcessID="2704" ThreadID="3624" />
		<Channel>Microsoft-Windows-Windows Firewall With Advanced Security/Firewall</Channel>
		<Computer>W11</Computer>
		<Security UserID="S-1-5-19" />
	</System>
-   <EventData>
		<Data Name="RuleId">{0D458E97-4EC5-4C5C-A5A4-F9F73E769168}</Data>
		<Data Name="RuleName">Open SSH Port 22</Data>
		<Data Name="Origin">1</Data>
		<Data Name="ApplicationPath" />
		<Data Name="ServiceName" />
		<Data Name="Direction">1</Data>
		<Data Name="Protocol">6</Data>
		<Data Name="LocalPorts">22</Data>
		<Data Name="RemotePorts">*</Data>
		<Data Name="Action">3</Data>
		<Data Name="Profiles">2147483647</Data>
		<Data Name="LocalAddresses">*</Data>
		<Data Name="RemoteAddresses">*</Data>
		<Data Name="RemoteMachineAuthorizationList" />
		<Data Name="RemoteUserAuthorizationList" />
		<Data Name="EmbeddedContext" />
		<Data Name="Flags">1</Data>
		<Data Name="Active">1</Data>
		<Data Name="EdgeTraversal">0</Data>
		<Data Name="LooseSourceMapped">0</Data>
		<Data Name="SecurityOptions">0</Data>
		<Data Name="ModifyingUser">S-1-5-21-937911350-1118943250-2293061635-1001</Data>
		<Data Name="ModifyingApplication">C:\Windows\System32\netsh.exe</Data>
		<Data Name="SchemaVersion">544</Data>
		<Data Name="RuleStatus">65536</Data>
		<Data Name="LocalOnlyMapped">0</Data>
		<Data Name="ErrorCode">0</Data>
	</EventData>
</Event>
```

<sup><sub>Этот пример получен на Windows 11, версия 10.0.22621, сборка 22621</sub></sup>

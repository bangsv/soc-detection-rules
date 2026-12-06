# Microsoft-Windows-Windows Firewall With Advanced Security/Firewall/2006: правило брандмауэра удалено
Это событие указывает на то, что правило брандмауэра было удалено.

> [!NOTE]
> В последних сборках Windows 11 это событие заменено новым Event ID — [Microsoft-Windows-Windows Firewall With Advanced Security/Firewall/2052: правило брандмауэра удалено](/network/evtx-2052-firewall-windows-11.md).

### Ценность для анализа
 - [x] Учётная запись — идентификатор безопасности (SID)
 - [x] Выполнение — полный путь
 - [x] Выполнение — разрешения / учётная запись
 - [x] Выполнение — дерево процессов
 - [x] Выполнение — свидетельство выполнения
 - [x] Сетевая активность — активность брандмауэра

## Доступность в операционных системах
 - [x] Windows 11 (⚠️ Event ID изменён на 2052)
 - [x] Windows 10
 - [x] Windows 8
 - [x] Windows 7
 - [x] Windows Vista

## Расположение артефакта
- `%SystemRoot%\System32\Winevt\Logs\Microsoft-Windows-Windows Firewall With Advanced Security%4Firewall.evtx`

## Интерпретация артефакта
### Учётная запись — идентификатор безопасности (SID)
Поля `System/Security/UserID` и `EventData/ModifyingUser` этого события содержат [идентификатор безопасности (SID)](/README.md/#account---security-identifier-sid) учётной записи, удалившей правило брандмауэра.

### Выполнение — полный путь
Полный путь к образу процесса, удалившего правило брандмауэра, доступен в поле `EventData/ModifyingApplication` этого события.

### Выполнение — разрешения / учётная запись
Поля `System/Security/UserID` и `EventData/ModifyingUser` этого события содержат [идентификатор безопасности (SID)](/README.md/#account---security-identifier-sid) учётной записи, удалившей правило брандмауэра.

### Выполнение — дерево процессов
Идентификатор процесса и идентификатор потока процесса, удалившего правило брандмауэра, доступны в полях `System/Execution/ProcessID` и `System/Execution/ThreadID` этого события соответственно.

### Выполнение — свидетельство выполнения
Наличие этого события указывает на то, что исполняемый файл, указанный в поле `EventData/ModifyingApplication` этого события, был запущен.

### Сетевая активность — активность брандмауэра
Наличие этого события указывает на то, что правило брандмауэра, указанное в событии, было удалено.

### Дополнительные поля
В этом событии доступны следующие дополнительные поля, и они указывают новые параметры правила брандмауэра, которое было удалено:

| Путь XML | Интерпретация |
| - | - |
| EventData/RuleId | GUID правила брандмауэра |
| EventData/RuleName | Имя правила брандмауэра в том виде, в каком оно отображается в Windows Firewall |

## Пример — Windows 10
На тестовой системе существующее правило Windows Firewall было удалено через интерфейс Windows Defender Firewall with Advanced Security, в результате чего было записано следующее событие:

```
- 
<Event
	xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
-   <System>
		<Provider Name="Microsoft-Windows-Windows Firewall With Advanced Security" Guid="{d1bc9aff-2abf-4d71-9146-ecb2a986eb85}" />
		<EventID>2006</EventID>
		<Version>0</Version>
		<Level>4</Level>
		<Task>0</Task>
		<Opcode>0</Opcode>
		<Keywords>0x8000020000000000</Keywords>
		<TimeCreated SystemTime="2023-05-04T17:26:06.0482710Z" />
		<EventRecordID>6669</EventRecordID>
		<Correlation />
		<Execution ProcessID="2352" ThreadID="18980" />
		<Channel>Microsoft-Windows-Windows Firewall With Advanced Security/Firewall</Channel>
		<Computer>HLPC01</Computer>
		<Security UserID="S-1-5-19" />
	</System>
-   <EventData>
		<Data Name="RuleId">{8736B31E-8792-452E-8D2D-C45621F236AF}</Data>
		<Data Name="RuleName">Open SSH Port 22</Data>
		<Data Name="ModifyingUser">S-1-5-21-3471133136-2963561160-3931775028-1001</Data>
		<Data Name="ModifyingApplication">C:\Windows\System32\mmc.exe</Data>
	</EventData>
</Event>
```

<sup><sub>Этот пример получен в Windows 10, версия 10.0.19044, сборка 19044</sub></sup>

## Пример — Windows 11
То же действие, воспроизведённое в системе Windows 11, приводит к записи следующего события:

```
- 
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
-   <System>
		<Provider Name="Microsoft-Windows-Windows Firewall With Advanced Security" Guid="{d1bc9aff-2abf-4d71-9146-ecb2a986eb85}" />
		<EventID>2052</EventID>
		<Version>0</Version>
		<Level>4</Level>
		<Task>0</Task>
		<Opcode>0</Opcode>
		<Keywords>0x8000020000000000</Keywords>
		<TimeCreated SystemTime="2023-09-27T01:10:00.0598218Z" />
		<EventRecordID>552</EventRecordID>
		<Correlation />
		<Execution ProcessID="2704" ThreadID="3292" />
		<Channel>Microsoft-Windows-Windows Firewall With Advanced Security/Firewall</Channel>
		<Computer>W11</Computer>
		<Security UserID="S-1-5-19" />
	</System>
-   <EventData>
		<Data Name="RuleId">{0D458E97-4EC5-4C5C-A5A4-F9F73E769168}</Data>
		<Data Name="RuleName">Open SSH Port 22</Data>
		<Data Name="ModifyingUser">S-1-5-21-937911350-1118943250-2293061635-1001</Data>
		<Data Name="ModifyingApplication">C:\Windows\System32\mmc.exe</Data>
		<Data Name="ErrorCode">0</Data>
	</EventData>
</Event>
```

<sup><sub>Этот пример получен в Windows 11, версия 10.0.22621, сборка 22621</sub></sup>

# Security/4624: учётная запись успешно вошла в систему
Это событие указывает на то, что учётная запись успешно прошла проверку подлинности на конечной точке. Оно записывается на **целевой** конечной точке.

Это **событие входа** (Logon Event), то есть оно записывается в системе, к которой выполняется аутентификация.

> [!NOTE]
> В Windows XP соответствующее Event ID — `528`.

### Поведенческие индикаторы
 - [x] Поведение — горизонтальное перемещение (TA0008)

### Ценность для анализа
 - [x] Учётная запись — история входов
 - [x] Учётная запись — Logon ID
 - [x] Учётная запись — идентификатор безопасности (SID)
 - [x] Учётная запись — имя пользователя
 - [x] Сетевая активность — идентификация источника


## Доступность в операционных системах
 - [x] Windows 11
 - [x] Windows 10
 - [x] Windows 8
 - [x] Windows 7
 - [x] Windows Vista
 - [x] Windows XP

## Расположение артефакта
- `%SystemRoot%\System32\Winevt\Logs\Security.evtx`

## Интерпретация артефакта

### Учётная запись — идентификатор безопасности (SID)
Поле `EventData/TargetUserSid` содержит SID учётной записи, прошедшей проверку подлинности.

### Учётная запись — Logon ID
Поле `EventData/TargetLogonId` содержит [Logon ID](/README.md/#account---logon-id) сеанса, прошедшего проверку подлинности. Это поле интересно тем, что позволяет сопоставлять другие события в журнале Windows Event Log и привязывать активность к конкретному сеансу входа.

### Учётная запись — имя пользователя
Поле `EventData/TargetUserName` содержит имя пользователя, связанное с аутентифицируемой учётной записью.

### Сетевая активность — идентификация источника
Поле `EventData/IpAddress` этого события содержит **исходный** адрес сеанса.

 - Для локальных входов, например когда пользователь входит в систему с помощью клавиатуры и мыши, `EventData/IpAddress` будет равно `127.0.0.1` или пустому значению.

## Рекомендации по анализу

### Анализ LogonType
Поле `EventData/LogonType` содержит сведения о том, какой тип входа был выполнен. Доступны следующие значения `LogonType`:

| Тип входа | Описание |
| - | - |
| 2 | **Interactive** — пользователь вошёл локально за консолью компьютера. |
| 3 | **Network** — пользователь или компьютер обратился к компьютеру по сети, например через SMB. Может также быть связан с аутентификацией для RDP, но сам по себе не идентифицирует вход по RDP. |
| 7 | **Unlock** — пользователь разблокировал существующий сеанс рабочей станции. Может встречаться при расследованиях, связанных с переподключением или разблокировкой сеанса RDP, но не является специфичным для RDP. |
| 9 | **NewCredentials** — вызывающий процесс клонировал свой текущий токен и указал новые учётные данные для исходящих подключений, например с помощью `runas /netonly`. |
| 10 | **RemoteInteractive** — пользователь вошёл удалённо с помощью служб удалённых рабочих столов (RDP) или служб терминалов. Наиболее однозначный из этих типов входа для выявления интерактивного входа по RDP. |

Несколько рекомендаций по анализу для отдельных ситуаций:

# Локальный или физический вход пользователя
Когда пользователь физически аутентифицируется в системе, результирующий `LogonType`, как правило, равен 2, а если для аутентификации сеанса использовались кэшированные учётные данные — 11. Если пользователь разблокировал систему, будет записано событие входа с типом 7.

Например, физический вход приводит к записи следующего события.

Значения следующих полей приведены ниже:

| Поле | Значение |
| - | - |
| EventData/LogonType | 2 |
| EventData/ProcessName | C:\Windows\System32\svchost.exe |
| EventData/IpAddress | 127.0.0.1 |

```
- 
<Event
	xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
-   <EventData>
		<Data Name="SubjectUserSid">S-1-5-18</Data>
		<Data Name="SubjectUserName">HLPC01$</Data>
		<Data Name="SubjectDomainName">WORKGROUP</Data>
		<Data Name="SubjectLogonId">0x3e7</Data>
		<Data Name="TargetUserSid">S-1-5-21-3471133136-2963561160-3931775028-1001</Data>
		<Data Name="TargetUserName">user</Data>
		<Data Name="TargetDomainName">HLPC01</Data>
		<Data Name="TargetLogonId">0x34358d</Data>
		<Data Name="LogonType">2</Data>
		<Data Name="LogonProcessName">User32</Data>
		<Data Name="AuthenticationPackageName">Negotiate</Data>
		<Data Name="WorkstationName">HLPC01</Data>
		<Data Name="LogonGuid">{00000000-0000-0000-0000-000000000000}</Data>
		<Data Name="TransmittedServices">-</Data>
		<Data Name="LmPackageName">-</Data>
		<Data Name="KeyLength">0</Data>
		<Data Name="ProcessId">0x7e4</Data>
		<Data Name="ProcessName">C:\Windows\System32\svchost.exe</Data>
		<Data Name="IpAddress">127.0.0.1</Data>
		<Data Name="IpPort">0</Data>
		<Data Name="ImpersonationLevel">%%1833</Data>
		<Data Name="RestrictedAdminMode">-</Data>
		<Data Name="TargetOutboundUserName">-</Data>
		<Data Name="TargetOutboundDomainName">-</Data>
		<Data Name="VirtualAccount">%%1843</Data>
		<Data Name="TargetLinkedLogonId">0x3435b7</Data>
		<Data Name="ElevatedToken">%%1842</Data>
	</EventData>
</Event>
```

<sup><sub>Пример получен на Windows 10, версия 10.0.19044, сборка 19044</sub></sup>

В ситуациях, когда для аутентификации сеанса использовались кэшированные учётные данные, физический вход может выглядеть следующим образом:

| Поле | Значение |
| - | - |
| EventData/LogonType | 11 |
| EventData/ProcessName | C:\Windows\System32\svchost.exe |
| EventData/IpAddress | 127.0.0.1 |

```
- 
<Event
	xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
-   <EventData>
		<Data Name="SubjectUserSid">S-1-5-18</Data>
		<Data Name="SubjectUserName">WKS10-01$</Data>
		<Data Name="SubjectDomainName">HLAB</Data>
		<Data Name="SubjectLogonId">0x3e7</Data>
		<Data Name="TargetUserSid">S-1-5-21-3829912423-625253200-3062624365-1107</Data>
		<Data Name="TargetUserName">ablaser</Data>
		<Data Name="TargetDomainName">HLAB</Data>
		<Data Name="TargetLogonId">0x4d742</Data>
		<Data Name="LogonType">11</Data>
		<Data Name="LogonProcessName">User32</Data>
		<Data Name="AuthenticationPackageName">Negotiate</Data>
		<Data Name="WorkstationName">WKS10-01</Data>
		<Data Name="LogonGuid">{00000000-0000-0000-0000-000000000000}</Data>
		<Data Name="TransmittedServices">-</Data>
		<Data Name="LmPackageName">-</Data>
		<Data Name="KeyLength">0</Data>
		<Data Name="ProcessId">0x6ec</Data>
		<Data Name="ProcessName">C:\Windows\System32\svchost.exe</Data>
		<Data Name="IpAddress">127.0.0.1</Data>
		<Data Name="IpPort">0</Data>
		<Data Name="ImpersonationLevel">%%1833</Data>
		<Data Name="RestrictedAdminMode">-</Data>
		<Data Name="TargetOutboundUserName">-</Data>
		<Data Name="TargetOutboundDomainName">-</Data>
		<Data Name="VirtualAccount">%%1843</Data>
		<Data Name="TargetLinkedLogonId">0x0</Data>
		<Data Name="ElevatedToken">%%1843</Data>
	</EventData>
</Event>
```

<sup><sub>Пример получен на Windows 10 Pro, версия 10.0.19044, сборка 19044</sub></sup>

# Активность RunAs
`RunAs` — утилита командной строки, предназначенная для запуска программ с другими разрешениями. Использование `RunAs` для этого действия также приводит к входу с типом 2. В следующем примере поле `EventData/SubjectUserName` показывает, какой пользователь выполнил `RunAs`. Поле `EventData/TargetUserName` содержит имя учётной записи, чьи учётные данные использовались. Кроме того, `EventData/SubjectLogonId` совпадает с `EventData/TargetLogonId` из предыдущего примера аутентификации по кэшированным учётным данным. Это означает, что `HLAB\ablaser` прошёл аутентификацию в системе, а затем с помощью `RunAs` запустил команду от имени `HLAB\mvanburanadm`.

```
- 
<Event
	xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
-   <EventData>
		<Data Name="SubjectUserSid">S-1-5-21-3829912423-625253200-3062624365-1107</Data>
		<Data Name="SubjectUserName">ablaser</Data>
		<Data Name="SubjectDomainName">HLAB</Data>
		<Data Name="SubjectLogonId">0x4d742</Data>
		<Data Name="TargetUserSid">S-1-5-21-3829912423-625253200-3062624365-1105</Data>
		<Data Name="TargetUserName">mvanburanadm</Data>
		<Data Name="TargetDomainName">HLAB</Data>
		<Data Name="TargetLogonId">0xc0cd5</Data>
		<Data Name="LogonType">2</Data>
		<Data Name="LogonProcessName">seclogo</Data>
		<Data Name="AuthenticationPackageName">Negotiate</Data>
		<Data Name="WorkstationName">WKS10-01</Data>
		<Data Name="LogonGuid">{22acd001-6c49-8d9e-8c4f-c1fd908d1c0e}</Data>
		<Data Name="TransmittedServices">-</Data>
		<Data Name="LmPackageName">-</Data>
		<Data Name="KeyLength">0</Data>
		<Data Name="ProcessId">0x2108</Data>
		<Data Name="ProcessName">C:\Windows\System32\svchost.exe</Data>
		<Data Name="IpAddress">::1</Data>
		<Data Name="IpPort">0</Data>
		<Data Name="ImpersonationLevel">%%1833</Data>
		<Data Name="RestrictedAdminMode">-</Data>
		<Data Name="TargetOutboundUserName">-</Data>
		<Data Name="TargetOutboundDomainName">-</Data>
		<Data Name="VirtualAccount">%%1843</Data>
		<Data Name="TargetLinkedLogonId">0xc0f24</Data>
		<Data Name="ElevatedToken">%%1842</Data>
	</EventData>
</Event>
```

<sup><sub>Пример получен на Windows 10 Pro, версия 10.0.19044, сборка 19044</sub></sup>

# Активность удалённого рабочего стола
Появление активности удалённого рабочего стола в этом артефакте зависит от нескольких факторов:

 - для новых входов по RDP записывается событие входа с типом 10;
 - для уже существующих сеансов записывается событие входа с типом 7;
 - если для RDP в системе требуется проверка подлинности на уровне сети (NLA), событию с типом 7 или 10 предшествует событие входа с типом 3.

Например, сеанс RDP с другой системы в локальной сети (172.16.200.2) при включённой NLA и при наличии предыдущего сеанса RDP, который не был корректно завершён, создаст следующие два события:

Событие входа с типом 3
```
- 
<Event
	xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
-   <EventData>
		<Data Name="SubjectUserSid">S-1-0-0</Data>
		<Data Name="SubjectUserName">-</Data>
		<Data Name="SubjectDomainName">-</Data>
		<Data Name="SubjectLogonId">0x0</Data>
		<Data Name="TargetUserSid">S-1-5-21-3829912423-625253200-3062624365-1105</Data>
		<Data Name="TargetUserName">mvanburanadm</Data>
		<Data Name="TargetDomainName">HLAB</Data>
		<Data Name="TargetLogonId">0x4f5277</Data>
		<Data Name="LogonType">3</Data>
		<Data Name="LogonProcessName">NtLmSsp</Data>
		<Data Name="AuthenticationPackageName">NTLM</Data>
		<Data Name="WorkstationName">HLNAS01-WS2K19</Data>
		<Data Name="LogonGuid">{00000000-0000-0000-0000-000000000000}</Data>
		<Data Name="TransmittedServices">-</Data>
		<Data Name="LmPackageName">NTLM V2</Data>
		<Data Name="KeyLength">128</Data>
		<Data Name="ProcessId">0x0</Data>
		<Data Name="ProcessName">-</Data>
		<Data Name="IpAddress">172.16.200.2</Data>
		<Data Name="IpPort">0</Data>
		<Data Name="ImpersonationLevel">%%1833</Data>
		<Data Name="RestrictedAdminMode">-</Data>
		<Data Name="TargetOutboundUserName">-</Data>
		<Data Name="TargetOutboundDomainName">-</Data>
		<Data Name="VirtualAccount">%%1843</Data>
		<Data Name="TargetLinkedLogonId">0x0</Data>
		<Data Name="ElevatedToken">%%1842</Data>
	</EventData>
</Event>
```

Событие входа с типом 7 (разблокировка)
```
- 
<Event
	xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
- <EventData>
		<Data Name="SubjectUserSid">S-1-5-18</Data>
		<Data Name="SubjectUserName">WKS10-01$</Data>
		<Data Name="SubjectDomainName">HLAB</Data>
		<Data Name="SubjectLogonId">0x3e7</Data>
		<Data Name="TargetUserSid">S-1-5-21-3829912423-625253200-3062624365-1105</Data>
		<Data Name="TargetUserName">mvanburanadm</Data>
		<Data Name="TargetDomainName">HLAB</Data>
		<Data Name="TargetLogonId">0x4fbf34</Data>
		<Data Name="LogonType">7</Data>
		<Data Name="LogonProcessName">User32</Data>
		<Data Name="AuthenticationPackageName">Negotiate</Data>
		<Data Name="WorkstationName">WKS10-01</Data>
		<Data Name="LogonGuid">{00000000-0000-0000-0000-000000000000}</Data>
		<Data Name="TransmittedServices">-</Data>
		<Data Name="LmPackageName">-</Data>
		<Data Name="KeyLength">0</Data>
		<Data Name="ProcessId">0x6ec</Data>
		<Data Name="ProcessName">C:\Windows\System32\svchost.exe</Data>
		<Data Name="IpAddress">172.16.200.2</Data>
		<Data Name="IpPort">0</Data>
		<Data Name="ImpersonationLevel">%%1833</Data>
		<Data Name="RestrictedAdminMode">-</Data>
		<Data Name="TargetOutboundUserName">-</Data>
		<Data Name="TargetOutboundDomainName">-</Data>
		<Data Name="VirtualAccount">%%1843</Data>
		<Data Name="TargetLinkedLogonId">0x4fbf85</Data>
		<Data Name="ElevatedToken">%%1842</Data>
	</EventData>
</Event>
```

<sup><sub>Пример получен на Windows Server 2019 Standard, версия 10.0.17763, сборка 17763</sub></sup>

Если предыдущего и всё ещё активного подключения RDP не было, событие входа с типом 7 было бы записано вместо этого как событие входа с типом 10.

# Доступ к файловому серверу
Если удалённая система аутентифицируется на файловом сервере для доступа к сетевым ресурсам, результирующее событие входа будет иметь тип 3, а IP-адрес аутентифицирующейся системы — в поле `EventData\IpAddress`. Это может быть полезно для аудита потенциального доступа к файлам на сетевых ресурсах.

# System/7045: служба установлена
Данное событие записывается в канал System диспетчером служб (Service Control Manager, SCM) и формируется при установке (регистрации) новой службы в системе. В нём фиксируются имя службы, настроенный путь к исполняемому файлу, тип службы, тип запуска и настроенная учётная запись службы. Как криминалистический артефакт событие 7045 позволяет получить свидетельство создания службы, определить исполняемый файл, настроенный для службы, и установить контекст учётной записи, связанной с установкой.

### Поведенческие индикаторы
 - [x] Поведение — закрепление (TA0003)

### Ценность для анализа
 - [x] Учётная запись — идентификатор безопасности (SID)
 - [x] Файл — путь

## Доступность в операционных системах
 - [x] Windows 11
 - [x] Windows 10
 - [x] Windows 8
 - [x] Windows 7
 - [x] Windows Vista

## Расположение артефакта
- `%SystemRoot%\System32\Winevt\Logs\System.evtx`

## Интерпретация артефакта
Данное событие записывается в канал System диспетчером служб (Service Control Manager, SCM) и формируется при установке (регистрации) новой службы в системе. В нём фиксируются имя службы, настроенный путь к исполняемому файлу, тип службы, тип запуска и настроенная учётная запись службы.

Установка служб — распространённый механизм закрепления, поскольку службу можно настроить на автоматический запуск при загрузке Windows. Противник также может создавать службы для удалённого выполнения полезной нагрузки, запуска программ под привилегированными учётными записями служб или загрузки вредоносных драйверов.

Как криминалистический артефакт событие 7045 позволяет получить свидетельство создания службы, определить исполняемый файл, настроенный для службы, и установить контекст учётной записи, связанной с установкой.

### Учётная запись — идентификатор безопасности (SID)
Поле `System/Security/@UserID` содержит SID, связанный с контекстом безопасности, в котором было сформировано событие. Это помогает определить контекст учётной записи, участвовавшей в установке службы.

Не следует путать этот SID с полем `EventData/AccountName`, которое определяет учётную запись, настроенную для запуска службы.

Например, служба может быть установлена администратором домена, но настроена на запуск от имени LocalSystem. В такой ситуации SID, связанный с событием установки, определяет контекст установившего лица, а `EventData/AccountName` — настроенную учётную запись службы.

### Файл — путь
Поле `EventData/ImagePath` содержит настроенный путь к исполняемому файлу, который диспетчер служб использует при запуске службы.

Помимо пути к исполняемому файлу поле может содержать аргументы командной строки. Оно также может содержать переменные среды вместо полностью раскрытого пути.

Например:

```
%SystemRoot%\System32\svchost.exe -k netsvcs
```

Значение отражает конфигурацию службы на момент её регистрации. Если путь к исполняемому файлу службы впоследствии изменён, событие 7045 это изменение не фиксирует.

### Конфигурация службы
Поле `StartType` даёт дополнительный контекст о том, как настроен запуск службы.

Основные типы запуска служб:

| Тип запуска | Описание |
|---|---|
| `Boot start` | Запускается загрузчиком системы при загрузке. Относится главным образом к драйверам с загрузочным запуском. |
| `System start` | Запускается при инициализации системы. Относится главным образом к драйверам с системным запуском. |
| `Auto start` | Запускается автоматически диспетчером служб при старте системы. |
| `Demand start` | Запускается по запросу пользователя, приложения или другой службы. |
| `Disabled` | Служба настроена так, что не может быть запущена обычным образом. |

Служба с автоматическим запуском обеспечивает закрепление после перезагрузок системы. Однако служба, настроенная на ручной запуск, также может использоваться для закрепления или выполнения по требованию.

## Советы по анализу
Если новая служба была установлена удалённо, перед её установкой может быть зарегистрировано событие [Security/4624: An account was successfully logged on](account/evtx-4624-successful-logon.md) с `LogonType` 3.

## Пример
В приведённом примере на контроллере домена была выполнена следующая команда:

```
sc.exe \\WKS10-01 create mynewservice binpath= c:\temp\example.exe start= auto displayname= "My new service"
```

В результате на системе WKS10-01 была установлена новая служба и сформировано следующее событие [Security/4624: An account was successfully logged on](account/evtx-4624-successful-logon.md):

```
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <ProviderName="Microsoft-Windows-Security-Auditing"Guid="{54849625-5478-4994-a5ba-3e3b0328c30d}"/>
    <EventID>4624</EventID>
    <Version>2</Version>
    <Level>0</Level>
    <Task>12544</Task>
    <Opcode>0</Opcode>
    <Keywords>0x8020000000000000</Keywords>
    <TimeCreatedSystemTime="2023-05-08T22:04:15.0931035Z"/>
    <EventRecordID>9719</EventRecordID>
    <CorrelationActivityID="{96cea955-81f8-0004-8ea9-ce96f881d901}"/>
    <ExecutionProcessID="900"ThreadID="3128"/>
    <Channel>Security</Channel>
    <Computer>WKS10-01.hlab.com</Computer>
    <Security/>
  </System>-
  <EventData>
    <DataName="SubjectUserSid">S-1-0-0</Data>
    <DataName="SubjectUserName">-</Data>
    <DataName="SubjectDomainName">-</Data>
    <DataName="SubjectLogonId">0x0</Data>
    <DataName="TargetUserSid">S-1-5-21-3829912423-625253200-3062624365-1105</Data>
    <DataName="TargetUserName">mvanburanadm</Data>
    <DataName="TargetDomainName">HLAB</Data>
    <DataName="TargetLogonId">0xe4d79</Data>
    <DataName="LogonType">3</Data>
    <DataName="LogonProcessName">NtLmSsp</Data>
    <DataName="AuthenticationPackageName">NTLM</Data>
    <DataName="WorkstationName">HLDC01-WS2K19</Data>
    <DataName="LogonGuid">{00000000-0000-0000-0000-000000000000}</Data>
    <DataName="TransmittedServices">-</Data>
    <DataName="LmPackageName">NTLMV2</Data>
    <DataName="KeyLength">128</Data>
    <DataName="ProcessId">0x0</Data>
    <DataName="ProcessName">-</Data>
    <DataName="IpAddress">172.16.100.10</Data>
    <DataName="IpPort">49757</Data>
    <DataName="ImpersonationLevel">%%1833</Data>
    <DataName="RestrictedAdminMode">-</Data>
    <DataName="TargetOutboundUserName">-</Data>
    <DataName="TargetOutboundDomainName">-</Data>
    <DataName="VirtualAccount">%%1843</Data>
    <DataName="TargetLinkedLogonId">0x0</Data>
    <DataName="ElevatedToken">%%1842</Data>
  </EventData>
</Event>
```

а также следующее событие `System/7045: Service Installed` в канале `System`:

```
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">-
  <System>
    <ProviderName="ServiceControlManager"Guid="{555908d1-a6d7-4695-8e1e-26931d2012f4}"EventSourceName="ServiceControlManager"/>
    <EventIDQualifiers="16384">7045
    </EventID>
    <Version>0</Version>
    <Level>4</Level>
    <Task>0</Task>
    <Opcode>0</Opcode>
    <Keywords>0x8080000000000000</Keywords>
    <TimeCreatedSystemTime="2023-05-08T22:04:15.0831494Z"/>
    <EventRecordID>1033</EventRecordID>
    <Correlation/>
    <ExecutionProcessID="880"ThreadID="968"/>
    <Channel>System</Channel>
    <Computer>WKS10-01.hlab.com</Computer>
    <SecurityUserID="S-1-5-21-3829912423-625253200-3062624365-1105"/>
  </System>-
  <EventData>
    <DataName="ServiceName">Mynewservice</Data>
    <DataName="ImagePath">c:\temp\example.exe</Data>
    <DataName="ServiceType">usermodeservice</Data>
    <DataName="StartType">autostart</Data>
    <DataName="AccountName">LocalSystem</Data>
  </EventData>
</Event>
```

<sup><sub>Пример получен на Windows 10, версия 10.0.19044, сборка 19044</sub></sup>

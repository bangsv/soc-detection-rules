# Microsoft-Windows-GroupPolicy/Operational/4005: Начало ручной обработки политики для пользователя
Данное событие указывает, что групповая политика для конкретного пользователя была обновлена вручную, как правило, в результате выполнения команды `gpudate /force`. Это событие также вызывается периодическими обновлениями групповой политики. Этим оно отличается от [Microsoft-Windows-GroupPolicy/Operational/4001: Starting user logon Policy processing](/group-policy/evtx-4001-user-logon-gpo-processing-start.md), которое регистрируется при запуске обработки GPO пользователя во время его входа в систему.

### Ценность для анализа
 - [x] Сетевая активность — свидетельства сетевой активности

## Доступность в операционных системах
 - [x] Windows 11
 - [x] Windows 10
 - [x] Windows 8
 - [x] Windows 7
 - [x] Windows Vista


## Расположение артефакта
- `%SystemRoot%\System32\Winevt\Logs\Microsoft-Windows-GroupPolicy%4Operational.evtx`

## Интерпретация артефакта

| XML Path                              | Интерпретация  |
| ------------------------------------- | --------------- |
| System/Correlation ActivityID            | ActivityID данного обновления GPO. Позволяет фильтровать и сопоставлять другие события, относящиеся к этой активности, как в журнале System, так и в журнале Group Policy Operational. |
| EventData/PrincipalSamName            | SAM-имя учётной записи пользователя, для которого была запущена обработка GPO. |

Если для рассматриваемого пользователя были обнаружены новые объекты групповой политики пользователя, будет записано событие [System/1503: The Group Policy settings for the user were processed successfully](/group-policy/evtx-1503-user-gpo-success.md) с тем же значением `System/Correlation ActivityID`.

Если новые объекты групповой политики пользователя были обнаружены, будет записано событие [Microsoft-Windows-GroupPolicy/Operational/5312: List of applicable Group Policy objects](/group-policy/evtx-5312-list-of-gpo.md) с тем же значением `System/Correlation ActivityID`, содержащее список всех применимых GPO.

## Пример
```
- <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
- <System>
  <Provider Name="Microsoft-Windows-GroupPolicy" Guid="{aea1b4fa-97d1-45f2-a64c-4d69fffd92c9}" /> 
  <EventID>4005</EventID> 
  <Version>1</Version> 
  <Level>4</Level> 
  <Task>0</Task> 
  <Opcode>1</Opcode> 
  <Keywords>0x4000000000000000</Keywords> 
  <TimeCreated SystemTime="2024-04-22T19:48:03.3598321Z" /> 
  <EventRecordID>544</EventRecordID> 
  <Correlation ActivityID="{20ff7f77-1fab-41db-af00-72215ae5c002}" /> 
  <Execution ProcessID="13044" ThreadID="1160" /> 
  <Channel>Microsoft-Windows-GroupPolicy/Operational</Channel> 
  <Computer>DESKTOP-88KIKM6.example.lan</Computer> 
  <Security UserID="S-1-5-18" /> 
  </System>
- <EventData>
  <Data Name="System/Correlation ActivityID ">{20ff7f77-1fab-41db-af00-72215ae5c002}</Data> 
  <Data Name="PrincipalSamName">EXAMPLEDOMAIN\user</Data> 
  <Data Name="IsMachine">0</Data> 
  <Data Name="IsDomainJoined">true</Data> 
  <Data Name="IsBackgroundProcessing">true</Data> 
  <Data Name="IsAsyncProcessing">false</Data> 
  <Data Name="IsServiceRestart">false</Data> 
  <Data Name="ReasonForSyncProcessing">0</Data> 
  </EventData>
  </Event>
```

<sup><sub>Этот пример получен на Windows 10, версия 10.0.19045, сборка 19045</sub></sup>

# Microsoft-Windows-GroupPolicy/Operational/4001: Начало обработки политики при входе пользователя
Это событие указывает на то, что групповая политика для конкретного пользователя была обновлена в результате входа пользователя в систему. Оно отличается от [Microsoft-Windows-GroupPolicy/Operational/4005: Начало обработки политики для пользователя вручную](/group-policy/evtx-4005-user-manual-gpo-processing-start.md), которое представляет собой обработку GPO пользователя, запущенную вручную или периодически.

### Ценность для анализа
 - [x] Сетевая активность — признаки сетевой активности

## Доступность в операционных системах
 - [x] Windows 11
 - [x] Windows 10
 - [x] Windows 8
 - [x] Windows 7
 - [x] Windows Vista


## Расположение артефакта
- `%SystemRoot%\System32\Winevt\Logs\Microsoft-Windows-GroupPolicy%4Operational.evtx`

## Интерпретация артефакта

| Путь XML                              | Интерпретация  |
| ------------------------------------- | --------------- |
| System/Correlation ActivityID            | ActivityID для этого обновления GPO. Может использоваться для фильтрации и корреляции других событий, относящихся к этой активности, как в журнале System, так и в журнале Group Policy Operational. |
| EventData/PrincipalSamName            | SAM-имя учётной записи пользователя, для которой начато обновление GPO. |

В случае если для рассматриваемого пользователя обнаружены новые объекты групповой политики пользователя, будет создано событие [System/1503: Параметры групповой политики для пользователя обработаны успешно](/group-policy/evtx-1503-user-gpo-success.md) с тем же `System/Correlation ActivityID `.

Если обнаружены новые объекты групповой политики пользователя, будет создано событие [Microsoft-Windows-GroupPolicy/Operational/5312: Список применимых объектов групповой политики](/group-policy/evtx-5312-list-of-gpo.md) с тем же `System/Correlation ActivityID `, содержащее перечень всех применимых GPO.

## Пример
```
- <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
- <System>
  <Provider Name="Microsoft-Windows-GroupPolicy" Guid="{aea1b4fa-97d1-45f2-a64c-4d69fffd92c9}" /> 
  <EventID>4001</EventID> 
  <Version>1</Version> 
  <Level>4</Level> 
  <Task>0</Task> 
  <Opcode>1</Opcode> 
  <Keywords>0x4000000000000000</Keywords> 
  <TimeCreated SystemTime="2024-04-22T03:19:16.5400805Z" /> 
  <EventRecordID>34</EventRecordID> 
  <Correlation ActivityID="{13a6c2c7-a1ac-41e6-8e29-3a4bccb76ddf}" /> 
  <Execution ProcessID="2832" ThreadID="6072" /> 
  <Channel>Microsoft-Windows-GroupPolicy/Operational</Channel> 
  <Computer>DESKTOP-88KIKM6</Computer> 
  <Security UserID="S-1-5-18" /> 
  </System>
- <EventData>
  <Data Name="PolicyActivityId">{13a6c2c7-a1ac-41e6-8e29-3a4bccb76ddf}</Data> 
  <Data Name="PrincipalSamName">DESKTOP-88KIKM6\defaultuser0</Data> 
  <Data Name="IsMachine">0</Data> 
  <Data Name="IsDomainJoined">false</Data> 
  <Data Name="IsBackgroundProcessing">false</Data> 
  <Data Name="IsAsyncProcessing">false</Data> 
  <Data Name="IsServiceRestart">false</Data> 
  <Data Name="ReasonForSyncProcessing">1</Data> 
  </EventData>
  </Event>
```
<sup><sub>Пример получен на Windows 10, версия 10.0.19045, сборка 19045</sub></sup>

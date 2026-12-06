# Microsoft-Windows-GroupPolicy/Operational/4004: Начало обработки политики для компьютера вручную
Это событие указывает на то, что групповая политика для конкретного компьютера была обновлена вручную, как правило, в результате выполнения команды `gpudate /force`. Это событие также вызывается периодическими обновлениями групповой политики. Оно отличается от [Microsoft-Windows-GroupPolicy/Operational/4000: Начало обработки политики при загрузке компьютера](/group-policy/evtx-4000-computer-boot-gpo-processing-start.md), которое представляет собой обработку GPO компьютера, запущенную при первой загрузке компьютера.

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
| EventData/PrincipalSamName            | SAM-имя учётной записи компьютера, для которой начато обновление GPO. |

В случае если для рассматриваемого компьютера обнаружены новые объекты групповой политики компьютера, будет создано событие [System/1502: Параметры групповой политики для компьютера обработаны успешно](/group-policy/evtx-1502-computer-gpo-success.md) с тем же `System/Correlation ActivityID `.

Если обнаружены новые объекты групповой политики компьютера, будет создано событие [Microsoft-Windows-GroupPolicy/Operational/5312: Список применимых объектов групповой политики](/group-policy/evtx-5312-list-of-gpo.md) с тем же `System/Correlation ActivityID`, содержащее перечень всех применимых GPO.

## Пример
```
- <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
- <System>
  <Provider Name="Microsoft-Windows-GroupPolicy" Guid="{aea1b4fa-97d1-45f2-a64c-4d69fffd92c9}" /> 
  <EventID>4004</EventID> 
  <Version>1</Version> 
  <Level>4</Level> 
  <Task>0</Task> 
  <Opcode>1</Opcode> 
  <Keywords>0x4000000000000000</Keywords> 
  <TimeCreated SystemTime="2024-04-22T19:48:02.0178152Z" /> 
  <EventRecordID>499</EventRecordID> 
  <Correlation ActivityID="{d739f467-3600-41b9-8b95-3cef52425544}" /> 
  <Execution ProcessID="13044" ThreadID="4444" /> 
  <Channel>Microsoft-Windows-GroupPolicy/Operational</Channel> 
  <Computer>DESKTOP-88KIKM6.example.lan</Computer> 
  <Security UserID="S-1-5-18" /> 
  </System>
- <EventData>
  <Data Name="PolicyActivityId">{d739f467-3600-41b9-8b95-3cef52425544}</Data> 
  <Data Name="PrincipalSamName">EXAMPLEDOMAIN\DESKTOP-88KIKM6$</Data> 
  <Data Name="IsMachine">1</Data> 
  <Data Name="IsDomainJoined">true</Data> 
  <Data Name="IsBackgroundProcessing">true</Data> 
  <Data Name="IsAsyncProcessing">false</Data> 
  <Data Name="IsServiceRestart">false</Data> 
  <Data Name="ReasonForSyncProcessing">0</Data> 
  </EventData>
  </Event>
```
<sup><sub>Пример получен на Windows 10, версия 10.0.19045, сборка 19045</sub></sup>

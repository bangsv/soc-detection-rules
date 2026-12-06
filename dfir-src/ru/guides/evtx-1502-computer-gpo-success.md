# System/1502: Параметры групповой политики для компьютера обработаны успешно
Это событие указывает на то, что обработка объектов групповой политики (GPO) для конкретного компьютера завершена и что обнаружены новые объекты групповой политики, применённые к компьютеру. Оно является результатом одного из следующих действий:

 - Обновление GPO компьютера вручную или по расписанию: [Microsoft-Windows-GroupPolicy/Operational/4004: Начало обработки политики для компьютера вручную](/group-policy/evtx-4004-computer-manual-gpo-processing-start.md)
 - Обновление GPO при входе пользователя в систему: [Microsoft-Windows-GroupPolicy/Operational/4000: Начало обработки политики при загрузке компьютера](/group-policy/evtx-4000-computer-boot-gpo-processing-start.md)

### Ценность для анализа
 - [x] Сетевая активность — признаки сетевой активности

## Доступность в операционных системах
 - [x] Windows 11
 - [x] Windows 10
 - [x] Windows 8
 - [x] Windows 7
 - [x] Windows Vista


## Расположение артефакта
- `%SystemRoot%\System32\Winevt\Logs\System.evtx`

## Интерпретация артефакта

| Путь XML                              | Интерпретация  |
| ------------------------------------- | --------------- |
| System/Correlation ActivityID            | ActivityID для этого обновления GPO. Может использоваться для фильтрации и корреляции других событий, относящихся к этой активности, как в журнале System, так и в журнале Group Policy Operational. |
| EventData/NumberOfGroupPolicyObjects            | Количество обработанных GPO. |

Если обнаружены новые объекты групповой политики компьютера, будет создано событие [Microsoft-Windows-GroupPolicy/Operational/5312: Список применимых объектов групповой политики](/group-policy/evtx-5312-list-of-gpo.md) с тем же `System/Correlation ActivityID `, содержащее перечень всех применимых GPO.

## Пример
```
- <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
- <System>
  <Provider Name="Microsoft-Windows-GroupPolicy" Guid="{aea1b4fa-97d1-45f2-a64c-4d69fffd92c9}" /> 
  <EventID>1502</EventID> 
  <Version>0</Version> 
  <Level>4</Level> 
  <Task>0</Task> 
  <Opcode>1</Opcode> 
  <Keywords>0x8000000000000000</Keywords> 
  <TimeCreated SystemTime="2024-04-22T19:48:03.3504551Z" /> 
  <EventRecordID>563</EventRecordID> 
  <Correlation ActivityID="{d739f467-3600-41b9-8b95-3cef52425544}" /> 
  <Execution ProcessID="13044" ThreadID="4444" /> 
  <Channel>System</Channel> 
  <Computer>DESKTOP-88KIKM6.example.lan</Computer> 
  <Security UserID="S-1-5-18" /> 
  </System>
- <EventData>
  <Data Name="SupportInfo1">1</Data> 
  <Data Name="SupportInfo2">4430</Data> 
  <Data Name="ProcessingMode">0</Data> 
  <Data Name="ProcessingTimeInMilliseconds">1328</Data> 
  <Data Name="DCName">\\nndc01.example.lan</Data> 
  <Data Name="NumberOfGroupPolicyObjects">4</Data> 
  </EventData>
  </Event>
```
<sup><sub>Пример получен на Windows 10, версия 10.0.19045, сборка 19045</sub></sup>

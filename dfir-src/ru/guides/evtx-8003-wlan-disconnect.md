# Microsoft-Windows-WLAN-AutoConfig/Operational/8003: успешное отключение от беспроводной сети
Данное событие указывает, что система отключилась от беспроводной сети.

### Ценность для анализа
 - [x] Сеть — свидетельства сетевой активности
 - [x] Сеть — активность беспроводных соединений

## Доступность в операционных системах
 - [x] Windows 11
 - [x] Windows 10
 - [x] Windows 8
 - [x] Windows 7
 - [x] Windows Vista


## Расположение артефакта
- `%SystemRoot%\System32\Winevt\Logs\Microsoft-Windows-WLAN-AutoConfig%4Operational.evtx`

## Интерпретация артефакта
При регистрации это событие указывает, что система успешно отключилась от беспроводной сети. Событие предоставляет следующие дополнительные сведения о подключении:

| Путь в XML                              | Интерпретация  |
| ------------------------------------- | --------------- |
| EventData/InterfaceGuid               | [GUID интерфейса](/enumeration/network-cards.md) беспроводного адаптера |
| EventData/InterfaceDescription        | Имя беспроводного адаптера |
| EventData/SSID                        | SSID сети, к которой было выполнено подключение |
| EventData/Reason              | Причина, по которой было выполнено отключение от данной сети |

Совместно с событием [Microsoft-Windows-WLAN-AutoConfig/Operational/8001: успешное подключение к беспроводной сети](network/evtx-8001-wlan-connect) данное событие позволяет определить промежуток времени, в течение которого система была подключена к беспроводной сети.

## Пример
```
- <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
- <System>
  <Provider Name="Microsoft-Windows-WLAN-AutoConfig" Guid="{9580d7dd-0379-4658-9870-d5be7d52d6de}" /> 
  <EventID>8003</EventID> 
  <Version>0</Version> 
  <Level>4</Level> 
  <Task>24010</Task> 
  <Opcode>192</Opcode> 
  <Keywords>0x8000000040000600</Keywords> 
  <TimeCreated SystemTime="2023-06-16T03:05:19.9479495Z" /> 
  <EventRecordID>1321</EventRecordID> 
  <Correlation /> 
  <Execution ProcessID="4276" ThreadID="5544" /> 
  <Channel>Microsoft-Windows-WLAN-AutoConfig/Operational</Channel> 
  <Computer>HLPC01</Computer> 
  <Security UserID="S-1-5-18" /> 
  </System>
- <EventData>
  <Data Name="InterfaceGuid">{a7d8885d-10c1-43d4-9e1e-0a7b2678f020}</Data> 
  <Data Name="InterfaceDescription">Intel(R) Wi-Fi 6 AX200 160MHz</Data> 
  <Data Name="ConnectionMode">Automatic connection with a profile</Data> 
  <Data Name="ProfileName">SSID_TEST</Data> 
  <Data Name="SSID">SSID_TEST</Data> 
  <Data Name="BSSType">Infrastructure</Data> 
  <Data Name="Reason">The network is disconnected due to a policy disabling auto connect on this interface.</Data> 
  <Data Name="ConnectionId">0x1</Data> 
  <Data Name="ReasonCode">5</Data> 
  </EventData>
  </Event>
```

<sup><sub>Пример получен на Windows 10, версия 10.0.19044, сборка 19044</sub></sup>

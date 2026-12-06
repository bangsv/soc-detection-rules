# Microsoft-Windows-WLAN-AutoConfig/Operational/8001: успешное подключение к беспроводной сети
Данное событие указывает, что система успешно подключилась к беспроводной сети.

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
При регистрации это событие указывает, что система успешно подключилась к беспроводной сети. Событие предоставляет следующие дополнительные сведения о подключении:

| Путь в XML                              | Интерпретация  |
| ------------------------------------- | --------------- |
| EventData/InterfaceGuid               | [GUID интерфейса](/enumeration/network-cards.md) беспроводного адаптера |
| EventData/InterfaceDescription        | Имя беспроводного адаптера |
| EventData/SSID                        | SSID сети, к которой было выполнено подключение |
| EventData/AuthenticationAlgorithm     | Протокол безопасности, использованный для подключения к беспроводной сети (например, WEP, WPA2 и т. д.) |
| EventData/ConnectionMode              | Если для беспроводной сети было задано автоматическое присоединение, значение будет "Automatic connection with a profile", иначе — "Connection to a secure network without a profile" |

Совместно с событием [Microsoft-Windows-WLAN-AutoConfig/Operational/8003: успешное отключение от беспроводной сети](network/evtx-8003-wlan-disconnect) данное событие позволяет определить промежуток времени, в течение которого система была подключена к беспроводной сети.

## Пример
```
- <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
- <System>
  <Provider Name="Microsoft-Windows-WLAN-AutoConfig" Guid="{9580d7dd-0379-4658-9870-d5be7d52d6de}" /> 
  <EventID>8001</EventID> 
  <Version>0</Version> 
  <Level>4</Level> 
  <Task>24010</Task> 
  <Opcode>190</Opcode> 
  <Keywords>0x8000000020000600</Keywords> 
  <TimeCreated SystemTime="2022-10-27T04:37:47.1583133Z" /> 
  <EventRecordID>6</EventRecordID> 
  <Correlation /> 
  <Execution ProcessID="3132" ThreadID="3188" /> 
  <Channel>Microsoft-Windows-WLAN-AutoConfig/Operational</Channel> 
  <Computer>HLPC01</Computer> 
  <Security UserID="S-1-5-18" /> 
  </System>
- <EventData>
  <Data Name="InterfaceGuid">{a7d8885d-10c1-43d4-9e1e-0a7b2678f020}</Data> 
  <Data Name="InterfaceDescription">Intel(R) Wi-Fi 6 AX200 160MHz</Data> 
  <Data Name="ConnectionMode">Connection to a secure network without a profile</Data> 
  <Data Name="ProfileName">SSID_TEST</Data> 
  <Data Name="SSID">SSID_TEST</Data> 
  <Data Name="BSSType">Infrastructure</Data> 
  <Data Name="PHYType">802.11ax</Data> 
  <Data Name="AuthenticationAlgorithm">WPA2-Personal</Data> 
  <Data Name="CipherAlgorithm">AES-CCMP</Data> 
  <Data Name="OnexEnabled">0</Data> 
  <Data Name="ConnectionId">0x2</Data> 
  <Data Name="NonBroadcast">false</Data> 
  </EventData>
  </Event>
```

<sup><sub>Пример получен на Windows 10, версия 10.0.19044, сборка 19044</sub></sup>

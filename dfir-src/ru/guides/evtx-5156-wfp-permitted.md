# Security/5156: Windows Filtering Platform разрешила подключение
Данное событие указывает, что Windows Filtering Platform (WFP) разрешила установить входящее или исходящее подключение. Событие является высокочастотным и по умолчанию отключено.

Чтобы включить его, системная политика аудита `Windows Filtering Platform Connection` должна быть настроена на аудит успеха и/или отказа. Это обеспечивает регистрацию событий, когда:

 - служба Windows Firewall блокирует приложению приём входящих подключений в сети.
 - WFP разрешает подключение.
 - WFP блокирует подключение.
 - WFP разрешает привязку к локальному порту.
 - WFP блокирует привязку к локальному порту.
 - WFP разрешает подключение.
 - WFP блокирует подключение.
 - WFP разрешает приложению или службе прослушивать порт для входящих подключений.
 - WFP блокирует приложению или службе прослушивание порта для входящих подключений.

### Ценность для анализа
 - [x] Выполнение — свидетельство выполнения
 - [x] Файл — путь
 - [x] Сеть — свидетельства сетевой активности
 - [x] Сетевая активность — идентификация назначения
 - [x] Сетевая активность — идентификация источника
 - [x] Сетевая активность — активность межсетевого экрана

## Доступность в операционных системах
 - [x] Windows 11 (⚠️ Требуется настройка политики аудита)
 - [x] Windows 10 (⚠️ Требуется настройка политики аудита)
 - [x] Windows 8 (⚠️ Требуется настройка политики аудита)
 - [x] Windows 7 (⚠️ Требуется настройка политики аудита)

## Расположение артефакта
- `%SystemRoot%\System32\Winevt\Logs\Security.evtx`

## Интерпретация артефакта
При регистрации это событие указывает, что Windows Filtering Platform разрешила установить входящее либо исходящее подключение. Событие предоставляет следующие сведения:

| Путь в XML                              | Интерпретация  |
| ------------------------------------- | --------------- |
| EventData/ProcessID               | Идентификатор процесса (PID), который инициировал подключение или принял его |
| EventData/Application        | Полный путь процесса, который инициировал подключение или принял его |
| EventData/Direction                        | %%14592 (входящее), %%14593 (исходящее) |
| EventData/SourceAddress     | IP-адрес источника подключения |
| EventData/SourcePort              | Порт источника подключения |
| EventData/DestAddress              | IP-адрес назначения подключения |
| EventData/DestPort              | Порт назначения подключения |
| EventData/Protocol              | Протокол, использованный для подключения (например, 6 для TCP, 1 для ICMP и т. д.) |

Некоторые распространённые протоколы:

 - 1: ICMP
 - 6: TCP
 - 17: UDP

Полный список протоколов назначается и публикуется IANA (Internet Assigned Numbers Authority).

Событие регистрируется даже в том случае, если сетевое подключение не покидало локальную систему (например, трафик localhost — localhost). В этом случае IP-адреса источника и назначения будут равны `127.0.0.1`.

## Пример
В следующем примере на локальной системе был выполнен DNS-запрос, что привело к регистрации данного события. Обратите внимание, что поле `Protocol` равно `17` для UDP.
```
- <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
- <System>
  <Provider Name="Microsoft-Windows-Security-Auditing" Guid="{54849625-5478-4994-a5ba-3e3b0328c30d}" /> 
  <EventID>5156</EventID> 
  <Version>1</Version> 
  <Level>0</Level> 
  <Task>12810</Task> 
  <Opcode>0</Opcode> 
  <Keywords>0x8020000000000000</Keywords> 
  <TimeCreated SystemTime="2023-06-23T00:28:36.6473989Z" /> 
  <EventRecordID>15500373</EventRecordID> 
  <Correlation /> 
  <Execution ProcessID="4" ThreadID="9184" /> 
  <Channel>Security</Channel> 
  <Computer>HLPC01</Computer> 
  <Security /> 
  </System>
- <EventData>
  <Data Name="ProcessID">2780</Data> 
  <Data Name="Application">\device\harddiskvolume5\windows\system32\svchost.exe</Data> 
  <Data Name="Direction">%%14593</Data> 
  <Data Name="SourceAddress">10.100.65.234</Data> 
  <Data Name="SourcePort">50704</Data> 
  <Data Name="DestAddress">10.100.0.10</Data> 
  <Data Name="DestPort">53</Data> 
  <Data Name="Protocol">17</Data> 
  <Data Name="FilterRTID">89854</Data> 
  <Data Name="LayerName">%%14611</Data> 
  <Data Name="LayerRTID">48</Data> 
  <Data Name="RemoteUserID">S-1-0-0</Data> 
  <Data Name="RemoteMachineID">S-1-0-0</Data> 
  </EventData>
  </Event>
```

<sup><sub>Пример получен на Windows 10, версия 10.0.19044, сборка 19044</sub></sup>

В следующем примере локальная система получила трафик DHCP. Локальная система не является DHCP-сервером, однако этот трафик всё равно наблюдался, поскольку DHCP обычно работает посредством широковещательного трафика. Это пример того, насколько шумным может быть данное событие.
```
- <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
- <System>
  <Provider Name="Microsoft-Windows-Security-Auditing" Guid="{54849625-5478-4994-a5ba-3e3b0328c30d}" /> 
  <EventID>5156</EventID> 
  <Version>1</Version> 
  <Level>0</Level> 
  <Task>12810</Task> 
  <Opcode>0</Opcode> 
  <Keywords>0x8020000000000000</Keywords> 
  <TimeCreated SystemTime="2023-06-23T00:28:35.7459571Z" /> 
  <EventRecordID>15500366</EventRecordID> 
  <Correlation /> 
  <Execution ProcessID="4" ThreadID="7868" /> 
  <Channel>Security</Channel> 
  <Computer>HLPC01</Computer> 
  <Security /> 
  </System>
- <EventData>
  <Data Name="ProcessID">2148</Data> 
  <Data Name="Application">\device\harddiskvolume5\windows\system32\svchost.exe</Data> 
  <Data Name="Direction">%%14592</Data> 
  <Data Name="SourceAddress">0.0.0.0</Data> 
  <Data Name="SourcePort">68</Data> 
  <Data Name="DestAddress">255.255.255.255</Data> 
  <Data Name="DestPort">67</Data> 
  <Data Name="Protocol">17</Data> 
  <Data Name="FilterRTID">65886</Data> 
  <Data Name="LayerName">%%14610</Data> 
  <Data Name="LayerRTID">44</Data> 
  <Data Name="RemoteUserID">S-1-0-0</Data> 
  <Data Name="RemoteMachineID">S-1-0-0</Data> 
  </EventData>
  </Event>
```

<sup><sub>Пример получен на Windows 10, версия 10.0.19044, сборка 19044</sub></sup>

# Interfaces Registry Key

Ключ реестра `Interfaces` содержит сведения о подключённых к системе сетевых адаптерах, такие как IP-адрес и MAC-адрес.

### Ценность для анализа
 - [x] Конечная точка — перечисление

## Доступность в операционных системах
 - [x] Windows 11
 - [x] Windows 10
 - [x] Windows 8
 - [x] Windows 7
 - [x] Windows Vista
 - [x] Windows XP
 - [x] Windows Server 2019
 - [x] Windows Server 2016
 - [x] Windows Server 2012 R2
 - [x] Windows Server 2012
 - [x] Windows Server 2008 R2
 - [x] Windows Server 2008
 - [x] Windows Server 2003 R2
 - [x] Windows Server 2003

## Расположение артефакта
🔋 Работающая система:
- `HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\{INTERFACE_GUID}`

🔌 Автономная система:
- Файл: `%SystemRoot%\System32\config\SYSTEM`
- Ключ: `SYSTEM\{CURRENT_CONTROL_SET}\Services\Tcpip\Parameters\Interfaces\{INTERFACE_GUID}`

> [!NOTE]
> Дополнительные сведения о [{CURRENT_CONTROL_SET}](/enumeration/select.md)

> [!NOTE]
> Дополнительные сведения о [{INTERFACE_GUID}](/enumeration/network-cards.md)

## Средства разбора артефакта
 - RegistryExplorer (Eric Zimmerman)

## Интерпретация артефакта
Для каждого интерфейса существует отдельный ключ реестра, который может содержать следующие представляющие интерес значения:

| значение            | тип       | сведения                                                             |
| ------------------- | --------- | -------------------------------------------------------------------- |
| DhcpDomain          | REG_SZ    | DHCP-опция 15 — доменное имя, входящее в FQDN конечной точки         |
| DhcpIPAddress       | REG_SZ    | IP-адрес конечной точки, полученный по DHCP                          |
| DhcpServer          | REG_SZ    | DHCP-сервер, выдавший конечной точке её сетевую конфигурацию         |
| EnableDHCP          | REG_DWORD | 0x0, если DHCP отключён, и 0x1, если DHCP включён                     |
| LeaseObtainedTime   | REG_DWORD | Метка времени FILETIME момента получения конечной точкой аренды DHCP |
| LeaseTerminatesTime | REG_DWORD | Метка времени FILETIME момента истечения аренды DHCP конечной точки  |

## Пример
```
PS> Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\{a7d8885d-10c1-43d4-9e1e-0a7b2678f020}" -Name *

EnableDHCP                 : 1
Domain                     :
NameServer                 :
DhcpServer                 : 10.100.0.1
Lease                      : 172800
LeaseObtainedTime          : 1687622031
T1                         : 1687708431
T2                         : 1687773231
LeaseTerminatesTime        : 1687794831
AddressType                : 0
IsServerNapAware           : 0
DhcpConnForceBroadcastFlag : 0
IPAddress                  : {}
SubnetMask                 : {}
DefaultGateway             : {}
DefaultGatewayMetric       : {}
RegistrationEnabled        : 1
RegisterAdapterName        : 0
DhcpInterfaceOptions       : {252, 0, 0, 0...}
DhcpDefaultGateway         : {10.100.0.1}
DhcpNameServer             : 10.100.0.10 10.100.0.10
DhcpSubnetMaskOpt          : {255.255.0.0}
DhcpIPAddress              : 10.100.65.234
DhcpSubnetMask             : 255.255.0.0
DhcpGatewayHardware        : {10, 100, 0, 1...}
DhcpGatewayHardwareCount   : 1
```

Сопоставление с ключом реестра [NetworkCards](/enumeration/network-cards.md):
```
PS> Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkCards\" -Name *

ServiceName  : {A7D8885D-10C1-43D4-9E1E-0A7B2678F020}
Description  : Intel(R) Wi-Fi 6 AX200 160MHz
PSPath       : Microsoft.PowerShell.Core\Registry::HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkCards\5
```
<sup><sub>Пример получен на Windows 10, версия 10.0.19044, сборка 19044</sub></sup>

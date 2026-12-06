# TimeZoneInformation Registry Key

Ключ реестра `TimeZoneInformation` содержит текущий часовой пояс системы. Это полезно для приведения различных артефактов, обнаруженных в системе, к единому часовому поясу, например UTC.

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
- `HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\TimeZoneInformation`

🔌 Автономная система:
- Файл: `%SystemRoot%\System32\config\SYSTEM`
- Ключ: `SYSTEM\{CURRENT_CONTROL_SET}\Control\TimeZoneInformation`

> [!NOTE]
> Дополнительные сведения о [{CURRENT_CONTROL_SET}](/enumeration/select.md)

## Средства разбора артефакта
 - RegistryExplorer (Eric Zimmerman)

## Интерпретация артефакта
В ключе реестра `TimeZoneInformation` значение с именем `TimeZoneKeyName` содержит текущий часовой пояс системы.

Примеры возможных значений можно получить, выполнив в PowerShell команду `Get-TimeZone -ListAvailable` и посмотрев на поле `Id`.

Значение `Bias` содержит число минут между UTC и выбранным в системе часовым поясом, так что `UTC = Local System Time + Bias`.

## Пример
```
PS> Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\TimeZoneInformation" -Name *

Bias                        : 360
DaylightBias                : 4294967236
DaylightName                : @tzres.dll,-161
DaylightStart               : {0, 0, 3, 0...}
StandardBias                : 0
StandardName                : @tzres.dll,-162
StandardStart               : {0, 0, 11, 0...}
TimeZoneKeyName             : Central Standard Time
DynamicDaylightTimeDisabled : 0
ActiveTimeBias              : 300
```
<sup><sub>Пример получен на Windows 10, версия 10.0.19044, сборка 19044</sub></sup>

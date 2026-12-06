# ComputerName Registry Key
Раздел реестра `ComputerName` содержит имя компьютера конечной точки.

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
- `HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\ComputerName\ComputerName`

🔌 Автономная система:
- Файл: `%SystemRoot%\System32\config\SYSTEM`
- Ветвь реестра: `SYSTEM\{CURRENT_CONTROL_SET}\Control\ComputerName\ComputerName`

> [!NOTE]
> Дополнительные сведения о [{CURRENT_CONTROL_SET}](/enumeration/select.md)

## Средства разбора артефакта
 - RegistryExplorer (Eric Zimmerman)

## Интерпретация артефакта
Поле данных значения `ComputerName` содержит настроенное имя компьютера системы.

## Пример
```
PS> Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\ComputerName\ComputerName" -Name *

ComputerName : HLPC01
```
<sup><sub>Этот пример получен в Windows 10, версия 10.0.19044, сборка 19044</sub></sup>

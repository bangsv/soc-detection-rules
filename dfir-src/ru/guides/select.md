# Select Registry Key

Ключ реестра `Select` содержит номер текущего набора управления (`CurrentControlSet`) системы. `CurrentControlSet` содержит важную конфигурацию операционной системы Windows, и в реестре системы может присутствовать несколько различных наборов управления.

Как правило, `ControlSet001` — это наиболее поздний набор управления, загрузка с которым уже выполнялась, тогда как `ControlSet002` служит резервной копией заведомо работоспособного состояния набора управления.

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
- `HKEY_LOCAL_MACHINE\SYSTEM\Select`

🔌 Автономная система:
- Файл: `%SystemRoot%\System32\config\SYSTEM`
- Ключ: `SYSTEM\Select`

## Средства разбора артефакта
 - RegistryExplorer (Eric Zimmerman)

## Интерпретация артефакта
В ключе `Select` значение `Current` идентифицирует `CurrentControlSet` целым числом. Если значение равно `1`, это означает, что `CurrentControlSet` на работающей системе указывает на `ControlSet001`.

## Пример
В следующем примере данные значения `Select` равны `1`, что указывает на то, что `CurrentControlSet` — это `ControlSet001`.
```
PS> Get-ItemProperty -Path "HKLM:\SYSTEM\Select" -Name *

Current       : 1
Default       : 1
Failed        : 0
LastKnownGood : 1
```
<sup><sub>Пример получен на Windows 10, версия 10.0.19044, сборка 19044</sub></sup>

# ShimCache / Application Compatibility Cache
ShimCache — артефакт реестра базы данных совместимости приложений, которая обеспечивает обратную совместимость между версиями операционной системы. Он может служить криминалистическим свидетельством выполнения на системе.

### Поведенческие индикаторы
 - [x] Поведение — выполнение (TA0002)

### Ценность для анализа
 - [x] Выполнение — свидетельство выполнения
 - [x] Файл — последнее изменение
 - [x] Файл — путь
 - [x] Файл — размер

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
 - Windows XP: `SYSTEM\CurrentControlSet\Control\SessionManager\AppCompatibility\AppCompatCache`
 - Windows Vista/7/8/10/11: `SYSTEM\CurrentControlSet\Control\Session Manager\AppCompatCache\AppCompatCache`

🔌 Автономная система:
 - Файл: `%SystemRoot%\System32\config\SYSTEM`
 - Windows XP: `SYSTEM\{CURRENT_CONTROL_SET}\Control\SessionManager\AppCompatibility\AppCompatCache`
 - Windows Vista/7/8/10: `SYSTEM\{CURRENT_CONTROL_SET}\Control\Session Manager\AppCompatCache\AppCompatCache`

> [!NOTE]
> Дополнительная информация о [{CURRENT_CONTROL_SET}](/enumeration/select.md)

## Средства разбора артефакта
 - [ShimCacheParser.py](https://github.com/mandiant/ShimCacheParser)
 - Плагин shimcachemem из Volatility

## Ограничения
Одной лишь записи в ShimCache недостаточно для доказательства выполнения, поэтому для уверенного вывода о выполнении артефакт следует сопоставлять с другими аналогичными артефактами.

Данные реестра ShimCache записываются только при выключении системы, и сведения, извлечённые непосредственно из реестра, могут быть неполными. В этих обстоятельствах для получения полного набора данных из этого криминалистического артефакта необходимо получить дамп памяти.

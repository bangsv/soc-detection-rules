# Background Activity Montitor
Артефакты реестра Background Activity Monitor и Desktop Activity Montior содержат свидетельства выполнения на конечной точке. Артефакт доступен только в Windows 10 и Windows 11.

### Поведенческие индикаторы
 - [x] Поведение — выполнение (TA0002)

### Ценность для анализа
 - [x] Учётная запись — идентификатор безопасности (SID)
 - [x] Выполнение — последнее выполнение
 - [x] Выполнение — разрешения / учётная запись
 - [x] Выполнение — свидетельство выполнения
 - [x] Файл — путь
 
## Доступность в операционных системах
 - [x] Windows 11
 - [x] Windows 10 (⚠️ 1709 и более поздние версии)


## Расположение артефакта
🔋 Работающая система:

> Более новые версии Windows 10
- BAM: `HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\bam\state\UserSettings\{USER_SID}`
- DAM: `HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\dam\state\UserSettings\{USER_SID}`

> Более старые версии Windows 10
- BAM: `HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\bam\UserSettings\{USER_SID}`
- DAM: `HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\dam\UserSettings\{USER_SID}`

🔌 Автономная система:

> Более новые версии Windows 10
- File: `%SystemRoot%\System32\config\SYSTEM`
- BAM: `SYSTEM\{CURRENT_CONTROL_SET}\Services\bam\state\UserSettings\{USER_SID}`
- DAM: `SYSTEM\{CURRENT_CONTROL_SET}\Services\dam\state\UserSettings\{USER_SID}`

> Более старые версии Windows 10
- File: `%SystemRoot%\System32\config\SYSTEM`
- BAM: `SYSTEM\{CURRENT_CONTROL_SET}\Services\bam\UserSettings\{USER_SID}`
- DAM: `SYSTEM\{CURRENT_CONTROL_SET}\Services\dam\UserSettings\{USER_SID}`

> [!NOTE]
> Дополнительные сведения о [{CURRENT_CONTROL_SET}](/enumeration/select.md)


## Средства разбора артефакта
 - RegistryExplorer (Eric Zimmerman)

## Интерпретация артефакта
Поле `Execution Time`, отображаемое в RegistryExplorer, представляет наиболее позднее время выполнения двоичного файла в UTC. Поле `Program` содержит полный путь к двоичному файлу.

> [!NOTE]
> По результатам тестирования это время выполнения записывается при создании процесса и повторно при его завершении.

Если разбор или интерпретация артефакта выполняются вручную, для преобразования меток времени Windows FILETIME в дату и время можно использовать следующий рецепт CyberChef:

```
[
  { "op": "From Hex",
    "args": ["Auto"] },
  { "op": "To Hex",
    "args": ["None", 0] },
  { "op": "Windows Filetime to UNIX Timestamp",
    "args": ["Milliseconds (ms)", "Hex (little endian)"] },
  { "op": "From UNIX Timestamp",
    "args": ["Milliseconds (ms)"] }
]
```

### Пример: метка времени выполнения
- Path: `HKEY_LOCAL_MACHINE\SYSTEM\ControlSet001\Services\bam\State\UserSettings\S-1-5-21-3471133136-2963561160-3931775028-1001`
- Key: `\Device\HarddiskVolume4\Program Files\PuTTY\putty.exe`
- Type: `REG_BINARY`
- Value: `60-9F-62-A8-FB-6C-D9-01-00-00-00-00-00-00-00-00-00-00-00-00-02-00-00-00`

64-битная метка времени FILETIME `60-9F-62-A8-FB-6C-D9-01` соответствует `Wed 12 April 2023 05:00:10 UTC`, что является последним известным выполнением двоичного файла `putty.exe`.

<sup><sub>Этот пример получен на Windows 10, версия 10.0.19044, сборка 19044</sub></sup>

## Ограничения
> [!NOTE]  
> Приложения, размещённые на файловых ресурсах или съёмных носителях, таких как USB-накопители, не создают записи BAM/DAM. Кроме того, не все записи постоянны: примерно через неделю они могут быть удалены из ветвей реестра Background Activity Monitor при загрузке.

> [!NOTE]  
> Приложения, удалённые с диска, также могут быть удалены из ветвей реестра Background Activity Monitor при загрузке, однако это происходит не всегда и не во всех случаях.


## Рекомендации по анализу

### Исполняемые файлы в подозрительных расположениях
Следует искать записи BAM для исполняемых файлов, размещённых в подозрительных расположениях, например:

 - каталогах `Downloads` пользователей
 - других каталогах профиля пользователя, таких как `Desktop` или `Documents`
 - `C:\Temp`
 - `C:\PerfLogs`

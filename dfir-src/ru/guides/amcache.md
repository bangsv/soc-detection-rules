# Amcache.hve

Куст Amcache хранит метаданные об исполняемых файлах и установленных программах, присутствующих на конечной точке. Как правило, в этом кусте реестра оказываются только те из них, которые выполнялись (либо исполняемые файлы, связанные с установленным программным обеспечением). Артефакт неоднократно изменялся, поэтому перед анализом Amcache важно сначала собрать сведения о конкретной версии Windows, которая исследуется. Сведения о версии ОС и номере сборки системы можно найти в ключе реестра [CurrentVersion](/enumeration/current-version.md), используя значения `CurrentMajorVersionNumber`, `CurrentMinorVersionNumber` и `CurrentBuildNumber`.

### Поведенческие индикаторы
 - [x] Поведение — выполнение (TA0002)

### Ценность для анализа
 - [x] Выполнение — первое выполнение
 - [x] Выполнение — свидетельство выполнения
 - [x] Файл — хеш
 - [x] Файл — путь

## Доступность в операционных системах
 - [x] Windows 11
 - [x] Windows 10
 - [x] Windows 8
 - [x] Windows 7 ⚠️
 - [x] Windows Server 2019
 - [x] Windows Server 2016
 - [x] Windows Server 2012 R2
 - [x] Windows Server 2012
 - [x] Windows Server 2008 R2

> [!IMPORTANT]  
> Для наличия куста Amcache на Windows 7 требуется обновление KB2952664. В Windows Server Amcache доступен начиная с Windows Server 2008 R2.
 
## Расположение артефакта
- `%SystemRoot%\AppCompat\Programs\Amcache.hve`

Дополнительные файлы LOG:
- `%SystemRoot%\AppCompat\Programs\Amcache.hve.*LOG1`
- `%SystemRoot%\AppCompat\Programs\Amcache.hve.*LOG2`

## Средства разбора артефакта
 - amcacheparser.exe (Eric Zimmerman)
 - RegistryExplorer (Eric Zimmerman)

## Интерпретация артефакта
В кусте Amcache имеется несколько ключей реестра, каждый из которых содержит различные сведения. Наиболее часто анализируемые ключи:

 - InventoryApplication
 - InventoryApplicationFile
 - InventoryDriverBinary
 - InventoryApplicationShortcut

### InventoryApplication (Windows 10 Build 10.0.14393 +)
Ключ `InventoryApplication` хранит сведения об установленном в системе программном обеспечении. Этот ключ содержит значение с именем `LastScanTime`, которое соответствует времени последнего запуска Microsoft Compatibility Appraiser. Это запланированная задача, которая выполняет двоичный файл `compattelrunner.exe`. **Сведения в этом ключе обновляются только при выполнении этой задачи. Программное обеспечение, установленное после последнего запуска этой задачи, может отсутствовать в этом ключе.** Это значение представлено в формате Windows FileTime.

Ключ содержит подразделы для каждой установленной программы, при этом имена подразделов соответствуют `ProgramId` программы. Он содержит следующие представляющие интерес значения:

| Значение | Описание |
| ----- | ----------- |
| ProgramId | `ProgramId` установленной программы |
| Name | Имя установленной программы |
| Version | Версия установленной программы |
| Publisher | Издатель установленной программы |
| Source | `AddRemoveProgram`, `Msi`, `File` или `AppXPackage` |
| InstallDate | Дата установки программы. Судя по наблюдениям, заполняется только для установок программ через AddRemoveProgram/Msi |
| RootDirPath | Путь к корневому каталогу программы |
| RegistryKeyPath | Путь к ключу реестра `Uninstall` в кусте SOFTWARE |

Значение `Source` может дать сведения о том, каким образом программа была установлена в системе:

 - AddRemoveProgram: программа установлена с помощью исполняемого файла
 - Msi: программа установлена с помощью файла .msi через службу Windows Installer
 - AppXPackage: программа установлена через Windows Store или с помощью команды PowerShell `Get-AppxPackage`

### InventoryApplicationFile (Windows 10 Build 10.0.14393 +)
Этот ключ реестра содержит сведения об исполняемых файлах, связанных с установленным программным обеспечением, а также об исполняемых файлах, которые выполнялись в системе. Одна установка программы может разместить в системе несколько исполняемых файлов, и все они должны отслеживаться здесь. Как и ключ `InventoryApplication`, этот ключ обновляется только при выполнении задачи Microsoft Compatibility Appraiser.

Имена подразделов содержат имя исполняемого файла и хеш, разделённые символом `|`. Наиболее интересные для анализа значения в этом ключе:

| Значение | Описание |
| ----- | ----------- |
| ProgramId | `ProgramId`, с которым связан этот исполняемый файл; его можно найти в `InventoryApplication`. Если исполняемый файл не был установлен в составе установки программы, этот `ProgramId` не будет найден в `InventoryApplication` |
| FileId | SHA-1-хеш исполняемого файла без четырёх ведущих нулей |
| LowerCaseLongPath | Путь к исполняемому файлу |
| Name | Имя исполняемого файла |
| BinaryType | Признак разрядности 32/64 бита |
| Size | Размер исполняемого файла в байтах |

> [!WARNING]
> **Существует ограничение на объём данных, которые хешируются для получения SHA-1-хеша этого артефакта в значении `FileId`.** Если размер двоичного файла превышает примерно 30 МБ, хешируются только первые 30 МБ. В результате SHA-1-хеш для такого двоичного файла не будет корректным. ⚠️

## Пример
После установки новой программы CrystalDiskMark в системе и ручного запуска `compattelrunner.exe` куст Amcache обновился, и в `InventoryApplication` появился следующий ключ (с именем `00001d78ebb0f68947e39952c24983d564390000ffff`):

```
[
    {
        "Data": "00001d78ebb0f68947e39952c24983d564390000ffff",
        "ValueName": "ProgramId",
        "ValueType": "RegSz",
    },
    {
        "Data": "00006141a84b1e5f3b60561c7be664657764da598522",
        "ValueName": "ProgramInstanceId",
        "ValueType": "RegSz",
    },
    {
        "Data": "CrystalDiskMark 8.0.4c",
        "ValueName": "Name",
        "ValueType": "RegSz",
    },
    {
        "Data": "8.0.4c",
        "ValueName": "Version",
        "ValueType": "RegSz",
    },
    {
        "Data": "Crystal Dew World",
        "ValueName": "Publisher",
        "ValueType": "RegSz",
    },
    {
        "Data": "65535",
        "ValueName": "Language",
        "ValueType": "RegDword",
    },
    {
        "Data": "AddRemoveProgram",
        "ValueName": "Source",
        "ValueType": "RegSz",
    },
    {
        "Data": "Application",
        "ValueName": "Type",
        "ValueType": "RegSz",
    },
    {
        "Data": "",
        "ValueName": "StoreAppType",
        "ValueType": "RegSz",
    },
    {
        "Data": "",
        "ValueName": "MsiPackageCode",
        "ValueType": "RegSz",
    },
    {
        "Data": "",
        "ValueName": "MsiProductCode",
        "ValueType": "RegSz",
    },
    {
        "Data": "0",
        "ValueName": "HiddenArp",
        "ValueType": "RegDword",
    },
    {
        "Data": "0",
        "ValueName": "InboxModernApp",
        "ValueType": "RegDword",
    },
    {
        "Data": "10.0.0.19044",
        "ValueName": "OSVersionAtInstallTime",
        "ValueType": "RegSz",
    },
    {
        "Data": "10/18/2023 00:00:00",
        "ValueName": "InstallDate",
        "ValueType": "RegSz",
    },
    {
        "Data": "",
        "ValueName": "PackageFullName",
        "ValueType": "RegSz",
    },
    {
        "Data": "",
        "ValueName": "ManifestPath",
        "ValueType": "RegSz",
    },
    {
        "Data": "",
        "ValueName": "BundleManifestPath",
        "ValueType": "RegSz",
    },
    {
        "Data": "C:\\Program Files\\CrystalDiskMark8\\",
        "ValueName": "RootDirPath",
        "ValueType": "RegSz",
    },
    {
        "Data": "\"C:\\Program Files\\CrystalDiskMark8\\unins000.exe\"",
        "ValueName": "UninstallString",
        "ValueType": "RegSz",
    },
    {
        "Data": "HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\CrystalDiskMark8_is1",
        "ValueName": "RegistryKeyPath",
        "ValueType": "RegSz",
    },
    {
        "Data": "0",
        "ValueName": "SentDetailedInv",
        "ValueType": "RegDword",
    }
]
```
<sup><sub>Пример получен на Windows 10, версия 10.0.19044, сборка 19044</sub></sup>

Программа была установлена с помощью исполняемого файла, поэтому значение `Source` равно `AddRemoveProgram`. Обратите внимание на значение `ProgramId`, равное `00001d78ebb0f68947e39952c24983d564390000ffff`.

Кроме того, в `InventoryApplicationFile` было создано несколько ключей; один из примеров (`diskmark32.exe|51ddc7c2637fbb8d`):

```
[
    {
        "Data": "00001d78ebb0f68947e39952c24983d564390000ffff",
        "ValueName": "ProgramId",
        "ValueType": "RegSz",
    },
    {
        "Data": "00009d1e062ff187c9a920a3fcc511911d4fc0e820ce",
        "ValueName": "FileId",
        "ValueType": "RegSz",
    },
    {
        "Data": "c:\program files\crystaldiskmark8\diskmark32.exe",
        "ValueName": "LowerCaseLongPath",
        "ValueType": "RegSz",
    },
    {
        "Data": "diskmark32.exe|51ddc7c2637fbb8d",
        "ValueName": "LongPathHash",
        "ValueType": "RegSz",
    },
    {
        "Data": "DiskMark32.exe",
        "ValueName": "Name",
        "ValueType": "RegSz",
    },
    {
        "Data": "crystal dew world",
        "ValueName": "Publisher",
        "ValueType": "RegSz",
    },
    {
        "Data": "pe32_i386",
        "ValueName": "BinaryType",
        "ValueType": "RegSz",
    },
    {
        "Data": "crystaldiskmark8",
        "ValueName": "ProductName",
        "ValueType": "RegSz",
    },
    {
        "Data": "8.0.4.0",
        "ValueName": "ProductVersion",
        "ValueType": "RegSz",
    },
    {
        "Data": "07/11/2021 06:58:40",
        "ValueName": "LinkDate",
        "ValueType": "RegSz",
    },
    {
        "Data": "8.0.4.0",
        "ValueName": "BinProductVersion",
        "ValueType": "RegSz",
    },
    {
        "Data": "698912",
        "ValueName": "Size",
        "ValueType": "RegQword",
    },
    {
        "Data": "1041",
        "ValueName": "Language",
        "ValueType": "RegDword",
    },
    {
        "Data": "60189208",
        "ValueName": "Usn",
        "ValueType": "RegQword",
    }
]
```
<sup><sub>Пример получен на Windows 10, версия 10.0.19044, сборка 19044</sub></sup>

Из этого примера видно, что значения `ProgramId` в двух ключах Amcache соответствуют друг другу.

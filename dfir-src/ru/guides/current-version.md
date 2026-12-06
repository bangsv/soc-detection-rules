# CurrentVersion Registry Key
Раздел реестра `CurrentVersion` содержит сведения о текущей версии операционной системы, пакете обновления (service pack) и дате установки.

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
- `HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion`

🔌 Автономная система:
- Файл: `%SystemRoot%\System32\config\SOFTWARE`
- Ветвь реестра: `SOFTWARE\Microsoft\Windows NT\CurrentVersion`

## Средства разбора артефакта
 - RegistryExplorer (Eric Zimmerman)

## Интерпретация артефакта
Значение `ProductName` содержит операционную систему, например `Windows Server 2019`.

Значение `ReleaseId` содержит версию указанной операционной системы.

Значение `InstallDate` — отметка времени в формате Epoch, указывающая, когда операционная система была впервые установлена, получила крупное обновление или была сброшена.

## Пример
```
PS> Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion" -Name *

SystemRoot                : C:\Windows
BaseBuildRevisionNumber   : 1
BuildBranch               : vb_release
BuildGUID                 : ffffffff-ffff-ffff-ffff-ffffffffffff
BuildLab                  : 19041.vb_release.191206-1406
BuildLabEx                : 19041.1.amd64fre.vb_release.191206-1406
CompositionEditionID      : Enterprise
CurrentBuild              : 19044
CurrentBuildNumber        : 19044
CurrentMajorVersionNumber : 10
CurrentMinorVersionNumber : 0
CurrentType               : Multiprocessor Free
CurrentVersion            : 6.3
EditionID                 : Professional
EditionSubManufacturer    :
EditionSubstring          :
EditionSubVersion         :
InstallationType          : Client
InstallDate               : 1666804042
ProductName               : Windows 10 Pro
ReleaseId                 : 2009
SoftwareType              : System
UBR                       : 3086
PathName                  : C:\Windows
ProductId                 : 00330-80000-00000-AA949
DisplayVersion            : 21H2
RegisteredOwner           : user1
RegisteredOrganization    :
InstallTime               : 133112776429018501
```
<sup><sub>Этот пример получен в Windows 10, версия 10.0.19044, сборка 19044</sub></sup>

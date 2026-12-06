# Group Membership Registry Key
Group Membership Registry Key — раздел реестра, в котором хранятся сведения обо всех группах, в которые входит пользователь. Он расположен в реестре Windows в профиле пользователя и содержит идентификаторы безопасности (SID) групп и количество групп, в которые входит пользователь.

### Ценность для анализа
 - [x] Учётная запись — членство в группах
 - [x] Конечная точка — перечисление

## Доступность в операционных системах
 - [x] Windows 11
 - [x] Windows 10
 - [x] Windows 8
 - [x] Windows 7
 - [x] Windows Vista
 - [x] Windows XP

## Расположение артефакта
Этот раздел реестра находится в файле NTUSER.DAT и на работающей системе загружается в HKEY_USERS.

🔋 Работающая система:
- `HKEY_USERS\{USER_SID}\SOFTWARE\Microsoft\Windows\CurrentVersion\Group Policy\GroupMembership`

🔌 Автономная система:
- Файл: `%UserProfile%\NTUSER.DAT`
- Раздел: `SOFTWARE\Microsoft\Windows\CurrentVersion\Group Policy\GroupMembership`

## Средства разбора артефакта
 - RegistryExplorer (Eric Zimmerman)

## Интерпретация артефакта
В этом разделе присутствуют два типа значений. Значение `Count` типа REG_DWORD — количество групп, в которые входит пользователь.

Соответствующие идентификаторы безопасности групп (SID) перечислены как значения REG_SZ в формате `GroupX`.

## Пример
```
PS> New-PSDrive -PSProvider Registry -Name HKU -Root HKEY_USERS
PS> > Get-ItemProperty -Path "HKU:\S-1-5-21-3471133136-2963561160-3931775028-1001\SOFTWARE\Microsoft\Windows\CurrentVersion\Group Policy\GroupMembership" -Name *

Group0       : S-1-5-21-3471133136-2963561160-3931775028-513
Group1       : S-1-1-0
Group2       : S-1-5-114
Group3       : S-1-5-32-544
Group4       : S-1-5-32-559
Group5       : S-1-5-32-545
Group6       : S-1-5-4
Group7       : S-1-2-1
Group8       : S-1-5-11
Group9       : S-1-5-15
Group10      : S-1-5-113
Group11      : S-1-2-0
Group12      : S-1-5-64-10
Group13      : S-1-16-12288
Count        : 14
```
<sup><sub>Пример получен на Windows 10, версия 10.0.19044, сборка 19044</sub></sup>

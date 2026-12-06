# ProfileList Registry Key
ProfileList Registry Key — раздел реестра, содержащий подразделы, названные по SID пользователей, присутствующих на конечной точке. В каждом подразделе SID находятся значения, которые помогают сопоставить SID с именами пользователей при исследовании мёртвого диска.

### Ценность для анализа
 - [x] Учётная запись — идентификатор безопасности (SID)
 - [x] Учётная запись — имя пользователя

## Доступность в операционных системах
 - [x] Windows 11
 - [x] Windows 10
 - [x] Windows 8
 - [x] Windows 7
 - [x] Windows Vista
 - [x] Windows XP

## Расположение артефакта
🔋 Работающая система:
- `HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\{USER_SID}`

🔌 Автономная система:
- Файл: `%SystemRoot%\System32\Config\SOFTWARE`
- Ветвь реестра: `SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\{USER_SID}`

## Средства разбора артефакта
 - RegistryExplorer (Eric Zimmerman)

## Интерпретация артефакта
Значение `ProfileImagePath` типа `REG_EXPAND_SZ` содержит полный путь к домашнему каталогу пользователя, который, как правило, называется по имени пользователя.

Значение `Sid` типа `REG_BINARY` содержит двоичное представление SID пользователя.

## Пример
В следующем примере показано, как имя пользователя `user` сопоставляется с SID `S-1-5-21-3471133136-2963561160-3931775028-1001`.
```
PS> Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\S-1-5-21-3471133136-2963561160-3931775028-1001" -Name *

ProfileImagePath                        : C:\Users\user1
Flags                                   : 0
FullProfile                             : 1
State                                   : 256
Sid                                     : {1, 5, 0, 0...}
LocalProfileLoadTimeLow                 : 1077375513
LocalProfileLoadTimeHigh                : 31041204
ProfileAttemptedProfileDownloadTimeLow  : 0
ProfileAttemptedProfileDownloadTimeHigh : 0
ProfileLoadTimeLow                      : 0
ProfileLoadTimeHigh                     : 0
LocalProfileUnloadTimeLow               : 4123181936
LocalProfileUnloadTimeHigh              : 31029421
RunLogonScriptSync                      : 0
```
<sup><sub>Этот пример получен в Windows 10, версия 10.0.19044, сборка 19044</sub></sup>

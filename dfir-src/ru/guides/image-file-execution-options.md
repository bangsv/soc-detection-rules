# Image File Execution Options Registry Keys
Image File Execution Options (IFEO) — ключ реестра, позволяющий назначать отладчики программам. Злоумышленники могут использовать этот ключ реестра для закрепления, поскольку выполнение кода может запускаться при запуске и (или) завершении конкретной программы на конечной точке.

### Поведенческие индикаторы
 - [x] Поведение — закрепление (TA0003)

### Ценность для анализа
 - [x] Файл — путь

## Доступность в операционных системах
 - [x] Windows 11
 - [x] Windows 10
 - [x] Windows 8
 - [x] Windows 7
 - [x] Windows Vista
 - [x] Windows XP

## Расположение артефакта
🔋 Работающая система:
- `HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\`
- `HKEY_LOCAL_MACHINE\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\`
- `HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit\`

🔌 Автономная система:
- Файл: `%SystemRoot%\System32\Config\SOFTWARE`
- Ключ: `SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\`
- Ключ: `SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\`
- Ключ: `SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit\`

## Средства разбора артефакта
 - RegistryExplorer (Eric Zimmerman)

## Интерпретация артефакта
Обычно у приложений, перечисленных в ключе реестра Image File Execution Options, присутствует только значение `MitigationOptions`.

Существуют два распространённых способа, которыми злоумышленник может использовать IFEO для закрепления. Первый — назначение отладчика для конкретного приложения. Для этого создаётся новое значение типа `REG_SZ` с именем `Debugger`. При наличии такого значения приложение, указанное в `Debugger`, присоединяется к целевому приложению. При запуске целевого приложения запускается и отладчик.

Второй способ — использование значений `GlobalFlag` типа `REG_DWORD`, `ReportingMode` типа `REG_DWORD` и `MonitorProcess` типа `REG_SZ`. Для закрепления этим способом необходимы следующие условия:

 - `HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\{TARGET_APPLICATION}\GlobalFlag` должен быть установлен в `0x200`
 - `HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit\{TARGET_APPLICATION}\ReportingMode` должен быть установлен в `0x1`
 - `HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit\{TARGET_APPLICATION}\MonitorProcess` должен указывать приложение, которое требуется запустить при завершении `{TARGET_APPLICATION}`

При выполнении этих условий приложение, указанное в `MonitorProcess`, запускается при завершении `{TARGET_APPLICATION}`, а родительским процессом для него будет `WerFault.exe`.

Метод SilentProcessExit, судя по всему, не работает, если значение `GlobalFlag` расположено в разделе `HKEY_LOCAL_MACHINE\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\{TARGET_APPLICATION}`.

## Пример — метод GlobalFlag
В системе присутствуют следующие значения реестра:

| Путь значения | Данные значения | Тип значения |
| - | - | - |
| `HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\excel.exe\GlobalFlag` | `0x200` | `REG_DWORD` |
| `HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit\excel.exe\ReportingMode` | `0x1` | `REG_DWORD` |
| `HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit\excel.exe\MonitorProcess` | `C:\Windows\System32\cmd.exe` | `REG_SZ` |

При завершении Microsoft Excel запускается `cmd.exe`, что видно из приведённого ниже события Sysmon:

```
Process Create:
RuleName: -
UtcTime: 2024-02-15 19:10:39.168
ProcessGuid: {3d0d6187-61af-65ce-5007-000000004c00}
ProcessId: 22256
Image: C:\Windows\System32\cmd.exe
CommandLine: C:\Windows\System32\cmd.exe
CurrentDirectory: C:\Windows\system32\
User: DESKTOP-DR5P34J\user
ParentProcessGuid: {3d0d6187-61af-65ce-4f07-000000004c00}
ParentProcessId: 4364
ParentImage: C:\Windows\System32\WerFault.exe
ParentCommandLine: "C:\Windows\system32\WerFault.exe" -s -t 10540 -i 20812 -e 20812 -c 0
ParentUser: DESKTOP-DR5P34J\user
```

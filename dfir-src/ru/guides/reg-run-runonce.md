# Run/RunOnce Registry Keys
Ключи `Run` и `RunOnce` определяют программы, которые запускаются при событии входа в систему. Эти ключи расположены как в ветви NTUSER.dat, так и в ветви SOFTWARE.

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
> [!NOTE]
> Ключи `Run` и `RunOnce` могут находиться в двух разных местах. Элементы автозапуска отдельных пользователей расположены в их личной ветви реестра NTUSER.dat, а элементы автозапуска, действующие для всех пользователей системы, — в ветви реестра SOFTWARE.

### Ветвь NTUSER.dat
🔋 Работающая система:
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Run`
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\RunOnce`

🔌 Автономная система:
- Файл: `%UserProfile%\NTUSER.dat` (Windows Vista - 10)
- Файл: `C:\Documents and Settings\{USER_NAME}\NTUSER.dat` (Windows XP)
- Ключ: `SOFTWARE\Microsoft\Windows\CurrentVersion\Run`
- Ключ: `SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce`

### Ветвь SOFTWARE
🔋 Работающая система:
- `HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Run`
- `HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce`
- `HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\policies\Explorer\Run`

🔌 Автономная система:
- Файл: `%SystemRoot%\System32\Config\SOFTWARE`
- Ключ: `SOFTWARE\Microsoft\Windows\CurrentVersion\Run`
- Ключ: `SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce`
- Ключ: `SOFTWARE\Microsoft\Windows\CurrentVersion\policies\Explorer\Run`

## Средства разбора артефакта
 - RegistryExplorer (Eric Zimmerman)
 - AutoRuns (Sysinternals)

## Интерпретация артефакта
### Расположение NTUSER.DAT
Следующие ключи содержат полные пути к исполняемым файлам, которые запускаются при **входе в систему** для учётной записи, владеющей данной ветвью `NTUSER.DAT`:

- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Run`
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\RunOnce`

Отключённые элементы автозапуска отображаются в подразделе с именем «AutorunsDisabled».

> [!NOTE]
> В работающей системе ветвь реестра HKEY_CURRENT_USER представляет собой загруженную ветвь NTUSER.dat.

### Расположение SOFTWARE
Следующие ключи содержат полные пути к исполняемым файлам, которые запускаются при **входе в систему** для любого пользователя системы:
- `HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Run`
- `HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce`
- `HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\policies\Explorer\Run`

## Советы по анализу
Свидетельство выполнения процессов, запущенных в результате срабатывания этих ключей реестра, можно получить с помощью события [Microsoft-Windows-Shell-Core/Operational/9707: Command Execution Started](/execution/evtx-9707-shell-core.md).

## Ограничения
Если система загружена в безопасном режиме, эти ключи игнорируются. Запись `RunOnce`, перед именем которой стоит звёздочка, обходит это ограничение.

Запись `RunOnce`, как правило, удаляется до выполнения команды независимо от её кода возврата. Если перед именем записи стоит восклицательный знак, запись `RunOnce` удаляется после выполнения команды и только в том случае, если команда завершилась успешно.

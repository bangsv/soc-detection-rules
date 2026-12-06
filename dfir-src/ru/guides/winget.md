# Windows Package Manager winget Activity

Утилита Windows Package Manager, также известная как winget, доступна в Windows 10/11 и позволяет быстро устанавливать приложения из командной строки. Функционально это приложение Windows (Windows App), поэтому оно устанавливается в `C:\Program Files\WindowsApps`. Данные приложения в разрезе пользователя находятся в `%LOCALAPPDATA%\Packages\Microsoft.DesktopAppInstaller_8wekyb3d8bbwe`.

### Analysis Value
 - [x] Execution - Command Line Options
 - [x] User Activity

## Доступность в операционных системах
 - [x] Windows 11
 - [x] Windows 10

## Расположение артефакта
- `%LOCALAPPDATA%\Packages\Microsoft.DesktopAppInstaller_8wekyb3d8bbwe\LocalState\DiagOutputDir\*`
- `%LOCALAPPDATA%\Packages\Microsoft.DesktopAppInstaller_8wekyb3d8bbwe\LocalState\Microsoft.Winget.Source_8wekyb3d8bbwe\installed.db`

## Интерпретация артефакта
Для анализа активности winget есть два удобных места: файлы журналов winget и пользовательская база данных winget.

### Файлы журналов в DiagOutputDir
Файлы журналов winget находятся в `%LOCALAPPDATA%\Packages\Microsoft.DesktopAppInstaller_8wekyb3d8bbwe\LocalState\DiagOutputDir`. Эти файлы содержат полный журнал ввода-вывода терминала для любой выполненной команды winget. Он включает полную временную метку команды, версию winget, а также саму команду и все переданные ей аргументы.

### Пользовательская база данных installed.db
Пользовательская база данных winget расположена по пути `%LOCALAPPDATA%\Packages\Microsoft.DesktopAppInstaller_8wekyb3d8bbwe\LocalState\Microsoft.Winget.Source_8wekyb3d8bbwe\installed.db`. Это база данных SQLite, содержащая сведения об установленных приложениях. Временная метка Date Modified этого файла SQLite соответствует последнему времени, когда приложение было установлено, обновлено или удалено.

В этой базе данных есть несколько таблиц. Две примечательные из них — таблицы `metadata` и `names`: первая содержит временную метку последней записи в базу данных, вторая — имена всех приложений, установленных через winget.

## Пример
В этом примере пользователь установил Windows Terminal через winget. Команда, с помощью которой выполнялась установка, — `winget install Microsoft.WindowsTerminal`. В результате создаётся следующий журнал в `C:\Users\user\AppData\Local\Packages\Microsoft.DesktopAppInstaller_8wekyb3d8bbwe\LocalState\DiagOutputDir\WinGet-2024-04-22-15-03-59.592.log` (фрагмент):

```
2024-04-22 15:01:19.653 [CORE] WinGet, version [1.7.10861], activity [{A25CE866-E937-45BB-842E-81D0BD72E555}]
2024-04-22 15:01:19.653 [CORE] OS: Windows.Desktop v10.0.19045.4291
2024-04-22 15:01:19.653 [CORE] Command line Args: winget  install Microsoft.WindowsTerminal
2024-04-22 15:01:19.653 [CORE] Package: Microsoft.DesktopAppInstaller v1.22.10861.0
2024-04-22 15:01:19.653 [CORE] IsCOMCall:0; Caller: winget-cli
2024-04-22 15:01:19.658 [CLI ] WinGet invoked with arguments: 'install' 'Microsoft.WindowsTerminal'
```

Соответственно, поскольку это последнее приложение, установленное через winget, временная метка модификации `installed.db` — `2024-04-22-15-03`. В таблице names присутствует запись `Windows Terminal`. Ключ `lastwritetime` в таблице `metadata` содержит значение `1713823286`, которое соответствует `2024-04-22 15:01:26` — времени, когда установка Windows Terminal завершилась.

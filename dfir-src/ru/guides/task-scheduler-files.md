# Task Scheduler Files
Файлы планировщика заданий (Task Scheduler Files) — это XML-файлы, содержащие сведения о запланированных задачах на конечной точке. Эти файлы создаются при планировании новой задачи на конечной точке. Артефакт аналогичен файлам `.job` в Windows XP и заменяет их, но содержит больше сведений.

### Поведенческие индикаторы
 - [x] Поведение — закрепление (TA0003)
 - [x] Поведение — горизонтальное перемещение (TA0008)

### Ценность для анализа
 - [x] Выполнение — параметры командной строки
 - [x] Выполнение — первое выполнение
 - [x] Выполнение — последнее выполнение
 - [x] Выполнение — разрешения / учётная запись
 - [x] Выполнение — свидетельство выполнения
 - [x] Выполнение — время
 - [x] Файл — путь
 - [x] Сетевая активность — идентификация источника

## Доступность в операционных системах
 - [x] Windows 11
 - [x] Windows 10
 - [x] Windows 8
 - [x] Windows 7
 - [x] Windows Vista

## Расположение артефакта
 - `%SystemRoot%\System32\Tasks` — для задач, запланированных 64-битными процессами
 - `%SystemRoot%\SysWOW64\Tasks` — для задач, запланированных 32-битными процессами

## Интерпретация артефакта
| Путь в XML | Интерпретация |
| - | - |
| `Task/Registration Info/Date` | Дата планирования задачи; может отсутствовать. |
| `Task/Registration Info/Author` | Автор задачи |
| `Task/Triggers` | Триггеры запланированной задачи. Возможен запуск по календарному расписанию, при загрузке, при входе в систему и т. п. |
| `Task/Actions` | Действие, выполняемое запланированной задачей |
| `Task/Principals` | Учётные данные, используемые задачей при выполнении |

Если запланированная задача была создана удалённо (это хороший индикатор горизонтального перемещения), поле `Task/Registration Info/Author` может указывать на конечную точку-источник. Если задача создавалась вручную через интерфейс Windows Task Scheduler или с помощью команды `schtasks`, это поле заполняется учётной записью пользователя, выполнившего действие.

> [!NOTE]
> Файл планировщика заданий для конкретной задачи создаётся в момент создания задачи. Поэтому метка времени создания файла должна соответствовать времени создания запланированной задачи. При изменении запланированной задачи метка времени изменения соответствующего файла также обновляется.

## Пример
В приведённом примере показана запланированная задача, созданная Mozilla Firefox. Из этого файла задачи можно заключить:

 - Выполняемая команда — `C:\Program Files\Mozilla Firefox\default-browser-agent.exe do-task "308046B0AF4A39CB"`
 - Команда будет запускаться ежедневно начиная с `2023-12-26`
 - Команда выполняется с привилегиями пользователя `DESKTOP-DR5P34J\user`
 - Метки времени создания и изменения запланированной задачи — `12-26-2023 10:52 AM`, то есть задача создана в это время и с тех пор не обновлялась.

```
<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Author>Mozilla</Author>
    <Description>The Default Browser Agent task checks when the default changes from Firefox to another browser. If the change happens under suspicious circumstances, it will prompt users to change back to Firefox no more than two times. This task is installed automatically by Firefox, and is reinstalled when Firefox updates. To disable this task, update the “default-browser-agent.enabled” preference on the about:config page or the Firefox enterprise policy setting “DisableDefaultBrowserAgent”.</Description>
    <URI>\Mozilla\Firefox Default Browser Agent 308046B0AF4A39CB</URI>
  </RegistrationInfo>
  <Triggers>
    <CalendarTrigger>
      <StartBoundary>2023-12-26T16:51:33Z</StartBoundary>
      <Enabled>true</Enabled>
      <ScheduleByDay>
        <DaysInterval>1</DaysInterval>
      </ScheduleByDay>
    </CalendarTrigger>
  </Triggers>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <IdleSettings>
      <Duration>PT10M</Duration>
      <WaitTimeout>PT1H</WaitTimeout>
      <StopOnIdleEnd>true</StopOnIdleEnd>
      <RestartOnIdle>false</RestartOnIdle>
    </IdleSettings>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <WakeToRun>false</WakeToRun>
    <ExecutionTimeLimit>PT12H5M</ExecutionTimeLimit>
    <Priority>7</Priority>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>C:\Program Files\Mozilla Firefox\default-browser-agent.exe</Command>
      <Arguments>do-task "308046B0AF4A39CB"</Arguments>
    </Exec>
  </Actions>
  <Principals>
    <Principal id="Author">
      <UserId>DESKTOP-DR5P34J\user</UserId>
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>LeastPrivilege</RunLevel>
    </Principal>
  </Principals>
</Task>
```

Ещё один пример — запланированная задача, созданная вручную через панель управления Windows Task Scheduler. В этом случае поле `Task/Registration Info/Author` заполняется учётной записью пользователя, создавшего запланированную задачу. Поле `Task/Principals/RunLevel` установлено в `HighestAvailable`, что означает запуск команды с повышенными привилегиями.

```
<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Date>2024-04-04T15:56:48.1199881</Date>
    <Author>DESKTOP-DR5P34J\user</Author>
    <URI>\Example Task</URI>
  </RegistrationInfo>
  <Triggers>
    <LogonTrigger>
      <Enabled>true</Enabled>
    </LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <RunLevel>HighestAvailable</RunLevel>
      <UserId>DESKTOP-DR5P34J\user</UserId>
      <LogonType>Password</LogonType>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>true</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>true</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>false</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <IdleSettings>
      <StopOnIdleEnd>true</StopOnIdleEnd>
      <RestartOnIdle>false</RestartOnIdle>
    </IdleSettings>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <WakeToRun>false</WakeToRun>
    <ExecutionTimeLimit>P3D</ExecutionTimeLimit>
    <Priority>7</Priority>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>C:\Temp\example.exe</Command>
    </Exec>
  </Actions>
</Task>
```

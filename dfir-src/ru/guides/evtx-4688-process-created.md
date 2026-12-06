# Security/4688: A new process has been created
Данное событие, записываемое в канал Security, указывает, что в системе был создан процесс.

> [!NOTE]  
> В Windows XP/Windows Server 2003 соответствующий Event ID — `592`.

> [!NOTE]  
>  Эти события требуют настройки политики `Audit Process Creation`, которая по умолчанию не настроена. 

> [!NOTE]  
>  Чтобы события содержали полную командную строку для каждого зарегистрированного процесса, необходимо также настроить дополнительную политику `Include command line in process creation events`. 

### Поведенческие индикаторы
 - [x] Поведение — выполнение (TA0002)

### Ценность для анализа
 - [x] Учётная запись — идентификатор входа
 - [x] Учётная запись — идентификатор безопасности (SID)
 - [x] Выполнение — параметры командной строки (⚠️ Требуется настройка политики аудита)
 - [x] Выполнение — разрешения / учётная запись
 - [x] Выполнение — дерево процессов
 - [x] Выполнение — свидетельство выполнения
 - [x] Выполнение — время

## Доступность в операционных системах
 - [x] Windows 11 (⚠️ Требуется настройка политики аудита)
 - [x] Windows 10 (⚠️ Требуется настройка политики аудита)
 - [x] Windows 8 (⚠️ Требуется настройка политики аудита)
 - [x] Windows 7 (⚠️ Требуется настройка политики аудита)
 - [x] Windows Vista (⚠️ Требуется настройка политики аудита)
 - [x] Windows XP (⚠️ Требуется настройка политики аудита, Event ID `592`)
 - [x] Windows Server 2019 (⚠️ Требуется настройка политики аудита)
 - [x] Windows Server 2016 (⚠️ Требуется настройка политики аудита)
 - [x] Windows Server 2012 R2 (⚠️ Требуется настройка политики аудита)
 - [x] Windows Server 2012 (⚠️ Требуется настройка политики аудита)
 - [x] Windows Server 2008 R2 (⚠️ Требуется настройка политики аудита)
 - [x] Windows Server 2008 (⚠️ Требуется настройка политики аудита)
 - [x] Windows Server 2003 R2 (⚠️ Требуется настройка политики аудита, Event ID `592`)
 - [x] Windows Server 2003 (⚠️ Требуется настройка политики аудита, Event ID `592`)

## Расположение артефакта
- `%SystemRoot%\System32\Winevt\Logs\Security.evtx`

## Интерпретация артефакта

### Учётная запись — идентификатор входа
Поле `EventData/SubjectLogonId` содержит [идентификатор входа (Logon ID)](/README.md/#account---logon-id), который можно использовать для сопоставления этой активности с сеансом входа, зарегистрированным событиями с идентификаторами, например:

 - [4624: An account was successfully logged on](/account/evtx-4624-successful-logon.md)
 - `4647: User initiated logoff `
 - `4634: An account was logged off `

### Выполнение — свидетельство выполнения
Наличие события `4688` указывает, что приложение, указанное в поле `EventData\NewProcessName`, было выполнено.

### Выполнение — время
Метка времени события указывает время, в которое был выполнен процесс, указанный в поле `EventData\NewProcessName`.

### Выполнение — разрешения / учётная запись
Следующие поля можно использовать для определения учётной записи, запустившей процесс:

| XML Path                  | Интерпретация                                                            |
| ------------------------- | ------------------------------------------------------------------------- |
| EventData/SubjectUserSid | [Security ID](/README.md/#account---security-identifier-sid) учётной записи, выполнившей процесс |
| EventData/SubjectUserName | Имя пользователя учётной записи, выполнившей процесс |
| EventData/SubjectDomainName | Имя домена учётной записи, выполнившей процесс |

Поле `EventData\TokenElevationType` относится к UAC. Это поле позволяет сделать следующие интерпретации:

 - `%%1936` указывает, что UAC в системе отключён либо процесс запущен локальной учётной записью администратора.
 - `%%1937` указывает, что пользователь вручную запустил процесс от имени администратора либо программа запросила административные привилегии при выполнении.
 - `%%1938` указывает, что процесс выполнялся без административных привилегий.

> [!NOTE]  
>  В случае если для выполнения приложения привилегии повышались с помощью UAC, эти сведения будут сохранены в полях `Target`. 

### Выполнение — параметры командной строки
Если отслеживание процессов включено (по умолчанию отключено), полная командная строка будет доступна в поле `Process Command Line`.

Чтобы эти сведения были доступны, необходимо включить политику системы в разделе `Computer Configuration/Administrative Templates/System/Audit Process Creation/Include command line in process creation events`.

### Выполнение — дерево процессов
Поля `New Process ID` и `Creator Process ID` можно использовать для построения временной шкалы процессов.

## Примеры
В следующем примере пользователь запустил `notepad.exe` через Explorer.

```
- <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
- <System>
  <Provider Name="Microsoft-Windows-Security-Auditing" Guid="{54849625-5478-4994-a5ba-3e3b0328c30d}" /> 
  <EventID>4688</EventID> 
  <Version>2</Version> 
  <Level>0</Level> 
  <Task>13312</Task> 
  <Opcode>0</Opcode> 
  <Keywords>0x8020000000000000</Keywords> 
  <TimeCreated SystemTime="2023-06-25T19:46:45.3571632Z" /> 
  <EventRecordID>16044222</EventRecordID> 
  <Correlation /> 
  <Execution ProcessID="4" ThreadID="7776" /> 
  <Channel>Security</Channel> 
  <Computer>HLPC01</Computer> 
  <Security /> 
  </System>
- <EventData>
  <Data Name="SubjectUserSid">S-1-5-21-3471133136-2963561160-3931775028-1001</Data> 
  <Data Name="SubjectUserName">john.doe</Data> 
  <Data Name="SubjectDomainName">HLPC01</Data> 
  <Data Name="SubjectLogonId">0xd91ae</Data> 
  <Data Name="NewProcessId">0x5194</Data> 
  <Data Name="NewProcessName">C:\Windows\System32\notepad.exe</Data> 
  <Data Name="TokenElevationType">%%1938</Data> 
  <Data Name="ProcessId">0x25d0</Data> 
  <Data Name="CommandLine">"C:\Windows\system32\notepad.exe"</Data> 
  <Data Name="TargetUserSid">S-1-0-0</Data> 
  <Data Name="TargetUserName">-</Data> 
  <Data Name="TargetDomainName">-</Data> 
  <Data Name="TargetLogonId">0x0</Data> 
  <Data Name="ParentProcessName">C:\Windows\explorer.exe</Data> 
  <Data Name="MandatoryLabel">S-1-16-8192</Data> 
  </EventData>
  </Event>
```
<sup><sub>Этот пример получен на Windows 10, версия 10.0.19044, сборка 19044</sub></sup>

В следующем примере пользователь запустил `regedit.exe` из командной строки. Обратите внимание, что `TokenElevationType` имеет значение `%%1937`, что указывает на вероятный запрос учётных данных или разрешений администратора. Это также приводит к тому, что сведения о пользователе сохраняются в полях `Target`, а не в полях `Subject`, как в предыдущем примере.
```
- <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
- <System>
  <Provider Name="Microsoft-Windows-Security-Auditing" Guid="{54849625-5478-4994-a5ba-3e3b0328c30d}" /> 
  <EventID>4688</EventID> 
  <Version>2</Version> 
  <Level>0</Level> 
  <Task>13312</Task> 
  <Opcode>0</Opcode> 
  <Keywords>0x8020000000000000</Keywords> 
  <TimeCreated SystemTime="2023-06-25T19:48:53.8848049Z" /> 
  <EventRecordID>16044760</EventRecordID> 
  <Correlation /> 
  <Execution ProcessID="4" ThreadID="9852" /> 
  <Channel>Security</Channel> 
  <Computer>HLPC01</Computer> 
  <Security /> 
  </System>
- <EventData>
  <Data Name="SubjectUserSid">S-1-5-18</Data> 
  <Data Name="SubjectUserName">HLPC01$</Data> 
  <Data Name="SubjectDomainName">WORKGROUP</Data> 
  <Data Name="SubjectLogonId">0x3e7</Data> 
  <Data Name="NewProcessId">0x4c7c</Data> 
  <Data Name="NewProcessName">C:\Windows\regedit.exe</Data> 
  <Data Name="TokenElevationType">%%1937</Data> 
  <Data Name="ProcessId">0x4e24</Data> 
  <Data Name="CommandLine">"C:\Windows\regedit.exe"</Data> 
  <Data Name="TargetUserSid">S-1-5-21-3471133136-2963561160-3931775028-1001</Data> 
  <Data Name="TargetUserName">john.doe</Data> 
  <Data Name="TargetDomainName">HLPC01</Data> 
  <Data Name="TargetLogonId">0xd9173</Data> 
  <Data Name="ParentProcessName">C:\Windows\System32\cmd.exe</Data> 
  <Data Name="MandatoryLabel">S-1-16-12288</Data> 
  </EventData>
  </Event>
```
<sup><sub>Этот пример получен на Windows 10, версия 10.0.19044, сборка 19044</sub></sup>

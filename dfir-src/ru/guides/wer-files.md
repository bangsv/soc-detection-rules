# Windows Error Reporting Files (.WER)
Windows Error Reporting — компонент Windows, позволяющий пользователям отправлять отчёты о сбоях в Microsoft. Файлы Windows Error Reporting содержат сведения о сбое и полезны при криминалистическом анализе для получения свидетельств выполнения.

### Поведенческие индикаторы
 - [x] Поведение — выполнение (TA0002)

### Ценность для анализа
 - [x] Выполнение — свидетельство выполнения
 - [x] Файл — путь

## Доступность в операционных системах
 - [x] Windows 11
 - [x] Windows 10
 - [x] Windows 8
 - [x] Windows 7
 - [x] Windows Server 2019
 - [x] Windows Server 2016
 - [x] Windows Server 2012 R2
 - [x] Windows Server 2012
 - [x] Windows Server 2008 R2
 - [x] Windows Server 2008

## Расположение артефакта
 - `%ProgramData%\Microsoft\Windows\WER\ReportArchive`
 - `%ProgramData%\Microsoft\Windows\WER\ReportQueue`
 - `%UserProfile%\AppData\Local\Microsoft\Windows\WER\ReportArchive`
 - `%UserProfile%\AppData\Local\Microsoft\Windows\WER\ReportQueue`

## Интерпретация артефакта
В перечисленных каталогах могут находиться папки, содержащие файлы .WER.

Они создаются в одном из следующих случаев:

 - Сбой приложения пользовательского режима (AppCrash_ ...)
 - Зависание приложения пользовательского режима (AppHang_ ...)
 - Сбой ядра (Kernel_ ...)

Для получения свидетельств выполнения наибольший интерес представляют папки AppCrash и AppHang. Имена папок содержат имя приложения, например `AppHang_Bginfo64.exe_cf919d50e71d613a2bddb1a116ff8eebb4e5c_140e09f3_c2b585e7-ac5d-4cf9-bd79-7b6d4fe6075c`.

Каждая папка соответствует одному случаю сбоя или зависания приложения и может содержать, помимо файла .WER, различные другие файлы, например минидампы. Файлы .WER содержат сведения об отчётах о сбоях и близко повторяют информацию, представленную на странице панели управления «История надёжности» (Reliability History) Windows.

Файл .WER содержит множество сведений, например:

 - Полный путь к приложению, которое завершилось сбоем или зависло
 - Модули, загруженные приложением
 - Метаданные приложения: версия, имя и т. д.
 - Метаданные операционной системы: версия, архитектура и т. д.

## Пример
Следующий пример показывает результат сбоя приложения `WinSCP.exe` (он сокращён, чтобы включить наиболее интересные сведения из этого артефакта):

Обратите внимание, что `EventTime` — это метка времени Windows Filetime. В этом примере она соответствует `Sat 18 February 2023 05:14:17 UTC`, что совпадает со временем создания данного файла .WER. Отсюда можно подтвердить, что приложение, расположенное по пути `C:\Program Files (x86)\WinSCP\WinSCP.exe`, было выполнено незадолго до того, как оно завершилось сбоем в `2023-02-18T05:14:17.000Z`.

```
Version=1
EventType=APPCRASH
EventTime=133211708571634483
NsAppName=WinSCP.exe
OriginalFilename=winscp.exe
Sig[0].Name=Application Name
Sig[0].Value=WinSCP.exe
Sig[1].Name=Application Version
Sig[1].Value=5.21.5.12858
Sig[2].Name=Application Timestamp
Sig[2].Value=00000000
Sig[3].Name=Fault Module Name
Sig[3].Value=MSHTML.dll
Sig[4].Name=Fault Module Version
Sig[4].Value=11.0.19041.2604
Sig[5].Name=Fault Module Timestamp
Sig[5].Value=709ac760
Sig[6].Name=Exception Code
Sig[6].Value=c0000005
Sig[7].Name=Exception Offset
Sig[7].Value=0035c570
DynamicSig[1].Name=OS Version
DynamicSig[1].Value=10.0.19044.2.0.0.256.48
UI[2]=C:\Program Files (x86)\WinSCP\WinSCP.exe
LoadedModule[0]=C:\Program Files (x86)\WinSCP\WinSCP.exe
LoadedModule[1]=C:\Windows\SYSTEM32\ntdll.dll
LoadedModule[2]=C:\Windows\System32\KERNEL32.DLL
LoadedModule[3]=C:\Windows\System32\KERNELBASE.dll
LoadedModule[4]=C:\Windows\System32\WS2_32.DLL
LoadedModule[5]=C:\Windows\System32\RPCRT4.dll
LoadedModule[6]=C:\Windows\System32\CRYPT32.DLL
LoadedModule[7]=C:\Windows\System32\ucrtbase.dll
LoadedModule[8]=C:\Windows\System32\SHLWAPI.DLL
OsInfo[29].Key=osver
OsInfo[29].Value=10.0.19041.2604.amd64fre.vb_release.191206-1406
OsInfo[31].Key=edition
OsInfo[31].Value=Professional
FriendlyEventName=Stopped working
ConsentKey=APPCRASH
AppName=WinSCP: SFTP, FTP, WebDAV, S3 and SCP client
AppPath=C:\Program Files (x86)\WinSCP\WinSCP.exe
ApplicationIdentity=45B3D2BB4FABCE88A748DFBEF7254C79
```
<sup><sub>Этот пример получен в Windows 10, версия 10.0.19044, сборка 19044</sub></sup>

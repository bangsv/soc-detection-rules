# Microsoft Office TrustRecords Registry Keys
Для документов, предназначенных для редактирования в Microsoft Office Word или Excel, в случае если документ помечен как полученный из небезопасного источника, например из Интернета (посредством NTFS [Zone.Identifier](file-activity/zone-identifier.md)), пользователю выводится запрос на включение редактирования и, возможно, включение макросов для документа. Это может быть ценным индикатором в ситуациях, когда вредоносное ПО было доставлено через вредоносные макросы Office.

### Ценность для анализа
 - [x] Файл — путь

## Доступность в операционных системах
 - [x] Windows 11
 - [x] Windows 10
 - [x] Windows 8
 - [x] Windows 7
 - [x] Windows Vista

## Расположение артефакта
🔋 Работающая система:

 - `HKEY_CURRENT_USER\Software\Microsoft\Office\{OFFICE_VERSION}\Word\Security\Trusted Documents\TrustRecords` для Microsoft Office Word
 - `HKEY_CURRENT_USER\Software\Microsoft\Office\{OFFICE_VERSION}\Excel\Security\Trusted Documents\TrustRecords` для Microsoft Office Excel
  - `HKEY_CURRENT_USER\Software\Microsoft\Office\{OFFICE_VERSION}\PowerPoint\Security\Trusted Documents\TrustRecords` для Microsoft Office PowerPoint

🔌 Отключённая система:
 - Файл: `%UserProfile%\NTUSER.DAT`
 - `Software\Microsoft\Office\{OFFICE_VERSION}\Word\Security\Trusted Documents\TrustRecords` для Microsoft Office Word
 - `Software\Microsoft\Office\{OFFICE_VERSION}\Excel\Security\Trusted Documents\TrustRecords` для Microsoft Office Excel
  - `Software\Microsoft\Office\{OFFICE_VERSION}\PowerPoint\Security\Trusted Documents\TrustRecords` для Microsoft Office PowerPoint

> [!NOTE]
> В работающей системе куст реестра HKEY_CURRENT_USER представляет собой загруженный куст NTUSER.dat текущего активного пользователя.

## Средства разбора артефакта
 - RegistryExplorer (Eric Zimmerman)

## Интерпретация артефакта
Ключи реестра `Trusted Documents\TrustRecords` создаются, когда пользователь впервые выбирает включение редактирования для конкретного приложения Microsoft Office. Внутри ключа реестра `TrustRecords` находятся значения `REG_BINARY`, соответствующие каждому документу, для которого пользователь выбрал включение редактирования или макросов. Имя такого значения — это путь к рассматриваемому файлу, а данные содержат некоторые сведения о том, какие действия были выполнены.

Последние 4 байта данных каждого значения могут указывать на следующее:

| Последние 4 байта | Интерпретация |
| ------------ | -------------- |
| `01 00 00 00` | Пользователь включил редактирование для этого файла |
| `FF FF FF 7F` | Пользователь включил макросы для этого файла |

По существу, этот артефакт служит свидетельством того, что определённый пользователь открывал конкретный файл Microsoft Office, и может также указывать на то, что он включил редактирование или макросодержимое. Записи реестра для этих документов сохраняются даже в случае, если файл был удалён из файловой системы.

## Пример
В этом примере файл, содержащий макросодержимое, был загружен из Интернета. При открытии файла пользователю сначала был выведен запрос на включение редактирования. После нажатия на него был создан новый ключ реестра:

```
Path: HKEY_CURRENT_USER\SOFTWARE\Microsoft\Office\16.0\Word\Security\Trusted Documents\TrustRecords\
Key Name: %USERPROFILE%/Downloads/Word-Macro.docm
Key Value: 5A AC 70 BD C9 95 DA 01 00 28 A1 53 C5 FF FF FF A9 DE B3 01 01 00 00 00
```

Впоследствии запрос предложил пользователю включить содержимое (включить макросы), и после того как пользователь нажал на разрешение, ключ реестра был обновлён следующим образом (обратите внимание на изменение последних 4 байт значения):

```
Path: HKEY_CURRENT_USER\SOFTWARE\Microsoft\Office\16.0\Word\Security\Trusted Documents\TrustRecords\
Key Name: %USERPROFILE%/Downloads/Word-Macro.docm
Key Value: 5A AC 70 BD C9 95 DA 01 00 28 A1 53 C5 FF FF FF AB DE B3 01 FF FF FF 7F
```

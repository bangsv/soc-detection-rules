# Windows Defender Detection History Files
Файлы Windows Defender Detection History — криминалистические артефакты, создаваемые Microsoft Defender Antivirus при обнаружении потенциально вредоносных или нежелательных ресурсов. Эти артефакты ведутся в составе журнала защиты (Protection History) Windows Defender.

Согласно задокументированным испытаниям, файлы Detection History создаются в системах с включённой функцией Windows Defender «Защита в режиме реального времени» и облачной защитой, когда Defender обнаруживает угрозу. Важно, что для создания файла Detection History не требуется, чтобы обнаруженный исполняемый файл был выполнен.

### Поведенческие индикаторы
 - [x] Поведение — выполнение (TA0002)

### Ценность для анализа
 - [x] Выполнение — свидетельство выполнения
 - [x] Файл — путь
 - [x] Файл — хеш

## Доступность в операционных системах
 - Windows Defender

## Расположение артефакта
 - `%ProgramData%\Microsoft\Windows Defender\Scans\History\Service\DetectionHistory\[0-9]*\`

## Средства разбора артефакта
 - KAPE (извлечение и разбор)
 - [defender-detectionhistory-parser](https://github.com/jklepsercyber/defender-detectionhistory-parser)

## Интерпретация артефакта
Файлы Detection History содержат сведения об угрозах, обнаруженных Microsoft Defender Antivirus, и о ресурсах, связанных с этими обнаружениями. Наличие файла Detection History указывает на то, что Windows Defender зафиксировал обнаружение. Однако сам по себе он не устанавливает, что обнаруженный исполняемый файл был выполнен, успешно помещён в карантин или удалён.

В зависимости от типа обнаружения артефакт может содержать следующие сведения:

- Имя и классификация угрозы (например, Trojan, RAT, PUA).
- Статус угрозы, указывающий, был ли ресурс обнаружен, очищен, помещён в карантин, удалён, разрешён или заблокирован.
- Путь к ресурсу, включая пути к исполняемым файлам и расположения в реестре Windows.
- Хеши файлов, включая SHA-256, SHA-1 и MD5, когда они доступны.
- Размер файла.
- Метка времени обнаружения (ThreatTrackingStartTime), хранимая как значение Windows FILETIME в UTC.
- Связанная учётная запись пользователя.
- Порождающий процесс, определяющий родительский процесс, связанный с обнаружением.

> [!NOTE]
>  Поля пользователя и порождающего процесса не следует трактовать как однозначное доказательство того, кто создал файл или какой процесс изначально привнёс его в систему.

Файлы Detection History могут также содержать сведения о ресурсах реестра Windows. В зависимости от типа угрозы они могут включать ветви реестра, значения реестра, записи автозапуска, службы, запланированные задачи и другие ресурсы, связанные с закреплением в системе.

## Интерпретация ThreatStatusID
Поле ThreatStatusID определяет зафиксированный статус обнаружения.

| Значение | Статус 3 |
| -------- | -------- |
| 0     | Unknown     |
| 1     | Detected     |
| 2     | Cleaned     |
| 3     | Quarantined     |
| 4     | Removed     |
| 5     | Allowed     |
| 6     | Blocked     |

Эти значения основаны на задокументированном [формате файла Detection History](https://learn.microsoft.com/en-us/previous-versions/windows/desktop/defender/msft-mpthreatdetection) и должны проверяться на соответствие используемой версии Windows Defender.

Возможные корреляции с журналом событий включают:

- Event ID 1116: обнаружено вредоносное или потенциально нежелательное программное обеспечение.
- Event ID 1117: приняты меры в отношении вредоносного или потенциально нежелательного программного обеспечения.


## Пример
В следующем примере был загружен тестовый файл EICAR — eicar.com. Эта активность вызвала оповещение Windows Defender и привела к созданию файла Detection History, расположенного по пути:

```
C:\ProgramData\Microsoft\Windows Defender\Scans\History\Service\DetectionHistory\19\BA74399A-42A4-4774-95A0-B0758DE6C5A3
```

Время создания артефакта соответствует моменту, когда Windows Defender обнаружил файл, — приблизительно 2024-04-18 16:24 UTC.

Разбор файла Detection History средством defender-detectionhistory-parser даёт следующий результат:

```{
    "GUID": "ba74399a-42a4-4774-95a0-b0758de6c5a3",
    "Magic.Version": "1.2",
    "Virus": "DOS/EICAR_Test_File",
    "ThreatStatusID": 1,
    "file": "C:\\Users\\user\\Downloads\\eicar.com",
    "ThreatTrackingSha256": "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f",
    "ThreatTrackingSigSeq": "0x00000555dc2dddb0",
    "ThreatTrackingId": "B9BB9827-A9BD-4DBB-94CD-73F628E18D97",
    "ThreatTrackingStartTime": "04-18-2024 16:24:49",
    "ThreatTrackingThreatName": "Virus:DOS/EICAR_Test_File",
    "ThreatTrackingSha1": "3395856ce81f2b7382dee72602f798b642f14140",
    "ThreatTrackingSigSha": "72aaf9bab94826d9c67ec38c90de7db8246fb157",
    "ThreatTrackingSize": 68,
    "ThreatTrackingMD5": "44d88612fea8a8f36de82e1278abb02f",
    "ThreatTrackingScanFlags": "",
    "ThreatTrackingIsEsuSig": "",
    "ThreatTrackingThreatId": 2147519003,
    "ThreatTrackingScanSource": "",
    "ThreatTrackingScanType": "",
    "User": "DESKTOP-DR5P34J\\user",
    "SpawningProcessName": "Unknown"
}
```

В этом примере ThreatStatusID: 1 указывает, что угроза была обнаружена. Это не устанавливает, что файл был помещён в карантин или удалён.

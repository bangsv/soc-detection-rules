# NetworkCards Registry Key

Ключ реестра `NetworkCards` содержит имя и GUID интерфейса подключённых к системе сетевых адаптеров.

### Ценность для анализа
 - [x] Конечная точка — перечисление

## Доступность в операционных системах
 - [x] Windows 11
 - [x] Windows 10
 - [x] Windows 8
 - [x] Windows 7
 - [x] Windows Vista
 - [x] Windows XP
 - [x] Windows Server 2019
 - [x] Windows Server 2016
 - [x] Windows Server 2012 R2
 - [x] Windows Server 2012
 - [x] Windows Server 2008 R2
 - [x] Windows Server 2008
 - [x] Windows Server 2003 R2
 - [x] Windows Server 2003

## Расположение артефакта
🔋 Работающая система:
- `HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkCards\*`

🔌 Автономная система:
- Файл: `%SystemRoot%\System32\config\SOFTWARE`
- Ключ: `SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkCards\*`


## Средства разбора артефакта
 - RegistryExplorer (Eric Zimmerman)

## Интерпретация артефакта
Для каждого сетевого адаптера существует собственный подраздел со следующими значениями:

 - `Description`: имя сетевого адаптера
 - `ServiceName`: GUID сетевого адаптера

## Примеры

```
Description     REG_SZ      Microsoft Hyper-V Network Adapter
ServiceName     REG_SZ      {4C7FB48D-33EB-4277-A3FB-37D5EF39C990}
```

<sup><sub>Пример получен на Windows Server 2019 Standard, версия 10.0.17763, сборка 17763</sub></sup>


```
Description     REG_SZ      Realtek USB GbE Family Controller
ServiceName     REG_SZ      {737FB1FE-88FF-4F5E-943A-A46C057E68B9}
```

<sup><sub>Пример получен на Windows 10, версия 10.0.19044, сборка 19044</sub></sup>

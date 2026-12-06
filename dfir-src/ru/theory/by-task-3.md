# Артефакты по задачам — часть 3

## Активность пользователя

> Эти разнородные артефакты могут дать аналитику информацию об отдельных действиях, которые пользователь совершал в системе.
 - [WordWheelQuery](/user-activity/wordwheelquery.md)
 - [winget Activity](/user-activity/winget.md)

<p align="right">(<a href="#readme-top">back to top</a>)</p>

## Активность групповой политики

> Эти разнородные артефакты могут дать аналитику информацию об активности объектов групповой политики (GPO) в домене Active Directory.
 - [Microsoft-Windows-GroupPolicy/Operational/4005: Начало ручной обработки политики для пользователя](/group-policy/evtx-4005-user-manual-gpo-processing-start.md)
 - [Microsoft-Windows-GroupPolicy/Operational/4001: Начало обработки политики при входе пользователя](/group-policy/evtx-4001-user-logon-gpo-processing-start.md)
 - [System/1503: Параметры групповой политики для пользователя обработаны успешно](/group-policy/evtx-1503-user-gpo-success.md)
 - [Microsoft-Windows-GroupPolicy/Operational/4004: Начало обработки политики для компьютера вручную](/group-policy/evtx-4004-computer-manual-gpo-processing-start.md)
 - [Microsoft-Windows-GroupPolicy/Operational/4000: Начало обработки политики при загрузке компьютера](/group-policy/evtx-4000-computer-boot-gpo-processing-start.md)
 - [System/1502: Параметры групповой политики для компьютера обработаны успешно](/group-policy/evtx-1502-computer-gpo-success.md)
 - [Microsoft-Windows-GroupPolicy/Operational/5312: Список применимых объектов групповой политики](/group-policy/evtx-5312-list-of-gpo.md)

<p align="right">(<a href="#readme-top">back to top</a>)</p>

## Артефакты перечисления

> Эти артефакты аналитик может использовать для перечисления информации с конечной точки, которая может оказаться полезной в ходе расследования. Хотя некоторые из этих артефактов не обязательно рассматриваются на предмет признаков активности, их можно проанализировать для получения сведений, важных для расследования.

| Артефакт | Информация |
| - | - |
| [Select](enumeration/select.md) | <ul><li>CurrentControlSet</li></ul> |
| [CurrentVersion](enumeration/current-version.md) | <ul><li>Версия ОС</li><li>Время установки</li></ul> |
| [TimeZoneInformation](enumeration/time-zone-information.md) | <ul><li>Часовой пояс системы</li></ul> |
| [ComputerName](enumeration/computer-name.md) | <ul><li>Имя системы</li></ul> |
| [Interfaces](enumeration/interfaces.md) | <ul><li>Конфигурация IP</li></ul> |
| [Network Cards](enumeration/network-cards.md) | <ul><li>Перечисление сетевых адаптеров</li></ul> |
| [Group Membership Registry Key](account/group-membership-key.md) | <ul><li>Перечисление членства в группах локальных учётных записей</li></ul> |

<p align="right">(<a href="#readme-top">back to top</a>)</p>

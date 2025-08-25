# Octo Fingerprint Auditor

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
![Python](https://img.shields.io/badge/python-3.8+-blue.svg)

Скрипт для автоматизированного аудита фингерпринтов профилей [Octo Browser](https.octobrowser.net/) через локальный и облачный API. Позволяет массово проверять профили на предмет утечек и несоответствий, выставляя итоговый рейтинг "здоровья".

## Ключевые возможности

Скрипт проводит серию проверок для каждого профиля, эмулируя визит на популярные сайты-сканеры фингерпринтов:

*   **IP-адрес**: Проверка на `browserleaks.com/ip`.
*   **WebRTC Leak**: Проверка на утечку локальных и публичных IP-адресов через `browserleaks.com/webrtc` и локальный JS-тест.
*   **User-Agent vs Client Hints**: Анализ на предмет расхождений между строкой User-Agent и данными из `navigator.userAgentData`.
*   **CreepJS**: Проверка на наличие "Lies", "Errors" и других аномалий.
*   **PixelScan**: Анализ на "Red flags".
*   **Локальные тесты**: Проверка хэша Canvas, данных WebGL и устойчивости `Function.prototype.toString`.

## Установка

1.  **Клонируйте репозиторий:**
    ```bash
    git clone https://github.com/ВАШ_НИКНЕЙМ/octo-fingerprint-audit.git
    cd octo-fingerprint-audit
    ```

2.  **Создайте и активируйте виртуальное окружение (рекомендуется):**
    *   **Windows:**
        ```bash
        python -m venv venv
        .\venv\Scripts\activate
        ```
    *   **macOS / Linux:**
        ```bash
        python3 -m venv venv
        source venv/bin/activate
        ```

3.  **Установите зависимости:**
    ```bash
    pip install -r requirements.txt
    ```

## Настройка

1.  **Скопируйте файл с примером переменных окружения:**
    ```bash
    copy .env.example .env
    ```
    (для macOS/Linux используйте `cp .env.example .env`)

2.  **Отредактируйте файл `.env`**:
    Откройте файл `.env` в текстовом редакторе и укажите ваш API-токен Octo Browser.
    ```ini
    OCTO_API_TOKEN="ВАШ_API_ТОКЕН"
    OCTO_LOCAL_PORT="58888"
    ```
    *   `OCTO_API_TOKEN` можно получить в настройках вашего аккаунта Octo Browser.
    *   Убедитесь, что локальный клиент Octo Browser запущен и слушает указанный порт.

## Использование

Для запуска скрипта выполните команду в терминале:

```bash
python audit.py
```

### Аргументы командной строки

Вы можете переопределить настройки из `.env` файла с помощью аргументов:

*   `--headless`: Запустить браузер в фоновом (headless) режиме.
    ```bash
    python audit.py --headless
    ```
*   `--tag-filter "some_tag"`: Проверять только профили с указанным тегом.
    ```bash
    python audit.py --tag-filter "Ready"
    ```
*   `--retries N`: Установить количество повторных попыток для загрузки страниц (по умолчанию 2).
*   `--wait-ps MS`: Установить время ожидания (в мс) для PixelScan (по умолчанию 12000).

## Результаты

После завершения работы скрипт создаст три файла:

*   `octo_check_results.csv`: Детальные результаты в формате CSV.
*   `octo_check_results.json`: Детальные результаты в формате JSON.
*   `octo_check_report.md`: Сводный отчет в формате Markdown с рейтингом профилей.

### Система рейтинга (Score)

Каждому профилю присваивается итоговый балл от 0 до 100. Балл рассчитывается вычитанием штрафов из 100. Основные штрафы:

*   **-30**: Утечка локального IP через WebRTC.
*   **-20**: Несоответствие IP-адресов (HTTP vs WebRTC vs Browserleaks).
*   **-20**: Расхождение между User-Agent и Client Hints.
*   **-5 / флаг**: За каждый "Red flag" на PixelScan (до -25).
*   **-3 / аномалия**: За каждую аномалию на CreepJS (до -30).
*   **И другие...** (детали см. в `penalties_breakdown` в JSON/CSV отчете).

## Лицензия

Этот проект распространяется под лицензией MIT. См. файл `LICENSE` для получения дополнительной информации.

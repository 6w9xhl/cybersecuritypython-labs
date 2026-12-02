# Лабораторна робота 5. Прикладні бібліотеки Python для аналізу даних та парсингу

**Варіант 1.** Каталог товарів: одиниця спостереження — товар.
x — маса, г; y — ціна, грн; відбір: `y >= 1000` (поріг T = 1000).

## Встановлення

З кореня репозиторію, у віртуальному середовищі з Python 3.12+:

```
pip install -r requirements.txt
```

Нові залежності цієї роботи: `beautifulsoup4`, `numpy>=2,<3`,
`pandas>=2.2.2,<4`, `scipy>=1.13,<2`.

## Запуск

```
python -m labs.lab05.main --input-dir labs/lab05/data/variant_01 --output-dir labs/lab05/results/run_02
```

Каталог результатів має бути новим або порожнім, інакше програма завершується
з повідомленням і нічого не перезаписує. Для наступного запуску вкажіть інший
каталог (наприклад, `run_03`).

## Вихідні файли

| Файл | Зміст |
|------|-------|
| `clean.csv` | чисті записи: `source_file, card_index, record_id, observed_at, group, x, y` |
| `rejected.csv` | відхилені рядки з первинними полями та колонкою `reason` |
| `group_summary.csv` | `group, rows, known_y, missing_y, mean_y, median_y, above_count` |
| `summary.json` | варіант, поріг, показники якості, середнє та std (ddof=0), кореляції |

## Структура

- `parsing.py` — `parse_page(html, source_file)`: HTML → первинні записи;
- `analysis.py` — очищення, зведення за групами, NumPy-показники, кореляція Пірсона;
- `main.py` — аргументи командного рядка, читання файлів, запис результатів;
- `tests/test_pipeline.py` — автоматичні перевірки.

## Перевірки

```
python -m pytest labs/lab05/tests -q
ruff check labs/lab05
ruff format --check labs/lab05
```

Дані синтетичні; поріг — параметр вправи, а не реальний норматив.

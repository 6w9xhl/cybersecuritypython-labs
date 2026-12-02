"""
це головний файл програми, через який запускається вся лабораторна робота.
тут відбувається читання HTML-файлів, виклик функцій очищення та аналізу
даних, обробка помилок і збереження результатів.

також тут є перевірка папки для результатів, щоб не перезаписати
попередні файли. після успішного запуску створюються 4 файли:
clean.csv, rejected.csv, group_summary.csv та summary.json.

у цьому файлі виконано завдання 5  та організовано
виконання всіх інших завдань.
"""

import argparse
import json
import sys
from pathlib import Path

import pandas as pd

# функції для очищення та аналізу даних
from labs.lab05.analysis import (
    CalculationError,
    analyze,
    build_summary,
    clean_data,
)

# функція для парсингу HTML
from labs.lab05.parsing import RAW_COLUMNS, PageStructureError, parse_page

from shared.student import VARIANT_NUMBER

# назви вхідних файлів
PAGE_FILES = ("page_1.html", "page_2.html")

# назви файлів із результатами
OUTPUT_FILES = ("clean.csv", "rejected.csv", "group_summary.csv", "summary.json")

# налаштування мого варіанта
# x є масою товару в грамах, y є ціною в гривнях
# поріг ціни становить 1000 грн
VARIANT_SETTINGS = {
    1: {"threshold": 1000},
}


class RunError(Exception):
    """власний виняток для помилок під час роботи програми"""


def build_parser():
    """налаштування запуску програми через термінал"""

    parser = argparse.ArgumentParser(
        description="Лабораторна робота 5: аналіз даних із HTML-сторінок."
    )

    # шлях до папки з HTML-файлами
    parser.add_argument("--input-dir", required=True, type=Path)

    # шлях до папки, у якій будуть результати
    parser.add_argument("--output-dir", required=True, type=Path)

    return parser


def read_pages(input_dir):
    """читання двох HTML-файлів"""

    # список для записів з обох сторінок
    records = []

    # спочатку читається page_1.html, а потім page_2.html
    for name in PAGE_FILES:
        path = input_dir / name

        try:
            # читання файла у кодуванні UTF-8
            html = path.read_text(encoding="utf-8")

        # помилка, якщо файл не знайдено
        except FileNotFoundError:
            raise RunError(f"Не знайдено файл: {path}") from None

        # помилка, якщо файл має неправильне кодування
        except UnicodeDecodeError:
            raise RunError(f"Файл не є правильним UTF-8: {path}") from None

        # інші помилки під час читання файла
        except OSError as error:
            raise RunError(f"Не вдалося прочитати {path}: {error}") from None

        try:
            # парсинг сторінки та додавання записів до списку
            records.extend(parse_page(html, name))

        # помилка, якщо в HTML немає потрібного контейнера або карток
        except PageStructureError as error:
            raise RunError(f"Неправильна структура сторінки {path}: {error}") from None

    # створення таблиці pandas з отриманих записів
    # у моєму варіанті тут має бути 40 записів
    return pd.DataFrame(records, columns=RAW_COLUMNS)


def check_output_dir(output_dir):
    """перевірка папки для результатів"""

    try:
        # перевірка, чи існує папка
        if output_dir.exists():
            # перевірка, чи вказаний шлях є папкою, а не файлом
            if not output_dir.is_dir():
                raise RunError(f"Шлях результатів не є каталогом: {output_dir}")

            # якщо папка вже містить файли, запуск припиняється
            # це захист попередніх результатів від перезапису
            if any(output_dir.iterdir()):
                raise RunError(
                    f"Каталог результатів не порожній, перезапис не виконується: "
                    f"{output_dir}. Вкажіть новий або порожній каталог."
                )

    # помилка, якщо немає доступу до папки
    except OSError as error:
        raise RunError(
            f"Не вдалося перевірити каталог результатів: {output_dir}: {error}"
        ) from None


def to_csv_frame(frame):
    """підготовка таблиці до збереження у CSV"""

    # копія таблиці, щоб не змінювати оригінал
    frame = frame.copy()

    # перевірка наявності стовпця з датою та його типу
    if "observed_at" in frame.columns and pd.api.types.is_datetime64_any_dtype(
        frame["observed_at"]
    ):
        # зміна формату дати на рік-місяць-день
        frame["observed_at"] = frame["observed_at"].dt.strftime("%Y-%m-%d")

    return frame


def write_outputs(output_dir, cleaned, analysis, summary):
    """збереження чотирьох файлів із результатами"""

    try:
        # створення папки, якщо її ще немає
        output_dir.mkdir(parents=True, exist_ok=True)

        # збереження чистих записів без дублікатів
        # index=False прибирає зайвий стовпець з індексами
        to_csv_frame(cleaned.clean).to_csv(output_dir / "clean.csv", index=False, encoding="utf-8")

        # збереження неправильних записів та причин їх відхилення
        cleaned.rejected.to_csv(output_dir / "rejected.csv", index=False, encoding="utf-8")

        # збереження результатів аналізу кожної групи
        analysis.group_summary.to_csv(
            output_dir / "group_summary.csv", index=False, encoding="utf-8"
        )

        # перетворення результатів у формат JSON
        # ensure_ascii=False для нормального відображення українського тексту
        # indent=2 для зручного вигляду файла
        # allow_nan=False забороняє запис NaN та нескінченності
        text = json.dumps(summary, ensure_ascii=False, indent=2, allow_nan=False)

        # збереження загальної статистики та кореляції
        (output_dir / "summary.json").write_text(text + "\n", encoding="utf-8")

    # обробка помилки, якщо не вдалося зберегти результати
    except (OSError, ValueError) as error:
        raise RunError(
            f"Не вдалося записати результати до {output_dir}: {error}. " "Результат неповний."
        ) from None


def run(input_dir, output_dir):
    """основна послідовність роботи програми"""

    # отримання номера мого варіанта
    variant = VARIANT_NUMBER

    # перевірка наявності налаштувань для варіанта
    if variant not in VARIANT_SETTINGS:
        raise RunError(f"Для варіанта {variant} немає налаштувань у цій роботі")

    # отримання порога ціни, у моєму випадку 1000 грн
    threshold = VARIANT_SETTINGS[variant]["threshold"]

    # перевірка папки для результатів
    check_output_dir(output_dir)

    # читання HTML-файлів та створення первинної таблиці
    raw = read_pages(input_dir)

    # очищення даних та видалення дублікатів
    cleaned = clean_data(raw)

    # помилка, якщо після очищення не залишилося жодного правильного запису
    if cleaned.quality["clean_count"] == 0:
        raise RunError(f"Після очищення не залишилося придатних рядків: {input_dir}")

    try:
        # групування товарів, обчислення середнього,
        # стандартного відхилення та кореляції Пірсона
        analysis = analyze(cleaned.clean, threshold)

    # обробка помилок під час обчислень
    except CalculationError as error:
        raise RunError(f"Помилка обчислення для {input_dir}: {error}") from None

    # підготовка результатів для summary.json
    summary = build_summary(variant, threshold, cleaned.quality, analysis)

    # збереження файлів тільки після завершення всіх обчислень
    write_outputs(output_dir, cleaned, analysis, summary)

    # отримання кількості чистих записів, помилок та дублікатів
    quality = cleaned.quality

    # повідомлення в терміналі після успішного збереження всіх файлів
    print(
        f"Готово: чистих рядків {quality['clean_count']} із "
        f"{quality['raw_count']}, відхилено {quality['rejected_count']}, "
        f"дублікатів {quality['duplicate_count']}. Результати: {output_dir}"
    )


def main(argv=None):
    """запуск програми та виведення помилок"""

    # отримання аргументів із термінала
    args = build_parser().parse_args(argv)

    try:
        # запуск основної функції програми
        run(args.input_dir, args.output_dir)

    # виведення повідомлення про помилку без довгого traceback
    except RunError as error:
        print(f"Помилка: {error}", file=sys.stderr)

        # код 1 означає завершення програми з помилкою
        return 1

    # код 0 означає успішне завершення
    return 0


# запуск програми лише при запуску цього файла, а не при імпорті
if __name__ == "__main__":
    sys.exit(main())

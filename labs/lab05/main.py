"""Запуск лабораторної роботи 5: HTML -> очищення -> зведення -> кореляція."""

import argparse
import json
import sys
from pathlib import Path

import pandas as pd

from labs.lab05.analysis import (
    CalculationError,
    analyze,
    build_summary,
    clean_data,
)
from labs.lab05.parsing import RAW_COLUMNS, PageStructureError, parse_page
from shared.student import VARIANT_NUMBER

PAGE_FILES = ("page_1.html", "page_2.html")
OUTPUT_FILES = ("clean.csv", "rejected.csv", "group_summary.csv", "summary.json")

# Налаштування лише власного варіанта: варіант 1, y - ціна в гривнях.
VARIANT_SETTINGS = {
    1: {"threshold": 1000},
}


class RunError(Exception):
    """Помилка запуску, текст якої можна показати користувачу."""


def build_parser():
    parser = argparse.ArgumentParser(
        description="Лабораторна робота 5: аналіз даних із HTML-сторінок."
    )
    parser.add_argument("--input-dir", required=True, type=Path)
    parser.add_argument("--output-dir", required=True, type=Path)
    return parser


def read_pages(input_dir):
    """Читає page_1.html та page_2.html у визначеному порядку."""
    records = []
    for name in PAGE_FILES:
        path = input_dir / name
        try:
            html = path.read_text(encoding="utf-8")
        except FileNotFoundError:
            raise RunError(f"Не знайдено файл: {path}") from None
        except UnicodeDecodeError:
            raise RunError(f"Файл не є правильним UTF-8: {path}") from None
        except OSError as error:
            raise RunError(f"Не вдалося прочитати {path}: {error}") from None
        try:
            records.extend(parse_page(html, name))
        except PageStructureError as error:
            raise RunError(f"Неправильна структура сторінки: {error}") from None
    return pd.DataFrame(records, columns=RAW_COLUMNS)


def check_output_dir(output_dir):
    """Каталог має бути відсутнім або порожнім."""
    if output_dir.exists():
        if not output_dir.is_dir():
            raise RunError(f"Шлях результатів не є каталогом: {output_dir}")
        if any(output_dir.iterdir()):
            raise RunError(
                f"Каталог результатів не порожній, перезапис не виконується: "
                f"{output_dir}. Вкажіть новий або порожній каталог."
            )


def to_csv_frame(frame):
    """Копія таблиці з датами як YYYY-MM-DD для запису в CSV."""
    frame = frame.copy()
    if "observed_at" in frame.columns and pd.api.types.is_datetime64_any_dtype(
        frame["observed_at"]
    ):
        frame["observed_at"] = frame["observed_at"].dt.strftime("%Y-%m-%d")
    return frame


def write_outputs(output_dir, cleaned, analysis, summary):
    """Записує чотири файли. Повідомлення про успіх тут не виводиться."""
    try:
        output_dir.mkdir(parents=True, exist_ok=True)
        to_csv_frame(cleaned.clean).to_csv(
            output_dir / "clean.csv", index=False, encoding="utf-8"
        )
        cleaned.rejected.to_csv(
            output_dir / "rejected.csv", index=False, encoding="utf-8"
        )
        analysis.group_summary.to_csv(
            output_dir / "group_summary.csv", index=False, encoding="utf-8"
        )
        text = json.dumps(summary, ensure_ascii=False, indent=2, allow_nan=False)
        (output_dir / "summary.json").write_text(text + "\n", encoding="utf-8")
    except (OSError, ValueError) as error:
        raise RunError(
            f"Не вдалося записати результати до {output_dir}: {error}. "
            "Результат неповний."
        ) from None


def run(input_dir, output_dir):
    variant = VARIANT_NUMBER
    if variant not in VARIANT_SETTINGS:
        raise RunError(f"Для варіанта {variant} немає налаштувань у цій роботі")
    threshold = VARIANT_SETTINGS[variant]["threshold"]

    check_output_dir(output_dir)
    raw = read_pages(input_dir)
    cleaned = clean_data(raw)
    if cleaned.quality["clean_count"] == 0:
        raise RunError("Після очищення не залишилося придатних рядків")
    try:
        analysis = analyze(cleaned.clean, threshold)
    except CalculationError as error:
        raise RunError(f"Помилка обчислення: {error}") from None
    summary = build_summary(variant, threshold, cleaned.quality, analysis)

    write_outputs(output_dir, cleaned, analysis, summary)
    quality = cleaned.quality
    print(
        f"Готово: чистих рядків {quality['clean_count']} із "
        f"{quality['raw_count']}, відхилено {quality['rejected_count']}, "
        f"дублікатів {quality['duplicate_count']}. Результати: {output_dir}"
    )


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        run(args.input_dir, args.output_dir)
    except RunError as error:
        print(f"Помилка: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

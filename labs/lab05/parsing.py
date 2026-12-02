"""
цей файл відповідає за отримання даних із двох HTML-сторінок.
для пошуку карток товарів використовується бібліотека Beautiful Soup.

тут є пошук потрібного контейнера, отримання полів кожного товару,
перевірка структури HTML та формування списку записів.
маса та ціна на цьому етапі залишаються текстом, оскільки
їх перевірка та перетворення на числа відбуваються в analysis.py.

у цьому файлі виконано завдання 1 методички.
"""

from bs4 import BeautifulSoup

# селектор для пошуку карток товарів тільки всередині контейнера measurements
# сторонні елементи за межами контейнера не потрапляють до записів
CARD_SELECTOR = "main#measurements article.measurement"

# назви стовпців первинної таблиці
RAW_COLUMNS = [
    "source_file",  # назва HTML-файла
    "card_index",  # порядковий номер картки
    "record_id",  # ідентифікатор товару
    "observed_at",  # дата спостереження
    "group",  # група товару
    "x",  # маса товару в грамах
    "y",  # ціна товару в гривнях
]


class PageStructureError(ValueError):
    """власний виняток для неправильної структури HTML-сторінки"""


def _field_text(card, selector):
    """отримання тексту потрібного елемента картки"""

    # пошук першого елемента за вказаним селектором
    element = card.select_one(selector)

    # якщо елемента немає, повертається порожній рядок
    if element is None:
        return ""

    # отримання тексту без зайвих пробілів по краях
    return element.get_text(" ", strip=True)


def parse_page(html, source_file):
    """розбір HTML-сторінки та формування списку первинних записів"""

    # розбір HTML за допомогою Beautiful Soup та вбудованого html.parser
    soup = BeautifulSoup(html, "html.parser")

    # перевірка наявності основного контейнера measurements
    if soup.select_one("main#measurements") is None:
        raise PageStructureError(f"{source_file}: не знайдено контейнер main#measurements")

    # пошук усіх карток товарів усередині потрібного контейнера
    cards = soup.select(CARD_SELECTOR)

    # помилка, якщо контейнер існує, але в ньому немає карток
    if not cards:
        raise PageStructureError(f"{source_file}: у контейнері немає карток article.measurement")

    # список для збереження отриманих записів
    records = []

    # перебір усіх карток, нумерація починається з 1
    for index, card in enumerate(cards, start=1):
        # пошук елемента time, у якому знаходиться дата
        time_tag = card.select_one("time")
        observed_at = ""

        # отримання дати саме з атрибута datetime, а не з видимого тексту
        # якщо елемента або атрибута немає, дата залишається порожньою
        if time_tag is not None:
            observed_at = str(time_tag.get("datetime", "")).strip()

        # створення словника з даними однієї картки товару
        records.append(
            {
                "source_file": source_file,
                "card_index": index,
                # отримання ідентифікатора з атрибута data-id
                "record_id": str(card.get("data-id", "")).strip(),
                "observed_at": observed_at,
                # отримання групи, маси та ціни за CSS-селекторами
                "group": _field_text(card, ".group"),
                "x": _field_text(card, ".x"),
                "y": _field_text(card, ".y"),
            }
        )

    # повернення списку записів без очищення та обчислень
    # у моєму варіанті кожна HTML-сторінка містить 20 карток
    return records

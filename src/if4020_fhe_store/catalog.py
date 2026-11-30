from dataclasses import dataclass


@dataclass(frozen=True)
class Product:
    name: str
    price: int


@dataclass(frozen=True)
class Discount:
    name: str
    rate: float = 0
    fixed: int = 0


PRODUCTS = {
    1: Product("Buku catatan", 25_000),
    2: Product("Pulpen", 7_500),
    3: Product("Map dokumen", 12_000),
}

DISCOUNTS = {
    0: Discount("Tanpa diskon"),
    1: Discount("Diskon 10%", rate=0.10),
    2: Discount("Potongan Rp5.000", fixed=5_000),
    3: Discount("Diskon 15% + potongan Rp2.000", rate=0.15, fixed=2_000),
}

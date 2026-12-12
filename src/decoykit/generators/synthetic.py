"""Synthetic, obviously-not-real data used by fake-win files and tarpits.

Nothing here is drawn from real people. Values are random combinations of
common first names, surnames and cities.
"""

from __future__ import annotations

import random
import string

FIRST = [
    "James", "Mary", "Robert", "Patricia", "John", "Jennifer", "Michael", "Linda", "David", "Elizabeth",
    "William", "Barbara", "Richard", "Susan", "Joseph", "Jessica", "Thomas", "Sarah", "Charles", "Karen",
    "Aarav", "Priya", "Liam", "Aoife", "Noah", "Saoirse", "Mateo", "Sofia", "Lucas", "Amara",
    "Ethan", "Chloe", "Arjun", "Ananya", "Oliver", "Emma", "Kenji", "Yuki", "Omar", "Layla",
]
LAST = [
    "Smith", "Johnson", "Williams", "Brown", "Jones", "Garcia", "Miller", "Davis", "Wilson", "Taylor",
    "Murphy", "Kelly", "O'Brien", "Byrne", "Walsh", "Patel", "Sharma", "Reddy", "Nair", "Iyer",
    "Nguyen", "Kim", "Silva", "Rossi", "Müller", "Schmidt", "Dubois", "Novak", "Kowalski", "Haddad",
]
CITIES = [
    "Dublin", "Cork", "Galway", "London", "Manchester", "Berlin", "Paris", "Madrid", "Amsterdam", "Lisbon",
    "Bengaluru", "Hyderabad", "Mumbai", "Chennai", "Singapore", "Toronto", "Chicago", "Austin", "Denver", "Boston",
]
PLANS = ["Basic", "Standard", "Premium", "Enterprise"]


def person(rng: random.Random) -> tuple[str, str]:
    return rng.choice(FIRST), rng.choice(LAST)


def email_for(first: str, last: str, domain: str, rng: random.Random) -> str:
    local = f"{first}.{last}".lower().replace("'", "").replace("ü", "u")
    if rng.random() < 0.3:
        local += str(rng.randint(1, 99))
    return f"{local}@{domain}"


def phone(rng: random.Random) -> str:
    # 555-01xx numbers are reserved for fiction in the North American plan.
    return f"+1-555-01{rng.randint(0, 99):02d}"


def customer_record(rng: random.Random, idx: int, domain: str = "example.net") -> dict[str, object]:
    first, last = person(rng)
    return {
        "customer_id": f"C{100000 + idx}",
        "first_name": first,
        "last_name": last,
        "email": email_for(first, last, domain, rng),
        "phone": phone(rng),
        "city": rng.choice(CITIES),
        "plan": rng.choice(PLANS),
        "account_balance": round(rng.uniform(0, 25000), 2),
        "created": f"20{rng.randint(15, 24)}-{rng.randint(1, 12):02d}-{rng.randint(1, 28):02d}",
    }


def random_secret(rng: random.Random, length: int = 40) -> str:
    alphabet = string.ascii_letters + string.digits + "/+"
    return "".join(rng.choice(alphabet) for _ in range(length))

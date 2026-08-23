import math
import re

COMMON_PASSWORDS = {
    "password", "password123", "123456", "12345678", "qwerty",
    "qwerty123", "admin", "admin123", "letmein", "welcome", "abc123"
}


def password_entropy(password: str) -> float:
    pool = 0
    if re.search(r"[a-z]", password): pool += 26
    if re.search(r"[A-Z]", password): pool += 26
    if re.search(r"\d", password): pool += 10
    if re.search(r"[^A-Za-z0-9]", password): pool += 32
    return round(len(password) * math.log2(pool), 1) if pool else 0.0


def check_strength(password: str) -> str:
    score = 0
    if len(password) >= 12: score += 2
    elif len(password) >= 8: score += 1
    if re.search(r"[A-Z]", password): score += 1
    if re.search(r"[a-z]", password): score += 1
    if re.search(r"\d", password): score += 1
    if re.search(r"[^A-Za-z0-9]", password): score += 1
    if password.lower() in COMMON_PASSWORDS: return "Weak"
    if score <= 2: return "Weak"
    if score <= 4: return "Medium"
    return "Strong"


def password_score(password: str) -> int:
    score = 0
    length = len(password)
    score += min(length * 3, 36)
    score += 12 if re.search(r"[a-z]", password) else 0
    score += 12 if re.search(r"[A-Z]", password) else 0
    score += 15 if re.search(r"\d", password) else 0
    score += 15 if re.search(r"[^A-Za-z0-9]", password) else 0
    if password.lower() in COMMON_PASSWORDS: score -= 35
    if len(set(password)) < max(4, length // 2): score -= 15
    return max(0, min(100, score))

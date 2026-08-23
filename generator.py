import secrets
import string


def generate_password(length=20, use_upper=True, use_lower=True, use_digits=True, use_symbols=True):
    pools = []
    if use_upper: pools.append(string.ascii_uppercase)
    if use_lower: pools.append(string.ascii_lowercase)
    if use_digits: pools.append(string.digits)
    if use_symbols: pools.append("!@#$%^&*()-_=+[]{}:,.?/")
    if not pools:
        raise ValueError("Select at least one character type")
    length = max(8, min(int(length), 128))
    password = [secrets.choice(pool) for pool in pools]
    all_chars = "".join(pools)
    password += [secrets.choice(all_chars) for _ in range(length - len(password))]
    secrets.SystemRandom().shuffle(password)
    return "".join(password)

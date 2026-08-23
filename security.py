import hashlib
import math
import os
import re
from datetime import datetime, timedelta

from database import get_connection
from encryption import decrypt_password
from strength import check_strength, password_score, password_entropy


COMMON_PATTERNS = ("123", "abc", "qwerty", "password", "admin", "welcome")


def _age_days(timestamp):
    try:
        dt = datetime.fromisoformat(str(timestamp).replace("Z", ""))
    except Exception:
        return 0
    return max(0, (datetime.utcnow() - dt).days)


def analyze_vault(user_id):
    conn = get_connection()
    rows = conn.execute(
        "SELECT id, website, email, password, category, favorite, created_at, updated_at FROM vault WHERE user_id=?",
        (user_id,),
    ).fetchall()
    conn.close()

    analyzed = []
    fingerprints = {}
    for row in rows:
        password = decrypt_password(row["password"])
        fp = hashlib.sha256(password.encode()).hexdigest()
        fingerprints.setdefault(fp, []).append(row["id"])
        strength = check_strength(password)
        analyzed.append({
            "id": row["id"],
            "website": row["website"],
            "email": row["email"],
            "strength": strength,
            "strength_score": password_score(password),
            "entropy": password_entropy(password),
            "age_days": _age_days(row["updated_at"]),
            "category": row["category"] or "Personal",
            "favorite": bool(row["favorite"]),
            "breached": False,
        })

    reused_ids = {cid for ids in fingerprints.values() if len(ids) > 1 for cid in ids}
    for item in analyzed:
        item["reused"] = item["id"] in reused_ids
        risk = 0
        if item["strength"] == "Weak": risk += 45
        elif item["strength"] == "Medium": risk += 20
        if item["reused"]: risk += 30
        if item["age_days"] >= 365: risk += 20
        elif item["age_days"] >= 180: risk += 10
        item["risk"] = min(100, risk)
        item["risk_label"] = "Critical" if risk >= 70 else "High" if risk >= 45 else "Medium" if risk >= 20 else "Low"

    total = len(analyzed)
    weak = sum(x["strength"] == "Weak" for x in analyzed)
    medium = sum(x["strength"] == "Medium" for x in analyzed)
    strong = sum(x["strength"] == "Strong" for x in analyzed)
    reused = len(reused_ids)
    old = sum(x["age_days"] >= 180 for x in analyzed)
    if total == 0:
        score = None
    else:
        score = 100
        score -= min(35, weak * 10)
        score -= min(25, reused * 8)
        score -= min(20, old * 4)
        score = max(0, score)

    return {
        "total": total,
        "weak": weak,
        "medium": medium,
        "strong": strong,
        "reused": reused,
        "old": old,
        "breached": sum(x["breached"] for x in analyzed),
        "health": score,
        "credentials": analyzed,
    }


def advisor(analysis):
    actions = []
    if analysis["reused"]:
        actions.append(f"Change {analysis['reused']} reused password(s) first.")
    if analysis["weak"]:
        actions.append(f"Replace {analysis['weak']} weak password(s) with unique generated passwords.")
    if analysis["old"]:
        actions.append(f"Review {analysis['old']} password(s) that are at least 180 days old.")
    if analysis["breached"]:
        actions.append(f"Immediately change {analysis['breached']} breached credential(s).")
    if not actions:
        if analysis["total"] == 0:
            actions.append("Add your first credential to generate a meaningful password health score.")
        else:
            actions.append("Your vault is in good shape. Keep every credential unique and monitor security events.")
    return actions


def ml_risk_probability(item):
    """Small local classifier for demo/learning purposes.
    It is trained on synthetic examples generated from the same security signals.
    It never receives plaintext passwords.
    """
    try:
        import numpy as np
        from sklearn.ensemble import RandomForestClassifier
        X, y = [], []
        for length_score in range(0, 101, 10):
            for reuse in (0, 1):
                for age in (0, 1):
                    risk = (100 - length_score) * 0.45 + reuse * 35 + age * 20
                    X.append([length_score, reuse, age])
                    y.append(int(risk >= 50))
        model = RandomForestClassifier(n_estimators=80, random_state=42, max_depth=5)
        model.fit(np.array(X), np.array(y))
        age_flag = int(item["age_days"] >= 180)
        probability = model.predict_proba([[item["strength_score"], int(item["reused"]), age_flag]])[0][1]
        return round(float(probability) * 100, 1)
    except Exception:
        return float(item["risk"])

def summarize(findings):
    counts = {name: 0 for name in ("high", "medium", "low", "info")}
    for item in findings:
        sev = item.get("severity", "info").lower()
        counts[sev if sev in counts else "info"] += 1
    # Transparent teaching heuristic: start at 100 and deduct by severity.
    score = max(0, 100 - counts["high"] * 20 - counts["medium"] * 10 - counts["low"] * 4 - counts["info"])
    if counts["high"] >= 2 or score < 50:
        grade = "D"
    elif counts["high"] == 1 or score < 70:
        grade = "C"
    elif score < 85:
        grade = "B"
    else:
        grade = "A"
    return {"score": score, "grade": grade, **counts}

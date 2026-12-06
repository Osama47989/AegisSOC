def calculate_risk(
    intelligence,
    internet_exposed,
    asset_criticality
):

    if not isinstance(internet_exposed, bool):
        raise ValueError("Exposure must be True or False")

    if asset_criticality not in range(1, 11):
        raise ValueError("Criticality must be between 1 and 10")

    cvss_data = intelligence.get("cvss") or {}
    epss_data = intelligence.get("epss") or {}
    kev_data = intelligence.get("kev") or {}

    cvss = cvss_data.get("score")
    epss = epss_data.get("probability")
    kev = kev_data.get("known_exploited")

    missing = []

    if cvss is None:
        missing.append("CVSS")

    if epss is None:
        missing.append("EPSS")

    if kev is None:
        missing.append("KEV")

    if missing:
        return {
            "cve_id": intelligence["cve_id"],
            "risk_score": None,
            "priority": "UNDETERMINED",
            "missing_intelligence": missing
        }

    breakdown = {
        "cvss": (cvss / 10) * 30,
        "epss": epss * 25,
        "kev": 25 if kev else 0,
        "exposure": 10 if internet_exposed else 0,
        "criticality": (asset_criticality / 10) * 10
    }

    score = round(sum(breakdown.values()), 2)

    if score >= 80:
        priority = "CRITICAL"

    elif score >= 60:
        priority = "HIGH"

    elif score >= 40:
        priority = "MEDIUM"

    else:
        priority = "LOW"

    return {
        "cve_id": intelligence["cve_id"],
        "risk_score": score,
        "priority": priority,
        "internet_exposed": internet_exposed,
        "asset_criticality": asset_criticality,
        "score_breakdown": breakdown
    }
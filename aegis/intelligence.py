import re
import requests


NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"

EPSS_API = "https://api.first.org/data/v1/epss"

KEV_API = (
    "https://www.cisa.gov/sites/default/files/feeds/"
    "known_exploited_vulnerabilities.json"
)


def validate_cve_id(cve_id):

    cve_id = cve_id.strip().upper()

    if not re.fullmatch(r"CVE-\d{4}-\d{4,}", cve_id):
        raise ValueError("Invalid CVE identifier")

    return cve_id


def extract_cvss(cve):

    metrics = cve.get("metrics", {})

    versions = [
        "cvssMetricV40",
        "cvssMetricV31",
        "cvssMetricV30",
        "cvssMetricV2"
    ]

    for version in versions:

        entries = metrics.get(version, [])

        if entries:

            metric = next(
                (e for e in entries if e.get("type") == "Primary"),
                entries[0]
            )

            data = metric.get("cvssData", {})

            return {
                "version": data.get("version"),
                "score": data.get("baseScore"),
                "severity": data.get(
                    "baseSeverity",
                    metric.get("baseSeverity")
                ),
                "vector": data.get("vectorString"),
                "source": metric.get("source")
            }

    return None


def get_cve_intelligence(cve_id):

    cve_id = validate_cve_id(cve_id)

    response = requests.get(
        NVD_API,
        params={"cveId": cve_id},
        timeout=30
    )

    response.raise_for_status()

    vulnerabilities = response.json().get(
        "vulnerabilities", []
    )

    if not vulnerabilities:
        return None

    cve = vulnerabilities[0]["cve"]

    description = next(
        (
            item["value"]
            for item in cve.get("descriptions", [])
            if item["lang"] == "en"
        ),
        "Description unavailable"
    )

    return {
        "cve_id": cve["id"],
        "description": description,
        "published": cve.get("published"),
        "last_modified": cve.get("lastModified"),
        "status": cve.get("vulnStatus"),
        "cvss": extract_cvss(cve),
        "source": "NVD"
    }


def get_epss(cve_id):

    cve_id = validate_cve_id(cve_id)

    response = requests.get(
        EPSS_API,
        params={"cve": cve_id},
        timeout=30
    )

    response.raise_for_status()

    records = response.json().get("data", [])

    if not records:
        return None

    record = records[0]

    return {
        "probability": float(record["epss"]),
        "percentile": float(record["percentile"]),
        "date": record.get("date"),
        "source": "FIRST EPSS"
    }


def get_kev_status(cve_id):

    cve_id = validate_cve_id(cve_id)

    response = requests.get(
        KEV_API,
        timeout=30
    )

    response.raise_for_status()

    vulnerabilities = response.json().get(
        "vulnerabilities", []
    )

    for vulnerability in vulnerabilities:

        if vulnerability["cveID"] == cve_id:

            return {
                "known_exploited": True,
                "vendor": vulnerability.get("vendorProject"),
                "product": vulnerability.get("product"),
                "date_added": vulnerability.get("dateAdded"),
                "required_action": vulnerability.get(
                    "requiredAction"
                ),
                "source": "CISA KEV"
            }

    return {
        "known_exploited": False,
        "source": "CISA KEV"
    }


def enrich_vulnerability(cve_id):

    intelligence = get_cve_intelligence(cve_id)

    if intelligence is None:
        return None

    errors = {}

    for name, function in [
        ("epss", get_epss),
        ("kev", get_kev_status)
    ]:

        try:
            intelligence[name] = function(cve_id)

        except requests.RequestException as error:
            intelligence[name] = None
            errors[name] = str(error)

    intelligence["enrichment_errors"] = errors

    return intelligence
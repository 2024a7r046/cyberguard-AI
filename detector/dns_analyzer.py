
import math
import re
from collections import Counter


def calculate_entropy(text):
    """Calculate Shannon entropy of a string."""
    if not text:
        return 0.0

    counts = Counter(text)
    length = len(text)

    return -sum(
        (count / length) * math.log2(count / length)
        for count in counts.values()
    )


def validate_domain(domain):
    """Normalize and validate a complete domain name."""
    if not isinstance(domain, str):
        raise ValueError("Domain must be entered as text.")

    domain = domain.strip().lower()

    if not domain:
        raise ValueError("Please enter a domain name.")

    if "://" in domain or "/" in domain or " " in domain:
        raise ValueError(
            "Enter only a domain name, such as example.com, "
            "not a URL or a sentence."
        )

    domain = domain.rstrip(".")

    if len(domain) > 253:
        raise ValueError("Domain name is too long.")

    parts = domain.split(".")

    if len(parts) < 2:
        raise ValueError(
            "Incomplete domain name. Enter a complete name, "
            "such as miet.ac.in."
        )

    try:
        parts = [part.encode("idna").decode("ascii") for part in parts]
    except UnicodeError:
        raise ValueError("Domain contains invalid characters.")

    for part in parts:
        if (
            len(part) < 1
            or len(part) > 63
            or not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", part)
        ):
            raise ValueError("Invalid domain label or domain format.")

    if len(parts[-1]) < 2:
        raise ValueError("The final domain label must have at least 2 characters.")

    return ".".join(parts), parts


def analyze_domain(domain):
    """Analyze domain characteristics using heuristic rules."""
    domain, parts = validate_domain(domain)

    score = 0
    reasons = []

    longest_label = max(parts, key=len)
    entropy = calculate_entropy(longest_label)

    # Rule 1: Total domain length
    if len(domain) > 100:
        score += 15
        reasons.append("Extremely long domain name")
    elif len(domain) > 60:
        score += 10
        reasons.append("Unusually long domain name")

    # Rule 2: Long individual label
    if len(longest_label) > 40:
        score += 20
        reasons.append("Extremely long domain label")
    elif len(longest_label) > 25:
        score += 10
        reasons.append("Unusually long domain label")

    # Rule 3: Entropy, only for sufficiently long labels
    if len(longest_label) >= 12 and entropy > 3.8:
        score += 20
        reasons.append("High character entropy in a long domain label")

    # Rule 4: Unusual digit proportion
    digit_count = sum(char.isdigit() for char in longest_label)
    digit_ratio = digit_count / len(longest_label)

    if len(longest_label) >= 12 and digit_ratio >= 0.30:
        score += 10
        reasons.append("High proportion of digits in a long label")

    # Rule 5: Very deep subdomain structure
    subdomain_count = max(0, len(parts) - 2)

    if subdomain_count >= 6:
        score += 15
        reasons.append("Unusually deep subdomain structure")
    elif subdomain_count >= 4:
        score += 10
        reasons.append("Multiple nested subdomains")

    # Rule 6: Long encoded-looking hexadecimal or base32 label
    if (
        len(longest_label) >= 24
        and (
            re.fullmatch(r"[0-9a-f]+", longest_label)
            or re.fullmatch(r"[a-z2-7]+", longest_label)
        )
    ):
        score += 15
        reasons.append("Long hexadecimal or base32-like label")

    score = min(score, 100)

    if score >= 80:
        risk_level = "CRITICAL"
    elif score >= 60:
        risk_level = "HIGH"
    elif score >= 30:
        risk_level = "MEDIUM"
    else:
        risk_level = "LOW"

    return {
        "domain": domain,
        "entropy": round(entropy, 2),
        "risk_score": score,
        "risk_level": risk_level,
        "reasons": reasons,
        "subdomain_count": subdomain_count,
        "digit_ratio": round(digit_ratio, 2)
    }


if __name__ == "__main__":
    domain = input("Enter DNS domain: ")

    try:
        result = analyze_domain(domain)

        print("\n--- CyberGuard DNS Analysis ---")
        print("Domain:", result["domain"])
        print("Entropy:", result["entropy"])
        print("Risk Score:", result["risk_score"], "/ 100")
        print("Risk Level:", result["risk_level"])

        print("\nReasons:")

        if result["reasons"]:
            for reason in result["reasons"]:
                print("-", reason)
        else:
            print("- No suspicious patterns detected by current rules.")

        print("\nNote: This score is a heuristic indicator, not proof of malicious activity.")

    except ValueError as error:
        print("\nInvalid input:", error)

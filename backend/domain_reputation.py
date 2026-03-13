import random

def get_domain_reputation(domain):
    """
    Checks domain reputation. 
    In a real implementation, this would call APIs like AbuseIPDB or Google Safe Browsing.
    For this demo, we use a sophisticated mock system.
    """
    if not domain:
        return None

    # Mock database of "known" domains for demo
    known_bad = ["random-attacker.com", "fake-login.ru", "secure-bank-update.cn"]
    known_good = ["google.com", "amazon.com", "microsoft.com", "github.com", "apple.com"]
    
    reputation = {
        "domain": domain,
        "score": 100,
        "status": "Clean",
        "age": "10 years",
        "is_blacklisted": False,
        "verdict": "Safe"
    }

    if any(bad in domain for bad in known_bad):
        reputation["score"] = random.randint(5, 25)
        reputation["status"] = "Malicious"
        reputation["is_blacklisted"] = True
        reputation["verdict"] = "High Risk"
        reputation["age"] = "2 days"
    elif any(good in domain for good in known_good):
        reputation["score"] = random.randint(95, 100)
        reputation["status"] = "Trusted"
        reputation["age"] = "25 years"
    else:
        # Default for unknown domains
        reputation["score"] = 50
        reputation["status"] = "Neutral"
        reputation["age"] = "1 year"
        reputation["verdict"] = "Suspicious"

    return reputation

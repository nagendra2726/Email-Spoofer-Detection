import re

def parse_email_headers(header_text):
    """
    Parses raw email headers to extract key authentication and sender information.
    """
    results = {
        "from": "Not found",
        "return_path": "Not found",
        "received_ip": "Not found",
        "spf": "none",
        "dkim": "none",
        "dmarc": "none",
        "flags": []
    }

    # Extract From
    from_match = re.search(r'^From:\s*(.*)$', header_text, re.MULTILINE | re.IGNORECASE)
    if from_match:
        results["from"] = from_match.group(1).strip()

    # Extract Return-Path
    rp_match = re.search(r'^Return-Path:\s*<?([^>\s]+)>?$', header_text, re.MULTILINE | re.IGNORECASE)
    if rp_match:
        results["return_path"] = rp_match.group(1).strip()

    # Extract IP
    ip_match = re.search(r'Received:.*\[([\d\.]+)\]', header_text, re.DOTALL | re.IGNORECASE)
    if ip_match:
        results["received_ip"] = ip_match.group(1)
    else:
        ip_match = re.search(r'Received:\s*from\s+([^\s]+)', header_text, re.IGNORECASE)
        if ip_match:
            results["received_ip"] = ip_match.group(1)

    # Authentication Results parsing
    auth_res_match = re.search(r'Authentication-Results:.*', header_text, re.DOTALL | re.IGNORECASE)
    if auth_res_match:
        auth_text = auth_res_match.group(0).lower()
        
        # SPF
        if 'spf=pass' in auth_text:
            results["spf"] = "pass"
        elif 'spf=fail' in auth_text or 'spf=softfail' in auth_text:
            results["spf"] = "fail"
            results["flags"].append("SPF authentication failed")
            
        # DKIM
        if 'dkim=pass' in auth_text:
            results["dkim"] = "pass"
        elif 'dkim=fail' in auth_text:
            results["dkim"] = "fail"
            results["flags"].append("DKIM authentication failed")
            
        # DMARC
        if 'dmarc=pass' in auth_text:
            results["dmarc"] = "pass"
        elif 'dmarc=fail' in auth_text:
            results["dmarc"] = "fail"
            results["flags"].append("DMARC authentication failed")

    # Basic Risk Scoring Logic moved to Backend
    score = 0
    if results["spf"] == "fail": score += 30
    if results["dkim"] == "fail": score += 20
    if results["dmarc"] == "fail": score += 20
    
    # Domain Mismatch
    from_domain = extract_domain(results["from"])
    rp_domain = extract_domain(results["return_path"])
    if from_domain and rp_domain and from_domain != rp_domain:
        score += 15
        results["flags"].append(f"Domain mismatch: {from_domain} vs {rp_domain}")

    results["risk_score"] = min(score, 100)
    return results

def extract_domain(text):
    if not text: return None
    match = re.search(r'@([^>\s]+)', text)
    return match.group(1).lower() if match else None

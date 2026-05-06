def generate_verdict(score):
    if score >= 25:
        return "Highly Malicious", 0.95
    elif score >= 15:
        return "Likely Malicious", 0.80
    elif score >= 8:
        return "Suspicious", 0.50
    else:
        return "Likely Benign", 0.20
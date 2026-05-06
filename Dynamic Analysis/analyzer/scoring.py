

# import json

# def score_sample(capa_json_path):
#     with open(capa_json_path, "r") as f:
#         capa_json = json.load(f)

#     score = 0
#     matched = []

#     for rule in capa_json.get("rules", {}).values():
#         ns = rule.get("meta", {}).get("namespace", "")

#         if ns.startswith("persistence"):
#             score += 6
#             matched.append("Persistence")

#         elif ns.startswith("communication"):
#             score += 5
#             matched.append("C2 Communication")

#         elif "inject" in ns:
#             score += 8
#             matched.append("Process Injection")

#         elif ns.startswith("credential"):
#             score += 9
#             matched.append("Credential Access")

#         elif ns.startswith("anti-analysis"):
#             score += 4
#             matched.append("Anti Analysis")

#         elif ns.startswith("discovery"):
#             score += 2
#             matched.append("System Discovery")

#     return score, list(set(matched))


import json

# behavior weights based on threat severity
BEHAVIOR_WEIGHTS = {
    "persistence": 8,
    "credential": 10,
    "process/inject": 9,
    "process/create": 4,
    "process/terminate": 3,
    "communication": 6,
    "anti-analysis": 5,
    "collection": 7,
    "exfiltration": 9,
    "discovery": 3,
    "defense-evasion": 7,
    "execution": 4
}

# high risk rule keywords
HIGH_RISK_KEYWORDS = {
    "keylog": 10,
    "inject": 9,
    "hollow": 9,
    "reflective": 9,
    "credential": 10,
    "token": 9,
    "powershell": 6,
    "download": 6,
    "http": 4,
    "dns": 4
}


def score_sample(capa_json_path):

    with open(capa_json_path, "r") as f:
        capa_json = json.load(f)

    score = 0
    matched_behaviors = set()

    rules = capa_json.get("rules", {})

    for rule in rules.values():

        meta = rule.get("meta", {})
        ns = meta.get("namespace", "").lower()
        name = meta.get("name", "").lower()

        # namespace scoring
        for behavior, weight in BEHAVIOR_WEIGHTS.items():
            if behavior in ns:
                score += weight
                matched_behaviors.add(behavior)

        # high risk rule name scoring
        for keyword, weight in HIGH_RISK_KEYWORDS.items():
            if keyword in name:
                score += weight
                matched_behaviors.add(keyword)

    return score, list(matched_behaviors)
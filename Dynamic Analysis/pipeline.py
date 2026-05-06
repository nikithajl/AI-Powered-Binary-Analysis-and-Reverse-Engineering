from analyzer.cape_client import submit_file, wait_for_completion, get_report
from analyzer.capa_runner import run_capa
from analyzer.scoring import score_sample
from analyzer.verdict import generate_verdict
import json
import os

#filepath, runas=False, arguments=None, timeout=300, machine=None  -> submit structure
def analyze_file(filepath,arguments=None):
    task_id = submit_file(filepath,runas=True,arguments=arguments)

    if not wait_for_completion(task_id):
        return {"error": "CAPE analysis timeout"}

    report_json = get_report(task_id)

    os.makedirs("cape_reports", exist_ok=True)
    report_path = f"cape_reports/{task_id}_report.json"

    with open(report_path, "w") as f:
        json.dump(report_json, f)

    malscore = report_json.get("malscore", 0)
    verdict=None
    code=None
    if malscore <= 2:
        verdict="Benign Behaviour"
        code="green"
        
    elif malscore > 2 and malscore<=5:
        verdict="Suspicious Behaviour"
        code="orange"
    else:
        verdict="Malicious Behaviour"
        code="red"


    # capa_json = run_capa(report_path)
    # capa_json="/home/abhiram/Desktop/malware-portal/cape_reports/42_report_capa.json"
    # score, behaviors = score_sample(capa_json)
    # verdict, confidence = generate_verdict(score)
    # print(task_id,score,behaviors,verdict,confidence)
   
    return {
        "task_id": task_id,
        "code" : code,
        "score": malscore,
        "detected_behaviors": None,
        "verdict": verdict,
        "confidence": 0.5
    }


if __name__=="__main__":
    fp="uploads/curl.exe"
    argm="http://neverssl.com"
    analysis_result=analyze_file(fp,arguments=argm)
    print(analysis_result)
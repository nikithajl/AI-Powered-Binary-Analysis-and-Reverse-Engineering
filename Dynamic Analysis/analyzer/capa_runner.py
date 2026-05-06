import subprocess
import json

CAPA_RULES = "/home/namitha/Desktop/malware-portal/capa-rules"

# def run_capa(report_path):
#     output_path = report_path.replace(".json", "_capa.json")

#     subprocess.run([
#         "capa",
#         "-r", CAPA_RULES,
#         "--format", "json",
#         report_path,
#         "-o", output_path
#     ], check=True)

#     with open(output_path, "r") as f:
#         return json.load(f)



import subprocess

def run_capa(report_path):
    output_path = report_path.replace(".json", "_capa.json")

    subprocess.run([
        "capa",
        "-r",CAPA_RULES,
        "-f", "cape",
        "-j",
        report_path
    ], stdout=open(output_path, "w"), check=True)

    return output_path

import os
import json
from pathlib import Path
if __name__ == "__main__":

    BASE_DIR = Path(__file__).resolve().parent.parent 
    
    # 3. Define the full path to the reports folder
    report_dir = BASE_DIR / "cape_reports"

    # test report generated from CAPE
    report_path = f"{report_dir}/42_report.json"

    print("Running capa on:", report_path)

    try:
        output_path = run_capa(report_path)

        print("CAPA output saved to:", output_path)

        with open(output_path, "r") as f:
            capa_result = json.load(f)

        print("\nCAPA JSON loaded successfully")

        # show top level keys
        print("Top level keys:", capa_result.keys())

        # show detected rules count
        if "rules" in capa_result:
            print("Number of detected capabilities:", len(capa_result["rules"]))

    except Exception as e:
        print("Error running capa:", e)

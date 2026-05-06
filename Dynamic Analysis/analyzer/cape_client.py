import requests
import time

CAPE_API = "http://127.0.0.1:8000/apiv2"



def submit_file(filepath, runas=False, arguments=None, timeout=300, machine=None):
    with open(filepath, "rb") as f:
        files = {"file": f}

        data = {
            "timeout": timeout,
        }

        # CAPE expects options as a comma-separated string
        options = []

        if runas:
            options.append("runas=1")

        if arguments:
            options.append(f"arguments={arguments}")

        if options:
            data["options"] = ",".join(options)

        if machine:
            data["machine"] = machine

        response = requests.post(
            f"{CAPE_API}/tasks/create/file/",
            files=files,
            data=data
        )

        #time for some refresh!!!

    # result = response.json()
    if response.status_code != 200:
        raise Exception(f"CAPE HTTP error {response.status_code}: {response.text}")

    result = response.json()
    print("CAPE response:", result)

    if result.get("error"):
        raise Exception(f"CAPE submission failed: {result}")

    return result["data"]["task_ids"][0]

def wait_for_completion(task_id, timeout=600):
    waited = 0

    while waited < timeout:
        res = requests.get(f"{CAPE_API}/tasks/view/{task_id}/")
        result = res.json()
        print("\nStatus response:", result, "\n")

        """
        res = requests.get(f"{CAPE_API}/tasks/view/{task_id}/")
        result = res.json()

        print("\nStatus response:", result)
        
        """

        # Check API-level error
        if result.get("error"):
            raise Exception(f"CAPE status error: {result}")

        # Extract status from Django format
        status = result.get("data", {}).get("status")
        print("\n"+status+"\n")
        if status == "reported":
            return True

        if status in ("failed", "processing_failed"):
            raise Exception(f"Analysis failed for task {task_id}")

        time.sleep(5)
        waited += 5

    return False


def get_report(task_id):
    res = requests.get(f"{CAPE_API}/tasks/get/report/{task_id}/")
    result = res.json()

    if result.get("error",0):
        raise Exception(f"CAPE report error: {result}")
    

    print("\n"+"Report Fetched Successfully"+"\n")
    print(result)
    print("Testing code --end")
    print("\n\n\n\n")


    return result
import os
import json
from pathlib import Path

def save_report(report_json, task_id):
    # 1. Get the directory where THIS script is located
    # 2. Get the .parent to go up to the project root
    BASE_DIR = Path(__file__).resolve().parent.parent 
    
    # 3. Define the full path to the reports folder
    report_dir = BASE_DIR / "cape_reports"
    
    # Create the directory at the root
    os.makedirs(report_dir, exist_ok=True)

    # 4. Create the full file path
    file_path = report_dir / f"{task_id}_report.json"

    with open(file_path, "w") as f:
        json.dump(report_json, f, indent=4)

    return str(file_path)



if __name__ == "__main__":
    import os
    ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))

    sample_file = os.path.join(ROOT_DIR, "uploads", "curl.exe")  # change if needed
    arguments = "http://neverssl.com"

    print("\nSubmitting sample to CAPE...\n")

    try:
        task_id = submit_file(sample_file, runas=True, arguments=arguments)

        print(f"\nTask submitted successfully. Task ID: {task_id}\n")

        print("Waiting for analysis to finish...\n")

        finished = wait_for_completion(task_id)

        if not finished:
            print("Analysis timed out.")
            exit(1)

        print("\nAnalysis completed. Fetching report...\n")
        # task_id=37
        report = get_report(task_id)

        report_path = save_report(report, task_id)

        print(f"\nReport saved at: {report_path}\n")

    except Exception as e:
        print("\nPipeline error:", e)
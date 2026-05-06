import os
import uuid
import threading
import json
from fastapi import FastAPI, UploadFile, File, BackgroundTasks
from fastapi.staticfiles import StaticFiles
from fastapi.responses import JSONResponse

from pipeline import analyze_file
from static_module import call_static_service
from pseudo_module import call_pseudo_service
app = FastAPI()

UPLOAD_DIR = "uploads"
os.makedirs(UPLOAD_DIR, exist_ok=True)

tasks: dict = {}


def run_analysis(portal_task_id: str, file_path: str):
    """
    Background thread: runs real CAPE dynamic analysis and stores result.
    portal_task_id  — UUID used by the portal to track this submission
    file_path       — path to the uploaded sample on disk
    """
    try:
        # ── Dynamic analysis (real CAPE call) ──────────────────────────────
        dynamic_result = analyze_file(file_path)

        # analyze_file returns {"error": ...} on timeout
        if "error" in dynamic_result:
            tasks[portal_task_id] = {
                "status": "error",
                "message": dynamic_result["error"],
            }
            return

        # ── Static placeholders 
        static_result = call_static_service(file_path)

        if "error" in static_result:
            tasks[portal_task_id] = {
                "status": "error",
                "message": dynamic_result["error"],
            }
            return
        
        # ── Pseudo-code placeholder 
        pseudo_code = call_pseudo_service(file_path)

        tasks[portal_task_id] = {
            "status": "completed",
            "dynamic": dynamic_result,   # real CAPE result
            "static": static_result,
            "pseudo": pseudo_code,
        }

    except Exception as e:
        tasks[portal_task_id] = {
            "status": "error",
            "message": str(e),
        }


@app.post("/upload")
async def upload_file(background_tasks: BackgroundTasks, file: UploadFile = File(...)):
    portal_task_id = str(uuid.uuid4())
    # {portal_task_id}_
    save_path = os.path.join(UPLOAD_DIR, f"{file.filename}")

    with open(save_path, "wb") as f:
        content = await file.read()
        f.write(content)

    tasks[portal_task_id] = {"status": "processing"}

    thread = threading.Thread(
        target=run_analysis,
        args=(portal_task_id, save_path),
        daemon=True
    )
    thread.start()

    return JSONResponse({"task_id": portal_task_id})


@app.get("/results/{task_id}")
async def get_results(task_id: str):
    if task_id not in tasks:
        return JSONResponse({"status": "error"})
    return JSONResponse(tasks[task_id])


app.mount("/", StaticFiles(directory="templates", html=True), name="static")


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("fast:app", host="127.0.0.1", port=8888, reload=True)
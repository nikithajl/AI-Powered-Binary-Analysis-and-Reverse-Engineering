import os
import sys
from datetime import datetime
from radar2_converter import exe_to_json
from predictor import predict_json

# -------------------------
# SETTINGS
# -------------------------
MODEL_PATH = "model\gnn_model.pth.zip"
OUTPUT_DIR = "output"
TEMP_JSON = "output/temp_cfg.json"

# -------------------------
# MAIN PIPELINE
# -------------------------
def run_pipeline(exe_path):
    if not os.path.exists(exe_path):
        print(f"❌ File not found: {exe_path}")
        return

    os.makedirs(OUTPUT_DIR, exist_ok=True)

    print("\n" + "="*60)
    print("   STATIC MALWARE ANALYSIS PIPELINE")
    print("="*60)

    # Step 1 — EXE → CFG JSON
    print("\n[1/3] Extracting Control Flow Graph...")
    success = exe_to_json(exe_path, TEMP_JSON)

    if not success:
        print("❌ CFG extraction failed.")
        return

    print("✅ CFG extraction completed.")

    # Step 2 — GNN Prediction
    print("\n[2/3] Running GNN Malware Detection...")
    result = predict_json(TEMP_JSON, MODEL_PATH)

    # Step 3 — Save Report
    print("\n[3/3] Saving Report...")
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    report_file = os.path.join(OUTPUT_DIR, f"report_{timestamp}.txt")

    with open(report_file, "w", encoding="utf-8") as f:
        f.write(result["report_text"])

    print(f"✅ Report saved to: {report_file}")
    print("\n" + "="*60)

# -------------------------
# ENTRY POINT
# -------------------------
if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("\nUsage:")
        print("   python main.py <executable_file>")
        print("\nExample:")
        print("   python main.py sample_input/test.exe\n")
        sys.exit(1)

    exe_file = sys.argv[1]
    run_pipeline(exe_file)
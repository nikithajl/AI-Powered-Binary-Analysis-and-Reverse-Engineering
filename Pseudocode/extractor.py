import os
import uuid
from pathlib import Path

import pyghidra

GHIDRA_INSTALL_DIR = r"C:\Users\Namitha.J.L\Downloads\Applications\ghidra\ghidra_12.0.4_PUBLIC"
PROJECT_ROOT = "temp_ghidra_project"


def extract_main_pseudocode(exe_path):
    pyghidra.start(install_dir=GHIDRA_INSTALL_DIR)

    pseudocode = ""
    exe_name = Path(exe_path).name
    project_name = f"{uuid.uuid4()}_{exe_name}_ghidra"
    os.makedirs(PROJECT_ROOT, exist_ok=True)

    with pyghidra.open_program(
        exe_path,
        project_location=PROJECT_ROOT,
        project_name=project_name,
        analyze=True
    ) as flat_api:

        from ghidra.app.decompiler import DecompInterface
        from ghidra.util.task import ConsoleTaskMonitor

        program = flat_api.getCurrentProgram()

        decompiler = DecompInterface()
        decompiler.openProgram(program)
        monitor = ConsoleTaskMonitor()

        function_manager = program.getFunctionManager()
        functions = list(function_manager.getFunctions(True))

        preferred_names = [
            "main", "wmain",
            "WinMain", "wWinMain", "WinMainCRTStartup",
            "mainCRTStartup", "wmainCRTStartup", "__tmainCRTStartup",
            "_start", "__libc_start_main",
            "start", "program_main", "entry", "entrypoint"
        ]

        target_function = None

        for name in preferred_names:
            for func in functions:
                if func.getName() == name:
                    target_function = func
                    break
            if target_function:
                break

        if not target_function:
            entry_points = program.getSymbolTable().getExternalEntryPointIterator()
            for addr in entry_points:
                target_function = function_manager.getFunctionAt(addr)
                if target_function:
                    break

        if not target_function:
            keywords = ["main", "start", "entry"]
            for func in functions:
                name = func.getName().lower()
                if any(keyword in name for keyword in keywords):
                    target_function = func
                    break

        if not target_function and functions:
            target_function = max(functions, key=lambda f: f.getBody().getNumAddresses())

        if not target_function:
            return "No suitable function found"

        print(f"[+] Selected function: {target_function.getName()}")

        result = decompiler.decompileFunction(target_function, 60, monitor)

        if result.decompileCompleted():
            pseudocode = result.getDecompiledFunction().getC()
            print("[+] Decompilation successful")
        else:
            pseudocode = "Decompilation failed"

        decompiler.dispose()

    return pseudocode if pseudocode else "No pseudocode generated"


if __name__ == "__main__":
    exe_path = os.path.join(
        os.getcwd(),
        "uploads",
        "benign.exe"
    )

    if not os.path.exists(exe_path):
        print("[!] File not found:", exe_path)
        exit(1)

    pseudocode = extract_main_pseudocode(exe_path)
    print(pseudocode)




import r2pipe
import json
from collections import Counter
import logging

# -------------------------
# LOGGING SETUP
# -------------------------
logging.basicConfig(level=logging.INFO, format='[%(levelname)s] %(message)s')
logger = logging.getLogger(__name__)

# -------------------------
# SAFE RADARE COMMAND
# -------------------------
def safe_cmdj(r2, cmd, default=None):
    try:
        result = r2.cmdj(cmd)
        return result if result is not None else (default or [])
    except Exception as e:
        logger.warning(f"Command '{cmd}' failed: {e}")
        return default or []

# -------------------------
# MAIN FUNCTION (IMPORTABLE)
# -------------------------
def exe_to_json(exe_path, out_json):
    """
    Convert EXE → Control Flow Graph JSON
    Returns True if success, False otherwise
    """

    try:
        r2 = r2pipe.open(
            exe_path,
            flags=[
                "-e", "bin.relocs.apply=true",
                "-e", "bin.cache=true",
                "-2"
            ]
        )
    except Exception as e:
        logger.error(f"Failed to open file: {e}")
        return False

    try:
        bin_info = safe_cmdj(r2, "ij", {})

        logger.info("Performing analysis...")
        r2.cmd("aaa")
        r2.cmd("aac")
        r2.cmd("aar")
        r2.cmd("aap")
        r2.cmd("aaft")

        nodes, edges = [], []
        node_ids = set()

        # ---------------- API FEATURES ----------------
        logger.info("Extracting API imports...")
        imports = safe_cmdj(r2, "iij", [])
        api_names = [imp.get("name", "").lower() for imp in imports if imp.get("name")]

        API_GROUPS = {
            "process": ["createprocess","getcurrentprocess","exitprocess","terminateprocess","openprocess"],
            "file": ["createfile","writefile","readfile","closehandle","deletefile","copyfile","movefile"],
            "memory": ["virtualalloc","virtualfree","virtualprotect","readprocessmemory","writeprocessmemory"],
            "network": ["socket","connect","send","recv","wsastartup","internetopen","internetconnect"],
            "registry": ["regcreatekey","regsetvalue","regopenkey","regqueryvalue","regdeletekey"],
        }

        api_features = {
            group: any(any(api in name for api in apis) for name in api_names)
            for group, apis in API_GROUPS.items()
        }

        # ---------------- FUNCTIONS ----------------
        logger.info("Extracting functions...")
        functions = safe_cmdj(r2, "aflj", [])

        processed_functions = 0

        for f in functions:
            fname = f.get("name", "")
            if fname.startswith("sym.imp."):
                continue

            faddr = f.get("offset") or f.get("addr")
            if not faddr:
                continue

            processed_functions += 1
            cyclomatic = f.get("cc", 1)
            size = f.get("size", 0)

            blocks = safe_cmdj(r2, f"afbj @{faddr}", [])

            for b in blocks:
                baddr = b.get("addr")
                if not baddr:
                    continue

                bb_id = hex(baddr)
                if bb_id in node_ids:
                    continue
                node_ids.add(bb_id)

                ops = safe_cmdj(r2, f"pdj {b.get('size',0)} @{baddr}", [])

                opcode_freq = Counter()
                pseudo_code = []

                for op in ops:
                    if op.get("mnemonic"):
                        opcode_freq[op["mnemonic"]] += 1
                    if op.get("disasm"):
                        pseudo_code.append(op["disasm"])

                    if op.get("type") in ["call", "ucall"]:
                        target = op.get("jump") or op.get("ptr")
                        if target:
                            edges.append({
                                "source": bb_id,
                                "target": hex(target),
                                "type": "call"
                            })

                node = {
                    "id": bb_id,
                    "function": fname,
                    "pseudo_code": "\n".join(pseudo_code),
                    "instruction_count": len(ops),
                    "opcode_freq": dict(opcode_freq),
                    "cyclomatic_complexity": cyclomatic,
                    "function_size": size
                }

                nodes.append(node)

                for edge_type in ["jump", "fail"]:
                    target = b.get(edge_type)
                    if target:
                        edges.append({
                            "source": bb_id,
                            "target": hex(target),
                            "type": edge_type
                        })

        # ---------------- EXPORT ----------------
        output_data = {
            "binary_info": bin_info.get("bin", {}),
            "api_features": api_features,
            "statistics": {
                "total_functions": len(functions),
                "processed_functions": processed_functions,
                "basic_blocks": len(nodes),
                "edges": len(edges)
            },
            "nodes": nodes,
            "edges": edges
        }

        with open(out_json, "w") as f:
            json.dump(output_data, f, indent=2)

        logger.info(f"✓ CFG saved to {out_json}")
        return True

    except Exception as e:
        logger.error(f"Extraction failed: {e}")
        return False
    finally:
        try:
            r2.quit()
        except:
            pass
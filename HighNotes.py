MODEL = "llama3:instruct" 

PROMPT_HEADER = """You are an APK static-analysis triager.

Return ONLY valid JSON with the exact shape:
{
  "label": "malicious" | "suspicious" | "benign" | "needs_human",
  "confidence": number,        // 0..1
  "reasons": string[],         // short bullet points
  "advice": string[]           // short next steps
}

Don't base your decision only on the provided report sometimes actual banks do ask for intruive permisions.
Do not include any text before or after the JSON.
APK_REPORT_JSON:
""" 

import subprocess, pickle, shutil, os, time, hashlib, re,json,glob
from androguard.misc import AnalyzeAPK
from collections import defaultdict
from plyer import notification
import tkinter as tk
from tkinter import messagebox

def quarantine_file(file_path, quarantine_folder="quarantine"):
    if not os.path.exists(quarantine_folder):
        os.makedirs(quarantine_folder)
    file_name = os.path.basename(file_path)
    quarantined_name = file_name + ".quarantine"
    dest_path = os.path.join(quarantine_folder, quarantined_name)
    shutil.move(file_path, dest_path)
    return dest_path

def notify_allow(app_name):
    notification.notify(
        title="APK Allowed",
        message=f"{app_name} is accepted and allowed to use.",
        timeout=5
    )

def notify_quarantine(app_name):
    notification.notify(
        title="⚠️ APK Quarantined",
        message=f"{app_name} was flagged and moved to quarantine.\nFile:",
        timeout=5
    )


def center_window(root, width, height):
    screen_width = root.winfo_screenwidth()
    screen_height = root.winfo_screenheight()
    x = (screen_width // 2) - (width // 2)
    y = (screen_height // 2) - (height // 2)
    root.geometry(f"{width}x{height}+{x}+{y}")


def button1_quarantine():
     if messagebox.askyesno("Malware Scanner", "Do you want to quarantine the file?"):
        try:
            new_path = quarantine_file(file_path, quarantine_folder) 
            tk.Label(root, text=f"File moved to: {new_path}", fg="red").pack()
            notify_quarantine(file)
        except Exception as e:
            tk.Label(root, text=f"Error: {e}", fg="red").pack()
        root.destroy()
    

def button2_allow():
    if messagebox.askyesno("Malware Scanner", "Do you want to allow the file?"):
        tk.Label(root, text="File accepted and allowed.", fg="green").pack()
        notify_allow(file)
        root.destroy()


def load_report(path):
    with open(path, "rb") as f:
        return pickle.load(f)

def sh(cmd: list[str]):
    p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    return p.returncode, p.stdout, p.stderr

def save_dat(obj, path):
    with open(path, "wb") as f:
        pickle.dump(obj, f)

def load_dat(path):
    with open(path, "rb") as f:
        return pickle.load(f)

def fqcn(pkg: str, n: str | None) -> str | None:
    if not n: return None
    if n.startswith("."): return f"{pkg}{n}"
    if "." in n: return n
    return f"{pkg}.{n}"


def llm_input(report):
    auth = report.get("authenticity", {})
    susp = report.get("suspicious", {})

    llm_input0 = {
        "package": auth.get("package"),
        "version_name": auth.get("version_name"),
        "sdk": {"min": auth.get("min_sdk"), "target": auth.get("target_sdk")},
        "manifest_flags": {
            "debuggable": auth.get("debuggable"),
            "usesCleartextTraffic": auth.get("cleartext")
        },
        "permissions": {
            "all": susp.get("permissions_all", []),
            "dangerous": susp.get("permissions_dangerous", []),
        },
        "exported_components": susp.get("exported_components", []),
        "strings": {
            "urls_count": susp.get("strings_urls_count", 0),
            "urls_sample": susp.get("strings_urls_sample", [])[:10],
            "ips_count": susp.get("strings_ips_count", 0),
            "ips_sample": susp.get("strings_ips_sample", [])[:5],
            "b64_count": susp.get("strings_base64_count", 0),
            "b64_sample": susp.get("strings_base64_sample", [])[:3],
            "bank_hints": susp.get("strings_bank_hints", [])[:10],
        },
        "sinks": susp.get("suspicious_api_counts", {}),
        "sink_examples": {
            k: v[:3] for k, v in (susp.get("suspicious_api_examples", {}) or {}).items()
        },
        "signing_print": (auth.get("certs_apksigner") or "")[0:1200],
        "file": {
            "name": report.get("file"),
        }
    }
    return llm_input0

def run_ollama(llm_input: dict, model: str = MODEL) -> dict:
    payload = json.dumps(llm_input, ensure_ascii=False)
    prompt = PROMPT_HEADER + payload
    p = subprocess.run(
        ["ollama", "run", model],
        input=prompt,
        text= True,
        stdout= subprocess.PIPE,
        stderr= subprocess.PIPE,
    )
    out=p.stdout.strip()
    try:
        return json.loads(out)
    except:
        print("fix this shit")


def cert_sha256(a) -> str | None:
    for getter in ("get_certificates_der_v3","get_certificates_der_v2","get_certificates_der_v1"):
        g = getattr(a, getter, None)
        if g:
            cs = g()
            if cs:
                return hashlib.sha256(cs[0]).hexdigest()
    return None

# authenticity
def check_authenticity(a, path: str):
    ns = "{http://schemas.android.com/apk/res/android}"
    man = a.get_android_manifest_xml()
    app = man.find("application") if man is not None else None

    rc, out, err = sh(["apksigner", "verify", "--print-certs", path])
    apksigner_out = out.strip() if rc == 0 else err.strip()

    rc2, badging, _ = sh(["aapt", "dump", "badging", path])

    return {
        "package": a.get_package(),
        "version_name": a.get_androidversion_name(),
        "version_code": a.get_androidversion_code(),
        "cert_sha256_androguard": cert_sha256(a),
        "certs_apksigner": apksigner_out,
        "debuggable": (app is not None and app.get(ns+"debuggable") == "true"),
        "cleartext": (app is not None and app.get(ns+"usesCleartextTraffic") == "true"),
        "min_sdk": a.get_min_sdk_version(),
        "target_sdk": a.get_target_sdk_version(),
        "aapt_badging": badging
    }

# checking intention
def check_suspicious(a, dx):
    ns = "{http://schemas.android.com/apk/res/android}"
    man = a.get_android_manifest_xml()

    # permissions
    perms = a.get_permissions()
    danger_suffixes = {
        "BIND_ACCESSIBILITY_SERVICE","SYSTEM_ALERT_WINDOW","INSTALL_PACKAGES","REQUEST_INSTALL_PACKAGES",
        "READ_CALL_LOG","WRITE_CALL_LOG","READ_CONTACTS","WRITE_CONTACTS","BIND_DEVICE_ADMIN",
    }
    def perm_tail(p: str) -> str: return p.split(".")[-1]
    dangerous_found = [p for p in perms if perm_tail(p) in danger_suffixes]

    # exported components
    exported = []
    if man is not None:
        for tag in ("activity","service","receiver","provider"):
            for comp in man.findall("application/"+tag):
                n = fqcn(a.get_package(), comp.get(ns+"name"))
                exp = comp.get(ns+"exported")
                has_if = len(comp.findall("intent-filter")) > 0
                if n and (exp == "true" or (exp is None and has_if)):
                    exported.append({"type": tag, "name": n, "permission": comp.get(ns+"permission")})

    # strings
    all_strings = [s for s in dx.get_strings() if isinstance(s, str)]
    urls = [s for s in all_strings if s.lower().startswith(("http://","https://"))]
    ips  = [s for s in all_strings if re.search(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", s)]
    b64  = [s for s in all_strings if re.fullmatch(r"[A-Za-z0-9+/]{40,}={0,2}", s or "")]
    bank_hints = [s for s in all_strings if re.search(r"(icici|sbi|hdfc|axis|kotak|pnb|bob|canara|yesbank|federal|idbi)", s, re.I)]

    # suspicious API sinks
    SINKS = {
        "network": [
            "Ljava/net/HttpURLConnection;->openConnection",
            "Lokhttp3/OkHttpClient;->newCall",
            "Ljava/net/URL;-><init>(",
            "Ljava/net/Socket;-><init>"
        ],
        "sms": ["Landroid/telephony/SmsManager;->sendTextMessage"],
        "exec": ["Ljava/lang/Runtime;->exec","Ljava/lang/ProcessBuilder;-><init>"],
        "dynamic_load": ["Ldalvik/system/DexClassLoader;-><init>"],
        "reflection": ["Ljava/lang/Class;->forName","Ljava/lang/reflect/Method;->invoke"],
        "webview": [
            "Landroid/webkit/WebView;->addJavascriptInterface",
            "Landroid/webkit/WebView;->evaluateJavascript",
            "Landroid/webkit/WebView;->loadUrl"
        ],
        "clipboard": ["Landroid/content/ClipboardManager;->getPrimaryClip"],
        "content_query": ["Landroid/content/ContentResolver;->query"],
        "native_load": ["Ljava/lang/System;->load","Ljava/lang/System;->loadLibrary"],
        "pkg_enum": [
            "Landroid/content/pm/PackageManager;->getInstalledPackages",
            "Landroid/content/pm/PackageManager;->getPackageInfo"
        ],
        "crypto_api": ["Ljavax/crypto/Cipher;->getInstance","Ljava/security/MessageDigest;->getInstance"],
    }

    def sig(m) -> str: return f"{m.class_name}->{m.name}{m.descriptor}"
    hits = defaultdict(int)
    examples = defaultdict(list)
    for c in dx.get_classes():
        for m in c.get_methods():
            for _, callee, _ in m.get_xref_to():
                cs = sig(callee)
                for cat, pats in SINKS.items():
                    if any(p in cs for p in pats):
                        hits[cat] += 1
                        if len(examples[cat]) < 3:
                            examples[cat].append(sig(m))

    return {
        "permissions_all": perms,
        "permissions_dangerous": dangerous_found,
        "exported_components": exported,
        "strings_urls_count": len(urls),
        "strings_urls_sample": urls[:20],
        "strings_ips_count": len(ips),
        "strings_ips_sample": ips[:10],
        "strings_base64_count": len(b64),
        "strings_base64_sample": b64[:5],
        "strings_bank_hints": bank_hints[:10],
        "suspicious_api_counts": dict(hits),
        "suspicious_api_examples": dict(examples),
    }

# watchdog like i guess 
processed_file = os.path.expanduser("~/processed.dat")
downloads = os.path.expanduser("~/Downloads")
if not os.path.isfile(processed_file):
    save_dat(set(), processed_file)


while True:
    processed = load_dat(processed_file)
    for name in os.listdir(downloads):
        if not name.lower().endswith(".apk"): 
            continue
        if name in processed:
            continue

        path = os.path.join(downloads, name)
        if not os.path.isfile(path):
            continue

        base = os.path.splitext(name)[0]
        workdir = os.path.join(downloads,"work_"+name[:-4])
        os.makedirs(workdir, exist_ok=True)
        apktool_out = os.path.join(workdir, "apktool_out")
        if os.path.isdir(apktool_out):
            shutil.rmtree(apktool_out, ignore_errors=True)

        # basic file info
        file_info = {
            "ls":       sh(["ls", "-lh", path]),
            "md5":      sh(["md5sum", path]),
            "sha1":     sh(["sha1sum", path]),
            "sha256":   sh(["sha256sum", path]),
            "filetype": sh(["file", "-b", path]),
        }

        # decode with apktool
        apktool_run = sh(["apktool", "d", "-f", "-o", apktool_out, path])
        key_dec = os.path.join(workdir, "apk_key_decoded")
        if os.path.isdir(key_dec):
            shutil.rmtree(key_dec, ignore_errors=True)
        os.makedirs(key_dec, exist_ok=True)

        # decoded files
        for src, dst in [
            (os.path.join(apktool_out, "AndroidManifest.xml"), os.path.join(key_dec, "AndroidManifest.xml")),
            (os.path.join(apktool_out, "res", "values", "strings.xml"), os.path.join(key_dec, "strings.xml")),
        ]:
            if os.path.isfile(src): shutil.copyfile(src, dst)
        if os.path.isdir(os.path.join(apktool_out, "res", "xml")):
            shutil.copytree(os.path.join(apktool_out, "res", "xml"), os.path.join(key_dec, "res_xml"), dirs_exist_ok=True)
        if os.path.isdir(os.path.join(apktool_out, "original", "META-INF")):
            shutil.copytree(os.path.join(apktool_out, "original", "META-INF"), os.path.join(key_dec, "META-INF"), dirs_exist_ok=True)

        # androguard
        try:
            a, d, dx = AnalyzeAPK(path)
        except Exception as e:
            out_dat = os.path.join(downloads, f"{name}_report.dat")
            save_dat({"file": name, "analyze_error": str(e), "file_info": file_info}, out_dat)
            processed.add(name); save_dat(processed, processed_file)
            continue

        auth = check_authenticity(a, path)
        susp = check_suspicious(a, dx)

        # combine
        report = {
            "file": name,
            "workdir": workdir,
            "apktool_out": apktool_out if os.path.isdir(apktool_out) else None,
            "copied_key_files_dir": key_dec,
            "file_info": file_info,
            "apktool_decode": apktool_run,
            "authenticity": auth,
            "suspicious": susp,
        }

        out_dat = os.path.join(workdir, f"{name}_report.dat")
        save_dat(report, out_dat)
        print(f"[+] Facts saved → {out_dat}")
        load=llm_input(report)
        verdict=run_ollama(load)
        result_path = os.path.join(workdir, f"{name}_result.json")
        gui= {
            "APK": name,
            "LABEL": verdict.get("label"),
            "CONFIDENCE": verdict.get("confidence"),
            "REASONS": verdict.get("reasons", []),
            "ADVICE": verdict.get("advice", []),
            "FILE_PATH": path
            }
        with open(result_path, "w", encoding="utf-8") as f:
            json.dump(gui, f, ensure_ascii=False, indent=2)

        root = tk.Tk()
        root.title("Malware Scanner")
        root.geometry("600x450")
        center_window(root, 800, 450)

        root.grab_set()
        root.attributes("-topmost", True)

        label = tk.Label(root, text="Verdict reached! Choose an action:")
        label.pack(pady=20)
        decision=tk.Label(root, text=verdict.get("label"))
        decision.pack(pady=5)

        file=name
        app_name = file[0:-4] 
        file_path = path 
        quarantine_folder = os.path.join(downloads,"quarantine")
        btn1 = tk.Button(root, text="Quarantine", command=button1_quarantine, width=20)
        btn1.pack(pady=5)

        btn2 = tk.Button(root, text="Allow", command=button2_allow, width=20)
        btn2.pack(pady=5)

        separator = tk.Frame(root, height=2, bd=1, relief="sunken")
        separator.pack(fill="x", padx=5, pady=5)


        lines = []
        for k, v in gui.items():
            if isinstance(v, list): 
                lines.append(f"{k}:")
                for item in v:
                    lines.append(f"  - {item}")
            else:
                lines.append(f"{k}: {v}")
        formatted_text = "\n".join(lines)

        
        info_label = tk.Label(root, text=formatted_text, justify="left", anchor="w")
        info_label.pack(pady=30, padx=40, fill="both", expand=True)

        root.mainloop()
        
        processed.add(name)
        save_dat(processed, processed_file)

    time.sleep(2)

#!/usr/bin/env python3
"""
Installs the Microsoft toolchain into ./toolchain.

Everything Microsoft-owned (compiler, STL, Windows SDK) is downloaded straight from Microsoft's
own servers and checked against the SHA-256 published in the Visual Studio manifest. Nothing of it
is stored in this repository. An interrupted run resumes from the download cache.
"""
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import urllib.parse
import urllib.request
import zipfile
from concurrent.futures import ThreadPoolExecutor

from ui import Step, banner, paint

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
TC = os.path.join(ROOT, "toolchain")
CACHE = os.path.join(TC, ".cache")
READY = os.path.join(TC, ".ready")
MSVC_OUT = os.path.join(TC, "msvc-arm64")
SDK_OUT = os.path.join(TC, "winsdk")
MSVC = os.path.join(ROOT, "msvc")
ARCHS = ("x64", "arm64")
CLANG_TARGET = {"x64": "x86_64-pc-windows-msvc", "arm64": "aarch64-pc-windows-msvc"}
CRT_SOURCES = ("crt_common.c", "crt_cpp.cpp", "crt_main.c", "crt_wmain.c", "crt_winmain.c", "crt_dll.c", "crt_tls.c")

CHANNEL_URL = "https://aka.ms/vs/17/release/channel"
SDK_ID = "Win11SDK_10.0.26100"
VC = "microsoft.vc.14.44.17.14."
VSIX = [
    VC + "tools.hostarm64.targetx64.base",
    VC + "tools.hostarm64.targetx64.res.base",
    VC + "tools.hostarm64.targetarm64.base",
    VC + "tools.hostarm64.targetarm64.res.base",
    VC + "crt.headers.base",
    VC + "crt.x64.store.base",
    VC + "crt.arm64.store.base",
]
MSIS = [
    "Universal CRT Redistributable-x86_en-us.msi",
    "Universal CRT Headers Libraries and Sources-x86_en-us.msi",
    "Windows SDK for Windows Store Apps Headers-x86_en-us.msi",
    "Windows SDK for Windows Store Apps Headers OnecoreUap-x86_en-us.msi",
    "Windows SDK OnecoreUap Headers x86-x86_en-us.msi",
    "Windows SDK OnecoreUap Headers x64-x86_en-us.msi",
    "Windows SDK Desktop Headers x86-x86_en-us.msi",
    "Windows SDK Desktop Headers x64-x86_en-us.msi",
    "Windows SDK Desktop Headers arm64-x86_en-us.msi",
    "Windows SDK for Windows Store Apps Libs-x86_en-us.msi",
    "Windows SDK Desktop Libs x64-x86_en-us.msi",
    "Windows SDK Desktop Libs arm64-x86_en-us.msi",
]

# The compiler itself. link/lib/dumpbin and the PDB/TBB helper DLLs are reimplemented in src/.
BINARIES = {"cl.exe", "c1.dll", "c1xx.dll", "c2.dll", "clui.dll",
            "vcruntime140.dll", "msvcp140.dll", "msvcdis140.dll"}
# msvcrt.lib is not here on purpose: crt/ provides it.
VC_LIBS = {"msvcprt.lib", "vcruntime.lib", "oldnames.lib", "comsupp.lib", "comsuppw.lib", "delayimp.lib",
           "legacy_stdio_definitions.lib", "legacy_stdio_wide_specifiers.lib"}
# The part of the Windows SDK applications actually use. Something missing? Add it here, then
# `make distclean && make`. Headers bring along whatever they include.
SDK_HEADERS = set("""
    windows windowsx winsock2 ws2tcpip mswsock mstcpip afunix iphlpapi icmpapi ws2bth wininet winhttp windns http
    shellapi shlobj shlwapi shobjidl knownfolders propkey propvarutil commctrl commdlg richedit uxtheme vssym32 dwmapi
    shellscalingapi versionhelpers objbase ole2 olectl oleauto oleacc wrl roapi msxml6 imm ddeml winspool zmouse
    aclapi sddl accctrl authz bcrypt ncrypt wincrypt wintrust softpub schannel sspi subauth lm dpapi wincred winsvc
    ntsecapi userenv winldap winber userconsentverifierinterop gpedit
    psapi tlhelp32 dbghelp winternl ntstatus winioctl ioapiset pdh wtsapi32 powrprof restartmanager appmodel wbemidl
    setupapi cfgmgr32 devguid initguid dbt newdev hidsdi hidpi winusb ntddkbd ntddscsi virtdisk vds netlistmgr bits
    evntprov evntrace evntcons traceloggingprovider rpc msi msiquery sql sqlext lzexpand strsafe intsafe specstrings
    mmsystem mmreg mmdeviceapi audioclient audiopolicy endpointvolume functiondiscoverykeys_devpkey xaudio2 xinput dinput dsound
    mfapi mfidl mfreadwrite mferror wincodec gdiplus gl glu d3d9 d3d11 d3d11_1 d3d11_4 d3d12 d3d12sdklayers d3dcompiler
    dxgi dxgi1_2 dxgi1_6 dxgidebug directxmath dcomp d2d1 d2d1_1 dwrite dwrite_3
""".split())
SDK_LIBS = set("""
    kernel32 user32 gdi32 advapi32 shell32 shlwapi ole32 oleaut32 uuid comctl32 comdlg32 winspool uxtheme dwmapi shcore
    version imm32 oleacc propsys msimg32 gdiplus runtimeobject ntdll onecore onecoreuap mincore synchronization
    ws2_32 mswsock iphlpapi wininet winhttp dnsapi httpapi urlmon netapi32 mpr wldap32 rpcrt4 bthprops
    bcrypt ncrypt crypt32 cryptui wintrust secur32 credui authz userenv
    psapi dbghelp pdh wtsapi32 powrprof rstrtmgr wbemuuid setupapi cfgmgr32 newdev hid winusb virtdisk vds_uuid bits tdh
    msi odbc32 odbccp32 lz32 msxml6
    volatileaccessu normaliz usp10 winscard cabinet imagehlp wlanapi fwpuclnt wevtapi taskschd esent dhcpcsvc htmlhelp
    ksuser wmcodecdspuuid msacm32 vfw32
    winmm avrt xaudio2 xinput xinput9_1_0 dinput8 dsound dxguid mf mfplat mfuuid mfreadwrite strmiids windowscodecs opengl32 glu32
    d3d9 d3d11 d3d12 d3dcompiler dxgi dcomp d2d1 dwrite
""".split())
HEADER_EXTS = (".h", ".hpp", ".inl", ".inc", ".ver")


def die(msg):
    sys.exit("setup: " + msg)


def want_vc(rel):
    low = rel.lower()
    name = low.rsplit("/", 1)[-1]
    if "/bin/hostarm64/" in low:
        return name in BINARIES
    if "/lib/" in low:  # lib/<arch>/ only, not its store/ and uwp/ variants
        return name in VC_LIBS and low.split("/")[-2] in ARCHS
    return "/include/" in low and "/cliext/" not in low and "/msclr/" not in low  # C++/CLI, .NET only


def want_sdk(rel):
    low = rel.lower()
    if low.endswith("/ucrtbase.dll"):
        return "/dlls/arm64/" in low
    if "/include/" in low:
        # WinRT language projections are 200 MB of generated code; WRL and the core ABI headers stay.
        if "/cppwinrt/" in low or "/winrt/windows." in low:
            return False
        return low.endswith(HEADER_EXTS)
    if "/lib/" in low:
        if low.endswith("/ucrt/x64/ucrt.lib") or low.endswith("/ucrt/arm64/ucrt.lib"):
            return True
        name, ext = os.path.splitext(low.rsplit("/", 1)[-1])
        return ext == ".lib" and name in SDK_LIBS and ("/um/x64/" in low or "/um/arm64/" in low)
    return False


def run(cmd):
    """Runs a command silently; its output is shown only if it fails."""
    p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    if p.returncode:
        die("`%s` failed:\n%s" % (" ".join(cmd), p.stdout.decode("utf-8", "replace")))


def in_parallel(fn, items, workers=6):
    with ThreadPoolExecutor(workers) as pool:
        return list(pool.map(fn, items))


def fetch(url, sha256=None, step=None):
    """Downloads into the cache (once) and returns the local path."""
    dest = os.path.join(CACHE, sha256.lower() if sha256 else hashlib.sha256(url.encode()).hexdigest())
    if os.path.exists(dest):
        if step:
            step.add(os.path.getsize(dest))
        return dest
    req = urllib.request.Request(url, headers={"User-Agent": "msvc-osx"})
    digest = hashlib.sha256()
    with urllib.request.urlopen(req, timeout=120) as resp, open(dest + ".part", "wb") as f:
        for chunk in iter(lambda: resp.read(1 << 18), b""):
            digest.update(chunk)
            f.write(chunk)
            if step:
                step.add(len(chunk))
    if sha256 and digest.hexdigest() != sha256.lower():
        os.remove(dest + ".part")
        die("checksum mismatch for " + url)
    os.replace(dest + ".part", dest)
    return dest


def fetch_payload(payload, step=None):
    return fetch(payload["url"], payload["sha256"], step)


def safe_join(base, rel):
    dst = os.path.normpath(os.path.join(base, rel))
    if not dst.startswith(base + os.sep):
        die("archive entry escapes the toolchain directory: " + rel)
    os.makedirs(os.path.dirname(dst), exist_ok=True)
    return dst


def extract_vsix(path):
    with zipfile.ZipFile(path) as zf:
        for name in zf.namelist():
            if not name.startswith("Contents/"):
                continue
            rel = urllib.parse.unquote(name[len("Contents/"):])
            if want_vc(rel):
                with zf.open(name) as src, open(safe_join(MSVC_OUT, rel), "wb") as dst:
                    shutil.copyfileobj(src, dst)


def read_msi(sevenzip, path, wanted):
    """Decodes the requested tables of an MSI database into lists of dicts."""
    with tempfile.TemporaryDirectory(dir=CACHE) as tmp:
        subprocess.run([sevenzip, "x", "-y", "-o" + tmp, path, "!_StringPool", "!_StringData", "!_Columns"]
                       + ["!" + t for t in wanted], stdout=subprocess.DEVNULL, check=True)

        def stream(name):
            p = os.path.join(tmp, "!" + name)
            if not os.path.exists(p):
                return b""
            with open(p, "rb") as f:
                return f.read()

        pool, data = stream("_StringPool"), stream("_StringData")
        ref_size = 3 if struct.unpack_from("<H", pool, 2)[0] & 0x8000 else 2
        strings, pos, off = [""], 4, 0
        while pos + 4 <= len(pool):
            size, refs = struct.unpack_from("<HH", pool, pos)
            pos += 4
            if size == 0 and refs:  # long string: the real length follows
                size = struct.unpack_from("<I", pool, pos)[0]
                pos += 4
                strings.append("")
            strings.append(data[off:off + size].decode("utf-8", "replace"))
            off += size

        def width(kind):
            return ref_size if kind & 0x800 else 2 if kind & 0x400 else kind & 0xFF

        def rows(buf, cols):  # tables are stored column by column
            count = len(buf) // sum(width(k) for _, k in cols)
            out, at = [{} for _ in range(count)], 0
            for name, kind in cols:
                w = width(kind)
                for row in out:
                    v = int.from_bytes(buf[at:at + w], "little")
                    row[name] = strings[v] if kind & 0x800 else v
                    at += w
            return out

        schema = {}
        for c in rows(stream("_Columns"), [("table", 0x800), ("num", 2), ("name", 0x800), ("kind", 2)]):
            schema.setdefault(c["table"], []).append((c["num"], c["name"], c["kind"] ^ 0x8000))
        return {t: rows(stream(t), [(n, k) for _, n, k in sorted(schema[t])]) if t in schema else []
                for t in wanted}


def plan_msi(sevenzip, path):
    """Returns (cabinet names, {name inside the cabinets: path in the SDK}) for the files we want."""
    db = read_msi(sevenzip, path, ["Media", "Directory", "Component", "File"])
    dirs = {r["Directory"]: r for r in db["Directory"]}

    def long_name(s):  # [short|]long[:source]
        return s.split(":")[0].split("|")[-1]

    def dir_path(key):
        row = dirs.get(key)
        if not row:
            return ""
        parent = row["Directory_Parent"]
        head = dir_path(parent) if parent != key else ""
        name = long_name(row["DefaultDir"])
        return head if name == "." else head + name + "/"

    comp = {c["Component"]: c["Directory_"] for c in db["Component"]}
    files = {}
    for f in db["File"]:
        rel = dir_path(comp[f["Component_"]]) + long_name(f["FileName"])
        if want_sdk("/" + rel):
            files[f["File"]] = rel
    cabs = [m["Cabinet"].lower() for m in db["Media"] if m["Cabinet"] and m["Cabinet"][0] != "#"]
    return (cabs if files else []), files


def extract_cabs(sevenzip, cabs, files):
    left = dict(files)
    for cab in cabs:
        with tempfile.TemporaryDirectory(dir=CACHE) as tmp:
            run([sevenzip, "x", "-y", "-o" + tmp, cab])
            for name in os.listdir(tmp):
                if name in left:
                    os.replace(os.path.join(tmp, name), safe_join(SDK_OUT, left.pop(name)))
    if left:
        die("%d SDK files are missing from their cabinets" % len(left))


def drop_duplicate_dlls():
    """The x64 and arm64 compilers share identical runtime DLLs; ./msvc falls back to arm64/."""
    for base, _, names in os.walk(os.path.join(MSVC_OUT, "VC", "Tools", "MSVC")):
        if os.path.basename(base) == "x64" and "cl.exe" in names:
            for n in names:
                twin = os.path.join(os.path.dirname(base), "arm64", n)
                p = os.path.join(base, n)
                if n.endswith(".dll") and os.path.exists(twin):
                    with open(p, "rb") as a, open(twin, "rb") as b:
                        same = a.read() == b.read()
                    if same:
                        os.remove(p)


def prune_headers():
    """Keeps the C runtime's headers, SDK_HEADERS, and everything those include."""
    paths, todo = {}, []
    for base, _, files in os.walk(SDK_OUT):
        for f in files:
            if f.lower().endswith(HEADER_EXTS):
                paths.setdefault(f.lower(), []).append(os.path.join(base, f))
                if "/ucrt/" in base.lower() + "/" or os.path.splitext(f.lower())[0] in SDK_HEADERS:
                    todo.append(f.lower())
    keep = set()
    while todo:
        name = todo.pop()
        if name in keep or name not in paths:
            continue
        keep.add(name)
        for path in paths[name]:
            with open(path, encoding="latin-1") as f:
                todo += [os.path.basename(i.replace("\\", "/")).lower()
                         for i in re.findall(r'^\s*#\s*include\s*[<"]([^>"]+)[>"]', f.read(), re.M)]
    for name in set(paths) - keep:
        for path in paths[name]:
            os.remove(path)


def build_crt(arch):
    """Compiles crt/ into the small msvcrt.lib that every /MD program links against."""
    src = os.path.join(ROOT, "crt")
    base = os.path.join(MSVC_OUT, "VC", "Tools", "MSVC")
    lib = os.path.join(base, os.listdir(base)[0], "lib", arch, "msvcrt.lib")
    with tempfile.TemporaryDirectory(dir=CACHE) as tmp:
        objs = [os.path.join(tmp, "crt0.obj")]
        run(["/usr/bin/clang", "-target", CLANG_TARGET[arch], "-c", os.path.join(src, "crt0_%s.S" % arch), "-o", objs[0]])
        for name in CRT_SOURCES:
            objs.append(os.path.join(tmp, name.split(".")[0] + ".obj"))
            cxx = ["/EHsc", "/std:c++20"] if name.endswith(".cpp") else []
            run([MSVC, "cl", "--arch", arch, "/nologo", "/c", "/MD", "/GS-", "/O2"] + cxx
                + ["/Fo" + objs[-1], os.path.join(src, name)])
        run([MSVC, "lib", "/nologo", "/OUT:" + lib] + objs)


def shrink_libs():
    """Drops ARM64EC duplicates, debug info and archive bloat from the import libraries."""
    libs = [os.path.join(b, n) for b, _, names in os.walk(TC) for n in names
            if n.lower().endswith(".lib") and n != "msvcrt.lib"]
    with Step("Slimming import libraries", len(libs), "libs") as step, \
            tempfile.TemporaryDirectory(dir=CACHE) as tmp:
        slim, pack = os.path.join(tmp, "coff_slim"), os.path.join(tmp, "ilib_pack")
        for tool in (slim, pack):
            run(["/usr/bin/clang", "-O2", os.path.join(ROOT, "tools", os.path.basename(tool) + ".c"), "-o", tool])
        algo = os.path.join(tmp, "vector_algo.obj")
        run([MSVC, "cl", "--arch", "x64", "/nologo", "/c", "/MD", "/GS-", "/O2", "/std:c++20",
             "/Fo" + algo, os.path.join(ROOT, "crt", "vector_algo.cpp")])

        def shrink(lib):
            stl = lib.lower().endswith("/x64/msvcprt.lib")
            run([slim, lib] + (["--replace", "vector_algorithms", algo] if stl else []))
            run([pack, lib])
            step.add()

        in_parallel(shrink, libs, os.cpu_count())


def find_sevenzip():
    found = shutil.which("7zz") or shutil.which("7z")
    if not found and shutil.which("brew") and sys.stdin.isatty():
        if input("  7-Zip is needed to unpack the SDK. Install it with Homebrew? [Y/n] ").strip().lower() in ("", "y", "yes"):
            with Step("Installing 7-Zip"):
                run(["brew", "install", "sevenzip"])
            found = shutil.which("7zz")
    return found or die("7-Zip is required: brew install sevenzip")


def confirm_license(terms):
    if os.environ.get("ACCEPT_LICENSE") == "1":
        return
    print("\n  The compiler and SDK are Microsoft software, licensed to you by Microsoft:\n  " + paint("4", terms))
    if not sys.stdin.isatty():
        die("run `make ACCEPT_LICENSE=1` to accept these terms")
    if input("  Do you accept these terms? [y/N] ").strip().lower() not in ("y", "yes"):
        die("license not accepted, nothing installed")
    print()


def install():
    sevenzip = find_sevenzip()
    os.makedirs(CACHE, exist_ok=True)

    with Step("Reading Microsoft's catalog"):
        with open(fetch(CHANNEL_URL)) as f:
            channel = json.load(f)
        entry = next(c for c in channel["channelItems"] if c["id"] == "Microsoft.VisualStudio.Manifests.VisualStudio")
        with open(fetch(entry["payloads"][0]["url"]), encoding="utf-8") as f:
            packages = json.load(f)["packages"]
        by_id = {p["id"].lower(): p for p in packages if p.get("language", "en-US").lower() in ("en-us", "neutral")}
        product = by_id["microsoft.visualstudio.product.buildtools"]
        terms = next(r["license"] for r in product["localizedResources"] if r["language"].lower() == "en-us")
    confirm_license(terms)

    sdk = {pl["fileName"].replace("\\", "/").split("/")[-1].lower(): pl for pl in by_id[SDK_ID.lower()]["payloads"]}
    with Step("Planning the Windows SDK"):
        msis = in_parallel(fetch_payload, [sdk[m.lower()] for m in MSIS])
        plans = [p for p in in_parallel(lambda m: plan_msi(sevenzip, m), msis) if p[1]]

    vsix = [pl for i in VSIX for pl in by_id[i]["payloads"]]
    cabs = [sdk[c] for c in sorted({c for names, _ in plans for c in names})]
    with Step("Downloading MSVC and the SDK", sum(p["size"] for p in vsix + cabs), "bytes") as step:
        paths = in_parallel(lambda p: fetch_payload(p, step), vsix + cabs)
    cab_path = dict(zip([p["sha256"] for p in cabs], paths[len(vsix):]))

    with Step("Unpacking", len(vsix) + len(plans), "packages") as step:
        def unpack(job):
            job()
            step.add()

        in_parallel(unpack, [lambda p=p: extract_vsix(p) for p in paths[:len(vsix)]] + [
            lambda names=names, files=files: extract_cabs(sevenzip, [cab_path[sdk[c]["sha256"]] for c in names], files)
            for names, files in plans], 4)
        drop_duplicate_dlls()
        prune_headers()

    with Step("Building the C runtime"):
        in_parallel(build_crt, ARCHS)
    shrink_libs()

    shutil.rmtree(CACHE)
    open(READY, "w").close()


def main():
    fresh = not os.path.exists(READY)
    if fresh:
        banner()
    if fresh or not os.path.exists(MSVC):
        with Step("Building msvc"):
            run(["make", "-s", "-C", ROOT, "msvc"])
    else:
        run(["make", "-s", "-C", ROOT, "msvc"])
    if fresh:
        install()
    print("\n  %s  Try it:  %s\n" % (paint("1;32", "Ready."), paint("1", "./msvc cl /EHsc /std:c++20 examples/hello.cpp")))


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit("\n  Interrupted. Run `make` again to resume.")

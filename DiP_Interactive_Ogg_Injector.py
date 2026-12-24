#!/usr/bin/env python3
"""DiP Interactive Ogg Live Injector - Windows GUI.

Injects DiP_OggProbe.dll into a user-selected game process. The DLL scans
readable MEM_PRIVATE/MEM_MAPPED memory for CRC-valid Ogg/Vorbis/Theora pages.
It does not patch the target process or hook its APIs.
"""
from __future__ import annotations

import ctypes
from ctypes import wintypes
import os
import platform
import queue
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path
import tkinter as tk
from tkinter import ttk, filedialog, messagebox

APP_TITLE = "DiP Interactive — Ogg Live Injector"
IS_WINDOWS = os.name == "nt"

if IS_WINDOWS:
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
else:
    kernel32 = None

# Toolhelp constants
TH32CS_SNAPPROCESS = 0x00000002
TH32CS_SNAPMODULE = 0x00000008
TH32CS_SNAPMODULE32 = 0x00000010
INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value

# Process access required only to load the chosen probe DLL.
PROCESS_CREATE_THREAD = 0x0002
PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
PROCESS_VM_OPERATION = 0x0008
PROCESS_VM_WRITE = 0x0020
PROCESS_VM_READ = 0x0010
PROCESS_ACCESS = (PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION |
                  PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ)

MEM_COMMIT = 0x1000
MEM_RESERVE = 0x2000
MEM_RELEASE = 0x8000
PAGE_READWRITE = 0x04
WAIT_OBJECT_0 = 0
WAIT_TIMEOUT = 258


class PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("cntUsage", wintypes.DWORD),
        ("th32ProcessID", wintypes.DWORD),
        ("th32DefaultHeapID", ctypes.c_size_t),
        ("th32ModuleID", wintypes.DWORD),
        ("cntThreads", wintypes.DWORD),
        ("th32ParentProcessID", wintypes.DWORD),
        ("pcPriClassBase", wintypes.LONG),
        ("dwFlags", wintypes.DWORD),
        ("szExeFile", wintypes.WCHAR * 260),
    ]


class MODULEENTRY32W(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("th32ModuleID", wintypes.DWORD),
        ("th32ProcessID", wintypes.DWORD),
        ("GlblcntUsage", wintypes.DWORD),
        ("ProccntUsage", wintypes.DWORD),
        ("modBaseAddr", ctypes.POINTER(ctypes.c_ubyte)),
        ("modBaseSize", wintypes.DWORD),
        ("hModule", wintypes.HMODULE),
        ("szModule", wintypes.WCHAR * 256),
        ("szExePath", wintypes.WCHAR * 260),
    ]


class MEMORY_BASIC_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("BaseAddress", ctypes.c_void_p),
        ("AllocationBase", ctypes.c_void_p),
        ("AllocationProtect", wintypes.DWORD),
        ("PartitionId", wintypes.WORD),
        ("RegionSize", ctypes.c_size_t),
        ("State", wintypes.DWORD),
        ("Protect", wintypes.DWORD),
        ("Type", wintypes.DWORD),
    ]


def _configure_winapi() -> None:
    if not IS_WINDOWS:
        return
    kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
    kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    kernel32.Process32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
    kernel32.Process32FirstW.restype = wintypes.BOOL
    kernel32.Process32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
    kernel32.Process32NextW.restype = wintypes.BOOL
    kernel32.Module32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32W)]
    kernel32.Module32FirstW.restype = wintypes.BOOL
    kernel32.Module32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32W)]
    kernel32.Module32NextW.restype = wintypes.BOOL
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL
    kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel32.OpenProcess.restype = wintypes.HANDLE
    kernel32.QueryFullProcessImageNameW.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD)]
    kernel32.QueryFullProcessImageNameW.restype = wintypes.BOOL
    kernel32.VirtualAllocEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t,
                                        wintypes.DWORD, wintypes.DWORD]
    kernel32.VirtualAllocEx.restype = ctypes.c_void_p
    kernel32.WriteProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p,
                                            ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
    kernel32.WriteProcessMemory.restype = wintypes.BOOL
    kernel32.VirtualFreeEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD]
    kernel32.VirtualFreeEx.restype = wintypes.BOOL
    kernel32.CreateRemoteThread.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t,
                                            ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD,
                                            ctypes.POINTER(wintypes.DWORD)]
    kernel32.CreateRemoteThread.restype = wintypes.HANDLE
    kernel32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    kernel32.WaitForSingleObject.restype = wintypes.DWORD
    kernel32.GetExitCodeThread.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
    kernel32.GetExitCodeThread.restype = wintypes.BOOL
    kernel32.GetModuleHandleW.argtypes = [wintypes.LPCWSTR]
    kernel32.GetModuleHandleW.restype = wintypes.HMODULE
    kernel32.GetProcAddress.argtypes = [wintypes.HMODULE, ctypes.c_char_p]
    kernel32.GetProcAddress.restype = ctypes.c_void_p
    kernel32.VirtualQuery.argtypes = [ctypes.c_void_p, ctypes.POINTER(MEMORY_BASIC_INFORMATION), ctypes.c_size_t]
    kernel32.VirtualQuery.restype = ctypes.c_size_t
    kernel32.GetModuleFileNameW.argtypes = [wintypes.HMODULE, wintypes.LPWSTR, wintypes.DWORD]
    kernel32.GetModuleFileNameW.restype = wintypes.DWORD
    kernel32.CreateEventW.argtypes = [ctypes.c_void_p, wintypes.BOOL, wintypes.BOOL, wintypes.LPCWSTR]
    kernel32.CreateEventW.restype = wintypes.HANDLE
    kernel32.ResetEvent.argtypes = [wintypes.HANDLE]
    kernel32.ResetEvent.restype = wintypes.BOOL
    kernel32.SetEvent.argtypes = [wintypes.HANDLE]
    kernel32.SetEvent.restype = wintypes.BOOL


_configure_winapi()


def win_error(prefix: str) -> OSError:
    code = ctypes.get_last_error()
    return OSError(code, f"{prefix}: {ctypes.FormatError(code).strip()}")


def detect_pe_arch(path: str) -> int | None:
    """Return 32 or 64 for a PE file, else None."""
    try:
        with open(path, "rb") as f:
            if f.read(2) != b"MZ":
                return None
            f.seek(0x3C)
            raw = f.read(4)
            if len(raw) != 4:
                return None
            peoff = struct.unpack("<I", raw)[0]
            f.seek(peoff)
            if f.read(4) != b"PE\0\0":
                return None
            machine = struct.unpack("<H", f.read(2))[0]
        if machine == 0x014C:
            return 32
        if machine == 0x8664:
            return 64
        # This project ships x86 and AMD64 builds, not ARM64 builds.
        if machine == 0xAA64:
            return None
    except (OSError, struct.error):
        return None
    return None


def enumerate_processes() -> list[tuple[int, str]]:
    if not IS_WINDOWS:
        return []
    snapshot = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if snapshot == INVALID_HANDLE_VALUE:
        raise win_error("CreateToolhelp32Snapshot failed")
    rows: list[tuple[int, str]] = []
    try:
        entry = PROCESSENTRY32W()
        entry.dwSize = ctypes.sizeof(entry)
        ok = kernel32.Process32FirstW(snapshot, ctypes.byref(entry))
        while ok:
            rows.append((int(entry.th32ProcessID), str(entry.szExeFile)))
            ok = kernel32.Process32NextW(snapshot, ctypes.byref(entry))
    finally:
        kernel32.CloseHandle(snapshot)
    return sorted(rows, key=lambda x: (x[1].lower(), x[0]))


def process_image_path(pid: int) -> str | None:
    # QueryFullProcessImageNameW is independent of the caller's bitness; unlike
    # a Toolhelp module snapshot it also works for a 64-bit GUI inspecting WOW64.
    process = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not process:
        return None
    try:
        buffer = ctypes.create_unicode_buffer(32768)
        size = wintypes.DWORD(len(buffer))
        if kernel32.QueryFullProcessImageNameW(process, 0, buffer, ctypes.byref(size)):
            return buffer.value
    finally:
        kernel32.CloseHandle(process)
    return None


def remote_module_map(pid: int) -> dict[str, int]:
    snapshot = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid)
    if snapshot == INVALID_HANDLE_VALUE:
        raise win_error("Unable to enumerate target modules")
    modules: dict[str, int] = {}
    try:
        module = MODULEENTRY32W()
        module.dwSize = ctypes.sizeof(module)
        ok = kernel32.Module32FirstW(snapshot, ctypes.byref(module))
        while ok:
            modules[str(module.szModule).lower()] = ctypes.cast(module.modBaseAddr, ctypes.c_void_p).value or 0
            ok = kernel32.Module32NextW(snapshot, ctypes.byref(module))
    finally:
        kernel32.CloseHandle(snapshot)
    return modules


def get_local_function_module(function_address: int) -> tuple[str, int]:
    mbi = MEMORY_BASIC_INFORMATION()
    got = kernel32.VirtualQuery(ctypes.c_void_p(function_address), ctypes.byref(mbi), ctypes.sizeof(mbi))
    if not got or not mbi.AllocationBase:
        raise win_error("Cannot resolve LoadLibraryW module")
    base = int(mbi.AllocationBase)
    path_buf = ctypes.create_unicode_buffer(32768)
    n = kernel32.GetModuleFileNameW(wintypes.HMODULE(base), path_buf, len(path_buf))
    if not n:
        raise win_error("GetModuleFileNameW failed")
    return Path(path_buf.value).name.lower(), base


def _matching_arch_dll(dll_path: str, target_arch: int) -> str:
    """Return a DLL built for target_arch, searching the paired VS output folder."""
    selected = Path(dll_path).expanduser().resolve()
    if not selected.is_file():
        raise FileNotFoundError(f"Probe DLL not found: {selected}")
    selected_arch = detect_pe_arch(str(selected))
    if selected_arch == target_arch:
        return str(selected)

    platform_dir = "Win32" if target_arch == 32 else "x64"
    candidates: list[Path] = []
    # Standard solution output: <root>/bin/Win32|x64/Release/<dll>.
    for ancestor in selected.parents:
        if ancestor.name.lower() in ("win32", "x64", "x86", "amd64"):
            relative = selected.relative_to(ancestor)
            candidates.append(ancestor.parent / platform_dir / relative)
    # Also support a flat pair named DiP_OggProbe_x86.dll / _x64.dll.
    suffix = "x86" if target_arch == 32 else "x64"
    candidates.extend([
        selected.with_name(f"{selected.stem}_{suffix}{selected.suffix}"),
        selected.parent / platform_dir / selected.name,
    ])
    for candidate in candidates:
        if candidate.is_file() and detect_pe_arch(str(candidate)) == target_arch:
            return str(candidate.resolve())

    detail = f"Selected DLL is {selected_arch or 'unknown'}-bit; target is {target_arch}-bit."
    raise RuntimeError(
        detail + " Build or select the matching DiP_OggProbe.dll. "
        f"Expected a {platform_dir} build (for example bin\\{platform_dir}\\Release\\DiP_OggProbe.dll)."
    )


def _find_arch_helper(dll_path: str, target_arch: int) -> str:
    """Find the native helper used when Python's bitness differs from the game."""
    dll = Path(dll_path).resolve()
    platform_dir = "Win32" if target_arch == 32 else "x64"
    base = Path(__file__).resolve().parent
    candidates = [
        dll.parent / "DiP_InjectorHelper.exe",
        dll.parent / f"DiP_InjectorHelper_{'x86' if target_arch == 32 else 'x64'}.exe",
        base / "bin" / platform_dir / "Release" / "DiP_InjectorHelper.exe",
        base / "bin" / platform_dir / "Debug" / "DiP_InjectorHelper.exe",
        base / "helpers" / ("x86" if target_arch == 32 else "x64") / "DiP_InjectorHelper.exe",
    ]
    seen: set[str] = set()
    for candidate in candidates:
        key = str(candidate).lower()
        if key in seen:
            continue
        seen.add(key)
        if candidate.is_file() and detect_pe_arch(str(candidate)) == target_arch:
            return str(candidate.resolve())
    raise RuntimeError(
        f"Python is {ctypes.sizeof(ctypes.c_void_p) * 8}-bit but the target is {target_arch}-bit. "
        f"The injector needs the native {platform_dir} DiP_InjectorHelper.exe. "
        "Build the Visual Studio solution for that platform; Python itself can remain 64-bit."
    )


def _inject_with_native_helper(pid: int, dll_path: str, target_arch: int) -> int:
    helper = _find_arch_helper(dll_path, target_arch)
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    result = subprocess.run(
        [helper, str(pid), str(Path(dll_path).resolve())],
        cwd=str(Path(helper).parent),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
        creationflags=flags,
        check=False,
    )
    if result.returncode != 0:
        details = (result.stderr or result.stdout or "No diagnostic output from native helper.").strip()
        raise RuntimeError(f"{target_arch}-bit injection helper failed (exit {result.returncode}):\n{details}")
    if "LOAD_OK=1" not in result.stdout:
        details = (result.stderr or result.stdout or "Helper did not confirm DLL loading.").strip()
        raise RuntimeError(f"Native helper did not confirm successful loading:\n{details}")
    return 1  # Helper verifies the DLL in the target module list; handle value is not needed by the GUI.


def inject_probe(pid: int, dll_path: str, output_dir: str, interval_ms: int) -> tuple[int, wintypes.HANDLE, str]:
    target_path = process_image_path(pid)
    target_arch = detect_pe_arch(target_path) if target_path else None
    if target_arch not in (32, 64):
        raise RuntimeError("Could not determine target executable architecture (PE32 / PE32+).")

    dll_path = _matching_arch_dll(dll_path, target_arch)
    dll_arch = detect_pe_arch(dll_path)
    if dll_arch != target_arch:
        raise RuntimeError(f"Architecture mismatch after DLL selection: target={target_arch}-bit, DLL={dll_arch}-bit.")

    output_dir = str(Path(output_dir).expanduser().resolve())
    Path(output_dir).mkdir(parents=True, exist_ok=True)
    dll_dir = str(Path(dll_path).parent)
    ini_path = Path(dll_dir) / "DiP_OggProbe.ini"
    ini_text = ("[DiP]\r\n" + f"OutputDir={output_dir}\r\n" + f"IntervalMs={int(interval_ms)}\r\n")
    ini_path.write_text(ini_text, encoding="utf-16")

    event_name = f"Local\\DiPOggProbe_Stop_{pid}"
    event_handle = kernel32.CreateEventW(None, True, False, event_name)
    if not event_handle:
        raise win_error("CreateEventW failed")
    kernel32.ResetEvent(event_handle)

    try:
        injector_arch = ctypes.sizeof(ctypes.c_void_p) * 8
        if injector_arch != target_arch:
            # A native helper performs the remote LoadLibrary call with matching pointer sizes.
            module = _inject_with_native_helper(pid, dll_path, target_arch)
        else:
            process = kernel32.OpenProcess(PROCESS_ACCESS, False, pid)
            if not process:
                raise win_error("OpenProcess failed")
            remote_mem = None
            thread = None
            try:
                encoded_path = dll_path.encode("utf-16le") + b"\x00\x00"
                remote_mem = kernel32.VirtualAllocEx(process, None, len(encoded_path), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE)
                if not remote_mem:
                    raise win_error("VirtualAllocEx failed")
                local_buf = ctypes.create_string_buffer(encoded_path)
                written = ctypes.c_size_t(0)
                if not kernel32.WriteProcessMemory(process, remote_mem, local_buf, len(encoded_path), ctypes.byref(written)) or written.value != len(encoded_path):
                    raise win_error("WriteProcessMemory failed")

                local_kernel = kernel32.GetModuleHandleW("kernel32.dll")
                if not local_kernel:
                    raise win_error("GetModuleHandleW(kernel32.dll) failed")
                load_library = kernel32.GetProcAddress(local_kernel, b"LoadLibraryW")
                if not load_library:
                    raise win_error("GetProcAddress(LoadLibraryW) failed")
                local_module_name, local_module_base = get_local_function_module(int(load_library))
                modules = remote_module_map(pid)
                remote_module_base = modules.get(local_module_name)
                if not remote_module_base:
                    raise RuntimeError(f"Target process does not expose {local_module_name}; cannot resolve remote LoadLibraryW safely.")
                remote_load_library = remote_module_base + (int(load_library) - local_module_base)

                thread_id = wintypes.DWORD(0)
                thread = kernel32.CreateRemoteThread(process, None, 0, ctypes.c_void_p(remote_load_library),
                                                     remote_mem, 0, ctypes.byref(thread_id))
                if not thread:
                    raise win_error("CreateRemoteThread failed")
                wait = kernel32.WaitForSingleObject(thread, 15000)
                if wait == WAIT_TIMEOUT:
                    raise TimeoutError("Remote LoadLibraryW thread did not finish within 15 seconds.")
                if wait != WAIT_OBJECT_0:
                    raise win_error("WaitForSingleObject failed")
                # Enumerate modules after the remote thread completes. This also
                # avoids relying on GetExitCodeThread's 32-bit DWORD when running
                # a 64-bit injector (a 64-bit HMODULE can be wider than DWORD).
                modules_after = remote_module_map(pid)
                dll_name = Path(dll_path).name.lower()
                module = modules_after.get(dll_name, 0)
                if not module:
                    raise RuntimeError("LoadLibraryW completed but the probe DLL was not found in the target module list.")
            finally:
                if thread:
                    kernel32.CloseHandle(thread)
                if remote_mem:
                    kernel32.VirtualFreeEx(process, remote_mem, 0, MEM_RELEASE)
                kernel32.CloseHandle(process)

        log_path = str(Path(output_dir) / f"DiP_OggProbe_{pid}.log")
        return module, event_handle, log_path
    except Exception:
        # If the DLL happened to load before a later confirmation error, signal
        # its named stop event before releasing our handle.
        try:
            kernel32.SetEvent(event_handle)
        finally:
            kernel32.CloseHandle(event_handle)
        raise


class InjectorApp:
    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title(APP_TITLE)
        self.root.geometry("940x700")
        self.root.minsize(820, 600)
        self.messages: queue.Queue[str] = queue.Queue()
        self.events: dict[int, wintypes.HANDLE] = {}
        self.current_pid: int | None = None
        self.current_log_path: str | None = None
        self.log_position = 0
        self.launch_process: subprocess.Popen | None = None

        base = Path(__file__).resolve().parent
        self.exe_var = tk.StringVar()
        if (base / "DiP_OggProbe_VS2022" / "DiP_OggProbe.sln").is_file():
            solution_dir = base / "DiP_OggProbe_VS2022"
        elif (base / "DiP_OggProbe.sln").is_file():
            solution_dir = base
        else:
            solution_dir = base
        expected_dll = solution_dir / "bin" / "Win32" / "Release" / "DiP_OggProbe.dll"
        self.dll_var = tk.StringVar(value=str(expected_dll))
        self.out_var = tk.StringVar(value=str(Path.home() / "Desktop" / "DiP_Ogg_Dump"))
        self.interval_var = tk.StringVar(value="1000")
        self.status_var = tk.StringVar(value="Select the game process or launch the EXE.")
        self._build_ui()
        self.refresh_processes()
        self.root.after(350, self._drain_messages)
        self.root.after(650, self._tail_log)

    def _build_ui(self):
        outer = ttk.Frame(self.root, padding=12)
        outer.pack(fill="both", expand=True)
        ttk.Label(outer, text="DiP Interactive — Ogg Runtime Ripper", font=("Segoe UI", 16, "bold")).pack(anchor="w")
        ttk.Label(outer, text="Supports 32-bit and 64-bit games with matching probe DLLs. A native x86/x64 helper handles cross-bitness injection, so Python can remain 64-bit.", wraplength=880).pack(anchor="w", pady=(2, 12))

        files = ttk.LabelFrame(outer, text="Target and output", padding=10)
        files.pack(fill="x", pady=(0, 10))
        self._path_row(files, "Game EXE", self.exe_var, self.browse_exe, row=0)
        self._path_row(files, "Probe DLL", self.dll_var, self.browse_dll, row=1)
        self._path_row(files, "Output", self.out_var, self.browse_output, row=2)
        opts = ttk.Frame(files)
        opts.grid(row=3, column=1, sticky="w", pady=(8, 0))
        ttk.Label(opts, text="Scan interval (ms):").pack(side="left")
        ttk.Entry(opts, textvariable=self.interval_var, width=9).pack(side="left", padx=(6, 18))
        ttk.Label(opts, text="Default: 1000 ms").pack(side="left")
        files.columnconfigure(1, weight=1)

        proc_frame = ttk.LabelFrame(outer, text="Running processes", padding=8)
        proc_frame.pack(fill="both", expand=True, pady=(0, 10))
        columns = ("pid", "image", "arch", "path")
        self.tree = ttk.Treeview(proc_frame, columns=columns, show="headings", height=8, selectmode="browse")
        self.tree.heading("pid", text="PID")
        self.tree.heading("image", text="Process")
        self.tree.heading("arch", text="Architecture")
        self.tree.heading("path", text="Executable path")
        self.tree.column("pid", width=75, stretch=False)
        self.tree.column("image", width=170, stretch=False)
        self.tree.column("arch", width=90, stretch=False)
        self.tree.column("path", width=500, stretch=True)
        yscroll = ttk.Scrollbar(proc_frame, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=yscroll.set)
        self.tree.pack(side="left", fill="both", expand=True)
        yscroll.pack(side="right", fill="y")
        self.tree.bind("<Double-1>", lambda _e: self.inject_selected())

        actions = ttk.Frame(outer)
        actions.pack(fill="x", pady=(0, 10))
        ttk.Button(actions, text="Refresh processes", command=self.refresh_processes).pack(side="left")
        ttk.Button(actions, text="Launch + inject", command=self.launch_and_inject).pack(side="left", padx=6)
        ttk.Button(actions, text="Inject into selected", command=self.inject_selected).pack(side="left")
        ttk.Button(actions, text="Stop probe", command=self.stop_probe).pack(side="left", padx=6)
        ttk.Button(actions, text="Open output", command=self.open_output).pack(side="right")

        status = ttk.Frame(outer)
        status.pack(fill="x", pady=(0, 6))
        ttk.Label(status, textvariable=self.status_var).pack(side="left", fill="x", expand=True)
        self.progress = ttk.Progressbar(status, mode="indeterminate", length=130)
        self.progress.pack(side="right")

        log_frame = ttk.LabelFrame(outer, text="Injector / probe log", padding=6)
        log_frame.pack(fill="both", expand=True)
        self.log_box = tk.Text(log_frame, height=10, wrap="word", state="disabled", font=("Consolas", 9))
        log_scroll = ttk.Scrollbar(log_frame, orient="vertical", command=self.log_box.yview)
        self.log_box.configure(yscrollcommand=log_scroll.set)
        self.log_box.pack(side="left", fill="both", expand=True)
        log_scroll.pack(side="right", fill="y")
        self._append_log("Ready. Python may be 32-bit or 64-bit. Build matching Win32 and x64 probe DLLs; the native helper bridges cross-bitness injection.")

    def _path_row(self, parent, label, variable, command, row):
        ttk.Label(parent, text=label, width=12).grid(row=row, column=0, sticky="w", pady=3)
        ttk.Entry(parent, textvariable=variable).grid(row=row, column=1, sticky="ew", pady=3, padx=(4, 6))
        ttk.Button(parent, text="Browse...", command=command).grid(row=row, column=2, pady=3)

    def browse_exe(self):
        path = filedialog.askopenfilename(title="Choose game executable", filetypes=[("Windows executable", "*.exe"), ("All files", "*.*")])
        if path:
            self.exe_var.set(path)

    def browse_dll(self):
        path = filedialog.askopenfilename(title="Choose Ogg probe DLL", filetypes=[("DLL", "*.dll"), ("All files", "*.*")])
        if path:
            self.dll_var.set(path)

    def browse_output(self):
        path = filedialog.askdirectory(title="Choose Ogg dump folder")
        if path:
            self.out_var.set(path)

    def _append_log(self, message: str):
        self.log_box.configure(state="normal")
        self.log_box.insert("end", message.rstrip() + "\n")
        self.log_box.see("end")
        self.log_box.configure(state="disabled")

    def refresh_processes(self):
        if not IS_WINDOWS:
            return
        try:
            rows = enumerate_processes()
            self.tree.delete(*self.tree.get_children())
            for pid, name in rows:
                path = process_image_path(pid) or ""
                arch = f"{detect_pe_arch(path)}-bit" if path and detect_pe_arch(path) else "Unknown"
                self.tree.insert("", "end", iid=str(pid), values=(pid, name, arch, path))
            self.status_var.set(f"Found {len(rows)} running processes.")
        except Exception as exc:
            self._append_log(f"[ERROR] Process refresh failed: {exc}")

    def selected_pid(self) -> int | None:
        selection = self.tree.selection()
        if not selection:
            return None
        try:
            return int(selection[0])
        except ValueError:
            return None

    def _interval(self) -> int:
        try:
            value = int(self.interval_var.get())
        except ValueError:
            raise ValueError("Scan interval must be a whole number of milliseconds.")
        if not 250 <= value <= 10000:
            raise ValueError("Scan interval must be between 250 and 10000 ms.")
        return value

    def inject_selected(self):
        pid = self.selected_pid()
        if pid is None:
            messagebox.showwarning(APP_TITLE, "Select a running process first.")
            return
        self._start_injection(pid)

    def launch_and_inject(self):
        exe = self.exe_var.get().strip()
        dll_path = self.dll_var.get().strip()
        output_dir = self.out_var.get().strip()
        try:
            interval = self._interval()
            if not exe or not Path(exe).is_file():
                raise ValueError("Choose a valid game EXE first.")
            arch = detect_pe_arch(exe)
            if arch is None:
                raise ValueError("The selected file is not a supported PE executable.")
        except Exception as exc:
            messagebox.showerror(APP_TITLE, str(exc))
            return
        def worker():
            try:
                proc = subprocess.Popen([exe], cwd=str(Path(exe).parent))
                self.launch_process = proc
                self.messages.put(f"Launched {Path(exe).name} (PID {proc.pid}, {arch}-bit).")
                # Give Windows a moment to initialise the main module.
                for _ in range(20):
                    if proc.poll() is not None:
                        raise RuntimeError("The game exited before the probe could be injected.")
                    if process_image_path(proc.pid):
                        break
                    time.sleep(0.15)
                self._do_injection(proc.pid, dll_path, output_dir, interval)
            except Exception as exc:
                self.messages.put(f"[ERROR] Launch/inject failed: {exc}")
            finally:
                self.messages.put("__DONE__")
        self.progress.start(12)
        self.status_var.set("Launching game and injecting probe...")
        threading.Thread(target=worker, daemon=True).start()

    def _start_injection(self, pid: int):
        try:
            interval = self._interval()
            dll_path = self.dll_var.get().strip()
            output_dir = self.out_var.get().strip()
        except Exception as exc:
            messagebox.showerror(APP_TITLE, str(exc))
            return
        def worker():
            try:
                self._do_injection(pid, dll_path, output_dir, interval)
            except Exception as exc:
                self.messages.put(f"[ERROR] Injection failed: {exc}")
            finally:
                self.messages.put("__DONE__")
        self.progress.start(12)
        self.status_var.set(f"Injecting into PID {pid}...")
        threading.Thread(target=worker, daemon=True).start()

    def _do_injection(self, pid: int, dll_path: str, output_dir: str, interval: int):
        if pid in self.events:
            raise RuntimeError("A probe is already tracked for this PID. Stop it first, or restart the game before injecting again.")
        module, event_handle, log_path = inject_probe(pid, dll_path, output_dir, interval)
        self.events[pid] = event_handle
        self.current_pid = pid
        self.current_log_path = log_path
        self.log_position = 0
        self.messages.put(f"Probe DLL successfully loaded into PID {pid} (status={module}). Python/game bitness mismatch is handled by the native helper when required.")
        self.messages.put(f"Output folder: {output_dir}")
        self.messages.put(f"Probe log: {log_path}")
        self.messages.put("Probe scan interval uses your selected setting. Large process memory spaces can take longer than one pass.")

    def stop_probe(self):
        if self.current_pid is None or self.current_pid not in self.events:
            self._append_log("No active probe event is being tracked by this GUI.")
            return
        handle = self.events.pop(self.current_pid)
        if kernel32.SetEvent(handle):
            self._append_log(f"Stop signal sent to probe in PID {self.current_pid}. The DLL stays loaded until the game exits.")
        else:
            self._append_log(f"[ERROR] Could not signal probe: {win_error('SetEvent')}")
        kernel32.CloseHandle(handle)
        self.status_var.set("Stop signal sent.")

    def open_output(self):
        path = self.out_var.get().strip()
        try:
            Path(path).mkdir(parents=True, exist_ok=True)
            os.startfile(path)
        except Exception as exc:
            messagebox.showerror(APP_TITLE, str(exc))

    def _drain_messages(self):
        try:
            while True:
                msg = self.messages.get_nowait()
                if msg == "__DONE__":
                    self.progress.stop()
                    self.refresh_processes()
                    if self.current_pid:
                        self.status_var.set(f"Probe attached to PID {self.current_pid}.")
                    else:
                        self.status_var.set("Ready.")
                else:
                    self._append_log(msg)
        except queue.Empty:
            pass
        self.root.after(350, self._drain_messages)

    def _tail_log(self):
        path = self.current_log_path
        if path and Path(path).is_file():
            try:
                with open(path, "rb") as f:
                    f.seek(self.log_position)
                    chunk = f.read()
                    self.log_position = f.tell()
                if chunk:
                    text = chunk.decode("utf-8", errors="replace")
                    for line in text.splitlines():
                        self._append_log("[PROBE] " + line)
            except OSError:
                pass
        self.root.after(650, self._tail_log)

    def on_close(self):
        for handle in list(self.events.values()):
            try:
                kernel32.SetEvent(handle)
                kernel32.CloseHandle(handle)
            except Exception:
                pass
        self.events.clear()
        self.root.destroy()


def main():
    if not IS_WINDOWS:
        print("This application runs on Windows only.")
        return 2
    root = tk.Tk()
    app = InjectorApp(root)
    root.protocol("WM_DELETE_WINDOW", app.on_close)
    root.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

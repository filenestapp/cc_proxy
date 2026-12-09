"""Launch the signed desktop using the isolated runner's normal user token."""

import ctypes
from ctypes import wintypes as w
import os
import subprocess


class StartupInfo(ctypes.Structure):
    _fields_ = [("cb", w.DWORD), ("reserved", w.LPWSTR), ("desktop", w.LPWSTR), ("title", w.LPWSTR),
                ("x", w.DWORD), ("y", w.DWORD), ("xsize", w.DWORD), ("ysize", w.DWORD),
                ("xchars", w.DWORD), ("ychars", w.DWORD), ("fill", w.DWORD), ("flags", w.DWORD),
                ("show", w.WORD), ("reserved_bytes", w.WORD), ("reserved2", ctypes.c_void_p),
                ("stdin", w.HANDLE), ("stdout", w.HANDLE), ("stderr", w.HANDLE)]


class ProcessInfo(ctypes.Structure):
    _fields_ = [("process", w.HANDLE), ("thread", w.HANDLE), ("pid", w.DWORD), ("threadid", w.DWORD)]


kernel = ctypes.WinDLL("kernel32", use_last_error=True)
security = ctypes.WinDLL("advapi32", use_last_error=True)
kernel.GetCurrentProcess.restype = w.HANDLE
kernel.CloseHandle.argtypes = [w.HANDLE]
kernel.GetExitCodeProcess.argtypes = [w.HANDLE, ctypes.POINTER(w.DWORD)]
kernel.TerminateProcess.argtypes = [w.HANDLE, w.UINT]
kernel.WaitForSingleObject.argtypes = [w.HANDLE, w.DWORD]
security.OpenProcessToken.argtypes = [w.HANDLE, w.DWORD, ctypes.POINTER(w.HANDLE)]
security.GetTokenInformation.argtypes = [w.HANDLE, w.DWORD, ctypes.c_void_p, w.DWORD, ctypes.POINTER(w.DWORD)]
security.DuplicateTokenEx.argtypes = [w.HANDLE, w.DWORD, ctypes.c_void_p, w.DWORD, w.DWORD, ctypes.POINTER(w.HANDLE)]
security.CreateRestrictedToken.argtypes = [w.HANDLE, w.DWORD, w.DWORD, ctypes.c_void_p,
                                           w.DWORD, ctypes.c_void_p, w.DWORD, ctypes.c_void_p, ctypes.POINTER(w.HANDLE)]
security.CreateProcessAsUserW.argtypes = [w.HANDLE, w.LPCWSTR, w.LPWSTR, ctypes.c_void_p, ctypes.c_void_p,
                                          w.BOOL, w.DWORD, ctypes.c_void_p, w.LPCWSTR,
                                          ctypes.POINTER(StartupInfo), ctypes.POINTER(ProcessInfo)]
security.CreateProcessWithTokenW.argtypes = [w.HANDLE, w.DWORD, w.LPCWSTR, w.LPWSTR, w.DWORD, ctypes.c_void_p,
                                            w.LPCWSTR, ctypes.POINTER(StartupInfo), ctypes.POINTER(ProcessInfo)]


class DesktopHandle:
    def __init__(self, handle, pid):
        self.handle = handle
        self.pid = pid

    def poll(self):
        code = w.DWORD()
        if not kernel.GetExitCodeProcess(self.handle, ctypes.byref(code)):
            raise ctypes.WinError(ctypes.get_last_error())
        return None if code.value == 259 else code.value

    def terminate(self):
        kernel.TerminateProcess(self.handle, 1)

    def wait(self, timeout):
        wait = kernel.WaitForSingleObject(self.handle, int(timeout*1000))
        if wait != 0:
            raise TimeoutError("the test desktop process did not terminate")
        return self.poll()


def start_desktop(executable, env):
    if not ctypes.windll.shell32.IsUserAnAdmin():
        return subprocess.Popen([str(executable)], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    current, linked, primary = w.HANDLE(), w.HANDLE(), w.HANDLE()
    length = w.DWORD()
    restricted = False
    try:
        if not security.OpenProcessToken(kernel.GetCurrentProcess(), 0x0008 | 0x0002 | 0x0001, ctypes.byref(current)):
            raise ctypes.WinError(ctypes.get_last_error())
        if security.GetTokenInformation(current, 19, ctypes.byref(linked), ctypes.sizeof(linked), ctypes.byref(length)):
            if not security.DuplicateTokenEx(linked, 0x02000000, None, 2, 1, ctypes.byref(primary)):
                raise ctypes.WinError(ctypes.get_last_error())
        else:
            # The hosted job token can lack a linked logon. Use Windows' local limited token for the frontend.
            # The test launcher has separately started the signed, privileged tunnel supervisor.
            restricted = True
            if not security.CreateRestrictedToken(current, 4, 0, None, 0, None, 0, None, ctypes.byref(primary)):
                raise ctypes.WinError(ctypes.get_last_error())
        environment = ctypes.create_unicode_buffer("\0".join(f"{key}={value}" for key, value in sorted(env.items())) + "\0\0")
        startup = StartupInfo()
        startup.cb = ctypes.sizeof(startup)
        startup.desktop = "winsta0\\default"
        process = ProcessInfo()
        command = ctypes.create_unicode_buffer(subprocess.list2cmdline([str(executable)]))
        if restricted:
            started = security.CreateProcessAsUserW(primary, str(executable), command, None, None, False, 0x400,
                                                    environment, None, ctypes.byref(startup), ctypes.byref(process))
        else:
            started = security.CreateProcessWithTokenW(primary, 0, str(executable), command, 0x400, environment,
                                                       None, ctypes.byref(startup), ctypes.byref(process))
        if not started:
            raise ctypes.WinError(ctypes.get_last_error())
        kernel.CloseHandle(process.thread)
        return DesktopHandle(process.process, process.pid)
    finally:
        for handle in (primary, linked, current):
            if handle:
                kernel.CloseHandle(handle)

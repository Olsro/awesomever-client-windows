"""Current-user Windows ACLs and DPAPI; never fall back to plaintext."""
import ctypes
import os


def private_directory(path):
    path.mkdir(mode=0o700, exist_ok=False)
    protect_path(path)


def protect_path(path):
    if os.name != 'nt':
        path.chmod(0o700 if path.is_dir() else 0o600)
        return
    # Protect inheritance before writing any credential. Permit this Windows
    # token's SID and SYSTEM only; environment usernames are not authorities.
    from ctypes import wintypes as w
    adv = ctypes.WinDLL('advapi32', use_last_error=True)
    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    kernel.GetCurrentProcess.restype = w.HANDLE
    kernel.CloseHandle.argtypes = [w.HANDLE]
    kernel.LocalFree.argtypes = [ctypes.c_void_p]
    adv.OpenProcessToken.argtypes = [w.HANDLE, w.DWORD, ctypes.POINTER(w.HANDLE)]
    adv.GetTokenInformation.argtypes = [w.HANDLE, ctypes.c_int, ctypes.c_void_p, w.DWORD, ctypes.POINTER(w.DWORD)]
    adv.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(w.LPWSTR)]
    adv.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [w.LPCWSTR, w.DWORD, ctypes.POINTER(ctypes.c_void_p), ctypes.c_void_p]
    adv.GetSecurityDescriptorDacl.argtypes = [ctypes.c_void_p, ctypes.POINTER(w.BOOL), ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(w.BOOL)]
    adv.SetNamedSecurityInfoW.argtypes = [w.LPWSTR, ctypes.c_int, w.DWORD, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]
    token = w.HANDLE(); sid_text = w.LPWSTR(); descriptor = ctypes.c_void_p()
    try:
        if not adv.OpenProcessToken(kernel.GetCurrentProcess(), 8, ctypes.byref(token)):
            raise RuntimeError('Cannot protect client directory')
        size = w.DWORD()
        adv.GetTokenInformation(token, 1, None, 0, ctypes.byref(size))
        buffer = ctypes.create_string_buffer(size.value)
        if not adv.GetTokenInformation(token, 1, buffer, size, ctypes.byref(size)):
            raise RuntimeError('Cannot inspect client token')
        sid = ctypes.cast(buffer, ctypes.POINTER(ctypes.c_void_p))[0]
        if not adv.ConvertSidToStringSidW(sid, ctypes.byref(sid_text)):
            raise RuntimeError('Cannot inspect client SID')
        sddl = 'D:P(A;;FA;;;SY)(A;;FA;;;' + sid_text.value + ')'
        if not adv.ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, 1, ctypes.byref(descriptor), None):
            raise RuntimeError('Cannot construct private client ACL')
        present = w.BOOL(); defaulted = w.BOOL(); dacl = ctypes.c_void_p()
        if not adv.GetSecurityDescriptorDacl(descriptor, ctypes.byref(present), ctypes.byref(dacl), ctypes.byref(defaulted)) or not present.value:
            raise RuntimeError('Cannot inspect private ACL')
        if adv.SetNamedSecurityInfoW(str(path), 1, 1 | 4 | 0x80000000, sid, None, dacl, None):
            raise RuntimeError('Cannot apply private client ACL')
    finally:
        if descriptor: kernel.LocalFree(descriptor)
        if sid_text: kernel.LocalFree(ctypes.cast(sid_text, ctypes.c_void_p))
        if token: kernel.CloseHandle(token)


def dpapi_protect(data):
    if os.name != 'nt':
        raise OSError('Windows CurrentUser DPAPI is required')
    from ctypes import wintypes as w
    class Blob(ctypes.Structure):
        _fields_ = [('size', w.DWORD), ('data', ctypes.POINTER(ctypes.c_ubyte))]
    crypto = ctypes.WinDLL('crypt32', use_last_error=True)
    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    crypto.CryptProtectData.argtypes = [ctypes.POINTER(Blob), w.LPCWSTR, ctypes.POINTER(Blob),
                                       ctypes.c_void_p, ctypes.c_void_p, w.DWORD, ctypes.POINTER(Blob)]
    crypto.CryptProtectData.restype = w.BOOL
    kernel.LocalFree.argtypes = [ctypes.c_void_p]
    buffer = ctypes.create_string_buffer(data)
    plain = Blob(len(data), ctypes.cast(buffer, ctypes.POINTER(ctypes.c_ubyte)))
    encrypted = Blob()
    try:
        # UI_FORBIDDEN, deliberately no LOCAL_MACHINE flag.
        if not crypto.CryptProtectData(ctypes.byref(plain), None, None, None, None, 1, ctypes.byref(encrypted)):
            raise OSError('Cannot protect the private client identity')
        return ctypes.string_at(encrypted.data, encrypted.size)
    finally:
        ctypes.memset(buffer, 0, len(buffer))
        if encrypted.data:
            kernel.LocalFree(encrypted.data)


def publish_private(path, data):
    """Protect staging before writing; a failed rename preserves the previous file."""
    stage = path.with_name(path.name + '.stage')
    stage.unlink(missing_ok=True)
    try:
        with stage.open('xb') as stream:
            protect_path(stage)
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        stage.replace(path)
    finally:
        stage.unlink(missing_ok=True)

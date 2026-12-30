"""Synchronous Windows directory watches shared by the manual test drivers."""
import ctypes as c
import threading
import time
from contextlib import contextmanager

if not __debug__:
    raise RuntimeError("Run without -O: these checks require assertions.")

kernel = c.WinDLL("kernel32", use_last_error=True)
kernel.CreateFileW.restype = c.c_void_p
WAIT_TIMEOUT = 258


@contextmanager
def pending_watches(directory, count):
    """Lend the pending watch handles until the caller exits the context."""
    active = []
    errors = []

    def watch(handle):
        buffer = (c.c_uint32 * 1024)()
        size = c.c_uint32()
        if not kernel.ReadDirectoryChangesW(
            handle, buffer, c.sizeof(buffer), False, 1, c.byref(size), None, None
        ):
            errors.append(c.WinError(c.get_last_error()))

    try:
        for _ in range(count):
            # FILE_LIST_DIRECTORY, share all, OPEN_EXISTING, BACKUP_SEMANTICS.
            handle = c.c_void_p(kernel.CreateFileW(str(directory), 1, 7, None, 3, 0x02000000, None))
            if handle.value == c.c_void_p(-1).value:
                raise c.WinError(c.get_last_error())
            thread = threading.Thread(target=watch, args=(handle,), daemon=True)
            try:
                thread.start()
            except RuntimeError:
                kernel.CloseHandle(handle)
                raise
            active.append((handle, thread))

        def pending():
            return all(kernel.WaitForSingleObject(h, 0) == WAIT_TIMEOUT for h, _ in active)

        deadline = time.monotonic() + 5
        while not pending():
            if errors or time.monotonic() >= deadline:
                raise RuntimeError("Directory watches did not become pending", errors)
            time.sleep(0.01)
        yield tuple(handle for handle, _ in active)
        if not pending():
            raise RuntimeError("Watch ended before the scan finished")
    finally:
        (directory / "wake").touch(exist_ok=False)
        deadline = time.monotonic() + 5
        for handle, thread in active:
            thread.join(max(0, deadline - time.monotonic()))
            if thread.is_alive():
                errors.append("Watch did not stop")
            else:
                kernel.CloseHandle(handle)
        if errors:
            raise RuntimeError("Directory watch failed", errors)

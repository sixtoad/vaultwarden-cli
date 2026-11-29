"""Post one mouse-moved event at the pointer's current position.

The disposable GUI guest locks its screen after 20 minutes without HID input,
and a power assertion (caffeinate -u) does not reset that timer. A locked
screen keeps loginwindow in front, so the packaged foreground checks fail.
This event resets HID idle time without moving the pointer. Remove it once the
guest template has its screen lock turned off (#99).
"""
import ctypes
import ctypes.util


class Point(ctypes.Structure):
    _fields_ = [('x', ctypes.c_double), ('y', ctypes.c_double)]


MOUSE_MOVED = 5
HID_EVENT_TAP = 0

cg = ctypes.cdll.LoadLibrary(ctypes.util.find_library('ApplicationServices'))
cg.CGEventCreate.restype = ctypes.c_void_p
cg.CGEventCreate.argtypes = [ctypes.c_void_p]
cg.CGEventGetLocation.restype = Point
cg.CGEventGetLocation.argtypes = [ctypes.c_void_p]
cg.CGEventCreateMouseEvent.restype = ctypes.c_void_p
cg.CGEventCreateMouseEvent.argtypes = [ctypes.c_void_p, ctypes.c_uint32, Point, ctypes.c_uint32]
cg.CGEventPost.argtypes = [ctypes.c_uint32, ctypes.c_void_p]
cg.CFRelease.argtypes = [ctypes.c_void_p]

current = cg.CGEventCreate(None)
if not current:
    raise SystemExit('no event source: is a GUI session running?')
event = cg.CGEventCreateMouseEvent(None, MOUSE_MOVED, cg.CGEventGetLocation(current), 0)
cg.CFRelease(current)
if not event:
    raise SystemExit('could not create the mouse event')
cg.CGEventPost(HID_EVENT_TAP, event)
cg.CFRelease(event)

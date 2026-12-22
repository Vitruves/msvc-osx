"""Terminal progress display: animated on a TTY, one plain line per step everywhere else."""
import os
import sys
import threading
import time

TTY = sys.stdout.isatty() and os.environ.get("TERM") != "dumb"
COLOR = TTY and "NO_COLOR" not in os.environ
FRAMES = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"
BAR = 26
LOGO = (
    "┏┳┓┏━┓╻ ╻┏━╸   ┏━┓┏━┓╻ ╻",
    "┃┃┃┗━┓┃┏┛┃  ╺━╸┃ ┃┗━┓┏╋┛",
    "╹ ╹┗━┛┗┛ ┗━╸   ┗━┛┗━┛╹ ╹",
)


def paint(code, text):
    return "\033[%sm%s\033[0m" % (code, text) if COLOR else text


def gradient(text, phase=0.0, width=None):
    """Blue to violet to pink, shifted by phase so that it can flow."""
    if not COLOR:
        return text
    stops = ((0, 164, 239), (134, 97, 255), (255, 94, 168), (134, 97, 255), (0, 164, 239))
    out = []
    for i, ch in enumerate(text):
        t = ((i / float(width or len(text) or 1)) * 0.5 + phase) % 1.0 * (len(stops) - 1)
        a, b, f = stops[int(t)], stops[int(t) + 1], t - int(t)
        out.append("\033[38;2;%d;%d;%dm%s" % (tuple(int(x + (y - x) * f) for x, y in zip(a, b)) + (ch,)))
    return "".join(out) + "\033[0m"


def banner():
    if not TTY:
        return
    frames = 24 if COLOR else 1
    sys.stdout.write("\n")
    for n in range(frames):
        shown = int(len(LOGO[0]) * min(1.0, (n + 1) / (frames * 0.6)))
        for line in LOGO:
            sys.stdout.write("  " + gradient(line[:shown], n / 24.0, len(line)) + "\033[K\n")
        sys.stdout.flush()
        if n < frames - 1:
            time.sleep(0.025)
            sys.stdout.write("\033[%dA" % len(LOGO))
    print("  " + paint("2", "the real cl.exe, on your Mac") + "\n")


class Step:
    """with Step("Label", total, unit) as s: s.add(n)"""

    def __init__(self, label, total=0, unit=""):
        self.label, self.total, self.unit = label, total, unit
        self.done, self.lock, self.stop = 0, threading.Lock(), threading.Event()

    def add(self, n=1):
        with self.lock:
            self.done += n

    def amount(self, n):
        return "%.0f MB" % (n / 1e6) if self.unit == "bytes" else "%d %s" % (n, self.unit)

    def draw(self):
        n = 0
        while not self.stop.is_set():
            elapsed = time.time() - self.start
            line = "  %s %-32s" % (gradient(FRAMES[n % len(FRAMES)], n / 40.0), self.label)
            if self.total:
                ratio = min(1.0, self.done / float(self.total))
                full = int(ratio * BAR)
                line += gradient("━" * full, -n / 40.0, BAR) + paint("2", "─" * (BAR - full))
                line += " %3d%%" % (ratio * 100)
                if self.unit == "bytes" and elapsed > 0.5:
                    line += paint("2", "  %.0f MB/s" % (self.done / 1e6 / elapsed))
            sys.stdout.write("\r" + line + "\033[K")
            sys.stdout.flush()
            n += 1
            self.stop.wait(0.07)

    def __enter__(self):
        self.start = time.time()
        if TTY:
            sys.stdout.write("\033[?25l")  # hide the cursor
            self.thread = threading.Thread(target=self.draw, daemon=True)
            self.thread.start()
        return self

    def __exit__(self, kind, *_):
        if TTY:
            self.stop.set()
            self.thread.join()
            sys.stdout.write("\r\033[K\033[?25h")
        mark = paint("31", "✗") if kind else paint("32", "✔")
        detail = "%.1fs" % (time.time() - self.start)
        if self.total and not kind:
            detail = self.amount(self.done) + " in " + detail
        print("  %s %-32s%s" % (mark, self.label, paint("2", detail)), flush=True)

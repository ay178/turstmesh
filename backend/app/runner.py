"""Background simulation runner with pause / resume / stop. Single-process, in-memory control state
(the data itself lives in the database). Pause and stop take effect between rounds."""
import threading, time
from .db import SessionLocal
from . import simulation as S

class Runner:
    def __init__(self):
        self._lock = threading.Lock(); self._init()
    def _init(self):
        self.state, self.target, self.done, self.error = "idle", 0, 0, None
        self._pause, self._stop = threading.Event(), threading.Event()
    @property
    def active(self): return self.state in ("running", "paused")
    def info(self): return {"state": self.state, "target_rounds": self.target, "rounds_done": self.done, "error": self.error}
    def start(self, cfg, rounds, delay, weights):
        with self._lock:
            if self.active: raise RuntimeError("A simulation is already running")
            self._init(); self.state, self.target = "running", rounds
            threading.Thread(target=self._loop, args=(cfg, rounds, delay, weights), daemon=True).start()
    def _loop(self, cfg, rounds, delay, weights):
        try:
            for _ in range(rounds):
                while self._pause.is_set() and not self._stop.is_set(): time.sleep(0.05)
                if self._stop.is_set(): break
                with SessionLocal() as db: S.run_round(db, cfg, weights)
                self.done += 1
                waited = 0.0
                while waited < delay and not self._stop.is_set(): time.sleep(0.05); waited += 0.05
            self.state = "stopped" if self._stop.is_set() else "completed"
        except Exception as e:  # surfaced via /simulation/status
            self.error, self.state = str(e), "error"
    def pause(self):
        with self._lock:
            if self.state != "running": raise RuntimeError("Simulation is not running")
            self._pause.set(); self.state = "paused"
    def resume(self):
        with self._lock:
            if self.state != "paused": raise RuntimeError("Simulation is not paused")
            self._pause.clear(); self.state = "running"
    def stop(self):
        with self._lock:
            if not self.active: raise RuntimeError("No simulation is running")
            self._stop.set(); self._pause.clear()

RUNNER = Runner()

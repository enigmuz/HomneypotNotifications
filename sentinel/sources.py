"""Log sources.

* DockerLogSource - follows the Beelzebub container's stdout through the Docker API
  (same data as `docker compose logs -f beelzebub`), reconnects on restarts.
* FileLogSource   - follows a log file on disk with `watchdog` (inotify), handles
  truncation and rotation.

Both run in a background thread and hand every complete line to `on_line`.
"""
from __future__ import annotations

import logging
import os
import threading
import time
from typing import Callable, Optional

log = logging.getLogger("sentinel.source")

LineCallback = Callable[[str], None]


class DockerLogSource(threading.Thread):
    def __init__(self, container: str, on_line: LineCallback, replay: bool = False):
        super().__init__(name="docker-logs", daemon=True)
        self.container_name = container
        self.on_line = on_line
        self.replay = replay
        self.stop_event = threading.Event()
        self.connected = False
        self.current: str = ""

    def _find(self, client):
        import docker  # local import so file mode works without docker installed

        try:
            return client.containers.get(self.container_name)
        except docker.errors.NotFound:
            pass
        for label in ("com.docker.compose.service", "com.docker.swarm.service.name"):
            found = client.containers.list(filters={"label": f"{label}={self.container_name}"})
            if found:
                return found[0]
        return None

    def run(self) -> None:
        import docker

        since: Optional[int] = None if self.replay else int(time.time())
        waiting_logged = False
        while not self.stop_event.is_set():
            try:
                client = docker.from_env()
                container = self._find(client)
                if container is None or container.status != "running":
                    if not waiting_logged:
                        log.warning("waiting for container %r to be running ...", self.container_name)
                        waiting_logged = True
                    self.connected = False
                    time.sleep(5)
                    continue
                waiting_logged = False
                self.connected = True
                self.current = container.name
                log.info("following logs of container %s (%s)", container.name, container.short_id)
                buf = b""
                kwargs = {"stream": True, "follow": True, "stdout": True, "stderr": True}
                if since is not None:
                    kwargs["since"] = since
                for chunk in container.logs(**kwargs):
                    buf += chunk
                    while b"\n" in buf:
                        raw, buf = buf.split(b"\n", 1)
                        self._emit(raw)
                    if self.stop_event.is_set():
                        return
                if buf:
                    self._emit(buf)
                log.warning("log stream for %s ended (container stopped/restarted?)", container.name)
            except Exception as exc:  # noqa: BLE001
                log.error("docker log source error: %s", exc)
            self.connected = False
            since = int(time.time())
            time.sleep(3)

    def _emit(self, raw: bytes) -> None:
        line = raw.decode("utf-8", errors="replace").strip()
        if line:
            try:
                self.on_line(line)
            except Exception:  # noqa: BLE001
                log.exception("line handler failed")


class FileLogSource:
    """Tail a file using watchdog file-system events (+ a slow poll as safety net)."""

    def __init__(self, path: str, on_line: LineCallback, replay: bool = False, polling: bool = False):
        self.path = os.path.abspath(path)
        self.dir = os.path.dirname(self.path)
        self.on_line = on_line
        self.replay = replay
        self.polling = polling
        self._lock = threading.Lock()
        self._fh = None
        self._inode = None
        self._buf = ""
        self._observer = None
        self._stop = threading.Event()
        self.connected = False

    # -- file handling --------------------------------------------------------
    def _open(self, from_start: bool) -> None:
        if self._fh:
            self._fh.close()
        self._fh = open(self.path, "r", encoding="utf-8", errors="replace")
        st = os.fstat(self._fh.fileno())
        self._inode = st.st_ino
        if not from_start:
            self._fh.seek(0, os.SEEK_END)
        self._buf = ""
        self.connected = True
        log.info("tailing %s (from %s)", self.path, "start" if from_start else "end")

    def read_new(self) -> None:
        with self._lock:
            try:
                st = os.stat(self.path)
            except FileNotFoundError:
                self.connected = False
                return
            if self._fh is None:
                # file appeared after we started -> everything in it is new
                self._open(from_start=True)
            elif st.st_ino != self._inode:                      # rotated
                log.info("log file rotated, reopening")
                self._drain()
                self._open(from_start=True)
            elif st.st_size < self._fh.tell():                  # truncated
                log.info("log file truncated, rewinding")
                self._fh.seek(0)
                self._buf = ""
            self._drain()

    def _drain(self) -> None:
        if not self._fh:
            return
        data = self._fh.read()
        if not data:
            return
        self._buf += data
        *lines, self._buf = self._buf.split("\n")
        for line in lines:
            line = line.strip()
            if line:
                try:
                    self.on_line(line)
                except Exception:  # noqa: BLE001
                    log.exception("line handler failed")

    # -- lifecycle ------------------------------------------------------------
    def start(self) -> None:
        from watchdog.events import FileSystemEventHandler
        from watchdog.observers import Observer
        from watchdog.observers.polling import PollingObserver

        src = self

        class Handler(FileSystemEventHandler):
            def on_any_event(self, event):  # noqa: D401
                paths = {os.path.abspath(str(getattr(event, "src_path", ""))),
                         os.path.abspath(str(getattr(event, "dest_path", "") or ""))}
                if src.path in paths:
                    src.read_new()

        os.makedirs(self.dir, exist_ok=True)
        if os.path.exists(self.path):
            with self._lock:
                self._open(from_start=self.replay)
        else:
            log.warning("log file %s does not exist yet - waiting for it", self.path)
        self._observer = (PollingObserver(timeout=1) if self.polling else Observer())
        self._observer.schedule(Handler(), self.dir, recursive=False)
        self._observer.start()
        threading.Thread(target=self._safety_poll, name="file-poll", daemon=True).start()

    def _safety_poll(self) -> None:
        while not self._stop.wait(5):
            self.read_new()

    def stop(self) -> None:
        self._stop.set()
        if self._observer:
            self._observer.stop()

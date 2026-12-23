"""Resumable line reader that survives rename rotation and truncation."""

from pathlib import Path


class Tail:
    def __init__(self, path, inode=0, pos=0):
        self.path, self.inode, self.pos = Path(path), inode, pos

    def target(self):
        """Finish the renamed file before moving on to its replacement."""
        try:
            stat = self.path.stat()
        except FileNotFoundError:
            stat = None
        if stat and stat.st_ino == self.inode:
            if stat.st_size < self.pos:
                self.pos = 0
            return self.path
        if self.inode:
            for name in (
                self.path.with_name(self.path.name + ".1"),
                self.path.with_name(self.path.name + "-1"),
            ):
                try:
                    old = name.stat()
                except FileNotFoundError:
                    continue
                if old.st_ino == self.inode and old.st_size > self.pos:
                    return name
        if not stat:
            return None
        self.inode, self.pos = stat.st_ino, 0
        return self.path

    def read(self, limit, partial=False):
        """Return up to `limit` complete lines and advance the position."""
        path = self.target()
        if path is None:
            return []
        lines = []
        with path.open("rb") as f:
            f.seek(self.pos)
            while len(lines) < limit:
                line = f.readline()
                if not line or not (
                    line.endswith(b"\n") or partial or path != self.path
                ):
                    break
                lines.append(line)
                self.pos = f.tell()
        return lines

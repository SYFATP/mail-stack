"""Incremental discovery of completed deliveries in the Postfix Maildir layout."""
import os
import stat
from pathlib import Path


def _directory_stamp(path: str):
    try:
        info = os.stat(path, follow_symlinks=False)
    except (FileNotFoundError, NotADirectoryError):
        return None
    if not stat.S_ISDIR(info.st_mode):
        return None
    return (info.st_dev, info.st_ino, info.st_mtime_ns, info.st_ctime_ns)


class MaildirScan:
    """Remember directory listings, not individual messages.

    Postfix installs complete files atomically in new/, and mail clients
    can move them to cur/. A directory stamp taken before reading its
    entries ensures a concurrent change is picked up on the next pass.
    """

    def __init__(self, root: Path):
        self.root = os.fspath(root)
        self._layout = {}
        self._folders = {}

    def _children(self, directory, layout):
        stamp = _directory_stamp(directory)
        if stamp is None:
            return ()
        cached = self._layout.get(directory)
        if cached is not None and cached[0] == stamp:
            layout[directory] = cached
            return cached[1]
        try:
            with os.scandir(directory) as entries:
                children = tuple(entry.path for entry in entries if entry.is_dir(follow_symlinks=False))
        except (FileNotFoundError, NotADirectoryError):
            return ()
        layout[directory] = (stamp, children)
        return children

    def discover(self, include_cur):
        """Return pending folder stamps and files ordered new before cur."""
        layout = {}
        changes = {}
        new_files, cur_files = [], []
        seen = set()
        for domain in self._children(self.root, layout):
            for user in self._children(domain, layout):
                maildir = os.path.join(user, "Maildir")
                for folder in (("new", "cur") if include_cur else ("new",)):
                    directory = os.path.join(maildir, folder)
                    stamp = _directory_stamp(directory)
                    if stamp is None:
                        continue
                    seen.add(directory)
                    if self._folders.get(directory) == stamp:
                        continue
                    try:
                        with os.scandir(directory) as entries:
                            paths = [Path(entry.path) for entry in entries
                                     if not entry.name.startswith(".") and entry.is_file(follow_symlinks=False)]
                    except (FileNotFoundError, NotADirectoryError):
                        continue
                    changes[directory] = stamp
                    (new_files if folder == "new" else cur_files).extend(paths)
        self._layout = layout
        self._folders = {p: s for p, s in self._folders.items()
                         if p in seen or (not include_cur and os.path.basename(p) == "cur")}
        return changes, new_files + cur_files

    def acknowledge(self, changes, retry_folders):
        """Advance only after database commit; failed paths are rediscovered."""
        self._folders.update((p, stamp) for p, stamp in changes.items() if p not in retry_folders)

import argparse
import os
import stat
import tarfile
import tempfile
from pathlib import Path
from typing import Iterator


DEFAULT_MAX_FILES = 5000
DEFAULT_MAX_FILE_BYTES = 1024 * 1024
DEFAULT_MAX_TOTAL_BYTES = 64 * 1024 * 1024


class SnapshotError(Exception):
    pass


class SnapshotLimitError(SnapshotError):
    pass


class SnapshotSymlinkError(SnapshotError):
    pass


def create_snapshot(
    source_root: str | os.PathLike[str],
    destination: str | os.PathLike[str],
    *,
    max_files: int = DEFAULT_MAX_FILES,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    max_total_bytes: int = DEFAULT_MAX_TOTAL_BYTES,
) -> dict[str, object]:
    source = Path(source_root).resolve(strict=True)
    if not source.is_dir():
        raise SnapshotError(f"snapshot source is not a directory: {source}")

    archive = Path(destination).resolve()
    archive.parent.mkdir(parents=True, exist_ok=True)

    entries: list[tuple[Path, str, object]] = []
    file_count = 0
    total_bytes = 0

    def visit(directory: Path) -> Iterator[Path]:
        for path in sorted(directory.iterdir(), key=lambda item: item.name.encode("utf-8")):
            relative = path.relative_to(source).as_posix()
            if is_excluded(relative, path, source, archive):
                continue
            yield path
            if path.is_dir() and not path.is_symlink():
                yield from visit(path)

    for path in visit(source):
        relative = path.relative_to(source).as_posix()
        if path.is_symlink():
            validate_symlink(source, path)
            entries.append((path, relative, "symlink"))
            file_count += 1
            if file_count > max_files:
                raise SnapshotLimitError(
                    f"snapshot exceeds max_files ({max_files})"
                )
            continue

        mode = path.lstat().st_mode
        if stat.S_ISDIR(mode):
            entries.append((path, relative, "directory"))
            continue
        if stat.S_ISREG(mode):
            size = path.stat().st_size
            if size > max_file_bytes:
                raise SnapshotLimitError(
                    f"snapshot file exceeds max_file_bytes ({max_file_bytes}): {relative}"
                )
            total_bytes += size
            if total_bytes > max_total_bytes:
                raise SnapshotLimitError(
                    f"snapshot exceeds max_total_bytes ({max_total_bytes})"
                )
            file_count += 1
            if file_count > max_files:
                raise SnapshotLimitError(
                    f"snapshot exceeds max_files ({max_files})"
                )
            entries.append((path, relative, "file"))
            continue

        raise SnapshotError(
            f"unsupported file type in snapshot: {relative}"
        )

    staging = tempfile.NamedTemporaryFile(
        prefix=".agentseal-snapshot-",
        suffix=".tmp",
        dir=archive.parent,
        delete=False,
    )
    staging.close()
    staging_path = Path(staging.name)
    try:
        with tarfile.open(staging_path, "w", format=tarfile.PAX_FORMAT) as tar:
            for path, relative, kind in entries:
                if kind == "directory":
                    info = tarfile.TarInfo(relative + "/")
                    info.type = tarfile.DIRTYPE
                    info.mode = 0o555
                    info.size = 0
                    set_reproducible_metadata(info)
                    tar.addfile(info)
                elif kind == "symlink":
                    info = tarfile.TarInfo(relative)
                    info.type = tarfile.SYMTYPE
                    info.linkname = os.readlink(path)
                    info.mode = 0o777
                    info.size = 0
                    set_reproducible_metadata(info)
                    tar.addfile(info)
                else:
                    source_stat = path.lstat()
                    info = tarfile.TarInfo(relative)
                    info.type = tarfile.REGTYPE
                    info.mode = 0o555 if source_stat.st_mode & stat.S_IXUSR else 0o444
                    info.size = source_stat.st_size
                    set_reproducible_metadata(info)
                    descriptor = os.open(
                        path,
                        os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0),
                    )
                    try:
                        opened_stat = os.fstat(descriptor)
                        if not stat.S_ISREG(opened_stat.st_mode):
                            raise SnapshotError(
                                f"snapshot file changed during creation: {relative}"
                            )
                        if opened_stat.st_size != source_stat.st_size:
                            raise SnapshotError(
                                f"snapshot file changed during creation: {relative}"
                            )
                        with os.fdopen(descriptor, "rb", closefd=False) as content:
                            tar.addfile(info, content)
                    finally:
                        os.close(descriptor)
        os.replace(staging_path, archive)
    finally:
        if staging_path.exists():
            staging_path.unlink()

    return {
        "archive": str(archive),
        "fileCount": file_count,
        "totalBytes": total_bytes,
    }


def validate_symlink(source: Path, path: Path) -> None:
    link_text = os.readlink(path)
    if os.path.isabs(link_text):
        raise SnapshotSymlinkError(
            f"snapshot symlink escapes source root: {path.relative_to(source).as_posix()}"
        )
    try:
        resolved = (path.parent / link_text).resolve(strict=True)
    except FileNotFoundError as error:
        relative = path.relative_to(source).as_posix()
        raise SnapshotSymlinkError(
            f"snapshot symlink target does not exist: {relative}"
        ) from error
    try:
        resolved.relative_to(source)
    except ValueError as error:
        relative = path.relative_to(source).as_posix()
        raise SnapshotSymlinkError(
            f"snapshot symlink escapes source root: {relative}"
        ) from error


def is_excluded(relative: str, path: Path, source: Path, archive: Path) -> bool:
    parts = Path(relative).parts
    name = path.name
    if path.absolute() == archive:
        return True

    if any(part in {".aws", ".ssh", ".gnupg"} for part in parts):
        return True
    if name.startswith(".env"):
        return True
    if name == ".netrc":
        return True
    if name.lower().endswith((".pem", ".key", ".p12", ".pfx")):
        return True
    if name.startswith("id_"):
        return True
    if "node_modules" in parts:
        return True
    for index in range(len(parts) - 1):
        if parts[index:index + 2] == (".git", "objects"):
            return True
    return False


def set_reproducible_metadata(info: tarfile.TarInfo) -> None:
    info.mtime = 0
    info.uid = 0
    info.gid = 0
    info.uname = ""
    info.gname = ""


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Create an AgentSeal sandbox snapshot")
    parser.add_argument("source", help="source repository directory")
    parser.add_argument("destination", help="output tar archive")
    parser.add_argument("--max-files", type=int, default=DEFAULT_MAX_FILES)
    parser.add_argument("--max-file-bytes", type=int, default=DEFAULT_MAX_FILE_BYTES)
    parser.add_argument("--max-total-bytes", type=int, default=DEFAULT_MAX_TOTAL_BYTES)
    args = parser.parse_args(argv)

    try:
        result = create_snapshot(
            args.source,
            args.destination,
            max_files=args.max_files,
            max_file_bytes=args.max_file_bytes,
            max_total_bytes=args.max_total_bytes,
        )
    except SnapshotError as error:
        parser.exit(2, f"snapshot error: {error}\n")
    print(result)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

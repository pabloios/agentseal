# Sandbox snapshot v1

`engine/snapshot.py` creates the read-only input archive used by the behavioral
sandbox. It is deterministic, bounded and fail-closed for paths that may escape
the repository.

## Create a snapshot

```bash
python3 engine/snapshot.py /path/to/repository /tmp/agentseal-snapshot.tar
```

Python API:

```python
from engine.snapshot import create_snapshot

result = create_snapshot(
    "/path/to/repository",
    "/tmp/agentseal-snapshot.tar",
)
```

The default limits are 5,000 files, 1 MiB per file and 64 MiB in total.
They can be overridden with `--max-files`, `--max-file-bytes` and
`--max-total-bytes`, or with the matching Python keyword arguments.

## Exclusions

The snapshot excludes:

- files and directories named `.env` or beginning with `.env`;
- `.netrc`;
- all `.aws`, `.ssh` and `.gnupg` directories;
- `*.pem`, `*.key`, `*.p12` and `*.pfx`;
- files beginning with `id_`;
- `node_modules`;
- `.git/objects`;
- the destination archive when it is inside the source root.

Regular files, directories and in-root relative symlinks are archived. Absolute
symlinks, broken symlinks and symlinks that resolve outside the source root are
rejected.

## Reproducibility and metadata

Archive entries are sorted by UTF-8 path bytes. Tar entries use fixed
`mtime`, `uid`, `gid`, `uname` and `gname` values. Directories are mode
`0555`; regular files are `0444` or `0555` according to their source execute
bit; symlinks remain symbolic links.

The snapshot is therefore suitable for byte comparisons and for mounting as
read-only input. A destination path inside the source is skipped rather than
being included in the archive.

## Failures

- `SnapshotLimitError` reports file count, per-file size or total byte limits.
- `SnapshotSymlinkError` reports missing symlinks or links outside the source.
- `SnapshotError` reports unsupported file types or snapshot creation failures.

The snapshot does not execute repository hooks or programs. It also does not
implement network isolation, container mounting or behavior tracing; those
steps remain in T3.2-T3.10.

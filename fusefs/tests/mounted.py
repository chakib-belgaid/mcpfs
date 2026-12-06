"""Exercise the Linux kernel FUSE ABI through ordinary filesystem syscalls."""

import concurrent.futures
import contextlib
import errno
import json
import os
import pty
import subprocess
import sys
import tempfile
import time
from pathlib import Path


def invoke(path, value, *, expected=0):
    result = subprocess.run(
        [path, "-"], input=json.dumps(value), text=True, capture_output=True, timeout=20
    )
    assert result.returncode == expected, (result.stderr, result.stdout[:200])
    return json.loads(result.stdout)


def run_search(root, *args):
    return subprocess.check_output([root / "search", *args], text=True, timeout=10).splitlines()


def check_search(root, request_log):
    assert os.access(root / "search", os.X_OK)
    before = request_log.read_bytes()
    assert run_search(root, "BAD/TOOL") == ["tools/bad%2Ftool"]
    assert "tools/lookup" in run_search(root, "--tools", "THE ARGUMENTS")
    assert run_search(root, "--resources", "NESTED GUIDE") == ["resources/foo/a/b/c"]
    assert run_search(root, "--resources", "PAGINATED RESOURCE NOTE") == ["resources/foo/a/b/c"]
    assert "skills/live/SKILL.md" in run_search(root, "--skills", "LiVe")
    assert "skills/org/demo/SKILL.md" in run_search(root, "--skills", "FIXTURE SKILL")
    assert run_search(root, "--tools", "fixture skill") == []
    assert run_search(root, "--tools", "--resources", "lookup") == ["tools/lookup"]
    assert run_search(root, "--tools", "--resources", "nested guide") == ["resources/foo/a/b/c"]
    assert run_search(root, ".*") == []
    assert run_search(root, "--", "--no-such-entry") == []
    assert request_log.read_bytes() == before


def check(root, call_log, request_log):
    assert sorted(p.name for p in root.iterdir()) == ["resources", "search", "skills", "tools"]
    assert root.stat().st_nlink == 5
    assert (root / "tools").stat().st_nlink == 2
    check_search(root, request_log)
    b = root / "resources/foo/a/b"
    assert (b / "c").read_text() == "foo://a/b/c\n"
    assert (b / "~value").read_text() == "foo://a/b\n"
    assert os.getxattr(b / "c", "user.mcp.mime_type") == b"text/plain"
    assert os.getxattr(b / "c", "user.mcp.uri") == b"foo://a/b/c"
    assert (root / "resources/foo/a/%2E%2E/odd~suffix%3Fx%2Fa").is_file()
    assert (root / "resources/param/one").read_text() == "param://one\n"
    blob = root / "resources/foo/a/blob"
    assert blob.read_bytes() == bytes(range(256)) * 40
    assert os.getxattr(blob, "user.mcp.mime_type") == b"application/octet-stream"
    assert "user.mcp.mime_type" in os.listxattr(blob)
    with blob.open("rb") as f:
        f.seek(4090)
        assert f.read(17) == (bytes(range(256)) * 40)[4090:4107]
    assert [p["text"] for p in json.loads((root / "resources/foo/a/multi").read_bytes())] == [
        "one",
        "two",
    ]
    try:
        (root / "resources/foo/a/unreadable").read_bytes()
    except OSError as exc:
        assert exc.errno == errno.EIO
    else:
        raise AssertionError("a failed resources/read succeeded")
    skill = root / "skills/org/demo/SKILL.md"
    assert "# Demo" in skill.read_text()
    assert os.getxattr(skill, "user.mcp.digest").startswith(b"sha256:")
    assert json.loads(os.getxattr(skill, "user.mcp.frontmatter"))["name"] == "demo"
    assert (skill.parent / "ref/a.txt").read_text() == "support\n"
    assert (root / "skills/~scheme/repo/team/manual/SKILL.md").is_file()
    assert (root / "skills/live/refs/today").read_text() == "skill://live/refs/today\n"
    resource = root / "resources/skill/org/demo/SKILL.md"
    assert skill.samefile(resource)
    assert skill.stat().st_nlink == 2
    assert resource.read_bytes() == skill.read_bytes()
    tool = root / "tools/do_stuff"
    script = tool.read_bytes()
    assert script.startswith(b"#!/bin/bash\n")
    assert tool.stat().st_size == len(script)
    assert os.access(tool, os.X_OK) and not os.access(skill, os.X_OK)
    assert json.loads(os.getxattr(tool, "user.mcp.input_schema"))["type"] == "object"
    assert os.getxattr(tool, "user.mcp.output_schema") == os.getxattr(tool, "user.mcp.input_schema")
    check_tool_cli(tool, call_log)
    check_tool_results(tool.with_name("result_format"))
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        values = [{"value": str(i) + "x" * 12000} for i in range(6)]
        results = list(pool.map(lambda v: invoke(tool, v), values))
        assert results == values
    try:
        tool.write_bytes(b"new")
    except OSError as exc:
        assert exc.errno in (errno.EROFS, errno.EACCES)
    else:
        raise AssertionError("could write to mounted tool")
    check_cache(root, call_log)


def check_tool_cli(tool, call_log):
    isolated = dict(os.environ, PATH="/no-external-commands")
    isolated.pop("BASH_ENV", None)

    def output(*args, stdin=None):
        return subprocess.check_output(
            [tool, *args], input=stdin, text=True, env=isolated, timeout=10
        )

    assert "Return the arguments" in output("--help")
    invalid = subprocess.run([tool], input="", text=True, capture_output=True, timeout=10)
    assert invalid.returncode != 0 and "JSON object on stdin" in invalid.stderr
    invalid = subprocess.run([tool, "--foo=wrong"], text=True, capture_output=True, timeout=10)
    assert invalid.returncode != 0 and "--foo" in invalid.stderr
    assert not call_log.exists()

    args = {"foo": 1234, "enabled": True, "value": "first\nsecond\r\nliteral\\n", "pretty": False}
    raw = json.dumps(args)
    flags = ["--foo", "1234", "--enabled", "--value=" + args["value"], "--", "--pretty=false"]
    for argv, stdin, pretty in [
        (["--pretty", *flags], None, True),
        ([], raw, False),
        (["--pretty"], raw, True),
        ([raw, "--pretty", "false"], None, False),
    ]:
        result = output(*argv, stdin=stdin)
        assert json.loads(result) == args
        assert (result.count("\n") > 1) == pretty
        if not pretty:
            assert result == json.dumps(json.loads(result), separators=(",", ":")) + "\n"
    assert call_log.read_text().splitlines() == ["do_stuff"] * 4

    master, slave = pty.openpty()
    try:
        empty = tool.with_name("bad%2Ftool")
        result = subprocess.run(
            [empty], stdin=slave, text=True, capture_output=True, check=True, timeout=10
        )
        assert not result.stderr
        assert json.loads(result.stdout) == {}
        os.write(master, b'{"foo":42}\n\x04')
        prompt = subprocess.run([tool], stdin=slave, text=True, capture_output=True, timeout=10)
        assert prompt.returncode == 0 and "JSON object on stdin" in prompt.stderr
        assert json.loads(prompt.stdout) == {"foo": 42}
    finally:
        os.close(master)
        os.close(slave)
    for stdin, expected in [("", {}), ('{"extra":7}', {"extra": 7})]:
        result = subprocess.check_output([empty], input=stdin, text=True, timeout=10)
        assert json.loads(result) == expected


def check_tool_results(tool):
    def output(value, *flags):
        return subprocess.check_output([tool, *flags, "--value", value], timeout=10)

    assert output("null") == b"null\n"
    assert output("string") == b'"first\\nsecond"\n'
    for flags in [(), ("--pretty",)]:
        assert output("text", *flags) == b"first\nsecond\r\nlast"
    assert json.loads(output("annotated")) == [
        {"type": "text", "text": "note", "annotations": {"audience": ["user"]}}
    ]
    compact = output("mixed")
    pretty = output("mixed", "--pretty")
    content = json.loads(compact)
    assert content == json.loads(pretty)
    assert content == [
        {"type": "text", "text": "first\nsecond"},
        {"type": "image", "data": "AQI=", "mimeType": "image/png"},
    ]
    assert compact == (json.dumps(content, separators=(",", ":")) + "\n").encode()
    assert pretty.count(b"\n") > 1


def check_cache(root, call_log):
    def calls(name):
        return call_log.read_text().splitlines().count(name)

    resources = root / "resources/cache/fixture"
    shared = resources / "shared"
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
        assert list(pool.map(lambda _: shared.read_text(), range(6))) == ["1"] * 6
    assert os.getxattr(shared, "user.mcp.mime_type") == b"text/plain"
    assert (resources / "default").read_text() == (resources / "default").read_text() == "1"
    assert [(resources / "zero").read_text() for _ in range(2)] == ["1", "2"]
    assert (resources / "short").read_text() == "1"
    time.sleep(0.08)
    assert (resources / "short").read_text() == "2"

    lookup = root / "tools/lookup"
    original = {"foo": 1, "meta": {"a": 1, "b": 2}}
    assert invoke(lookup, original) == original
    pretty = subprocess.check_output(
        [lookup, "--pretty", '{"meta":{"b":2,"a":1},"foo":1}'], text=True
    )
    assert calls("lookup") == 2
    assert json.loads(pretty) == original
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(lambda _: invoke(lookup, original), range(4)))
    assert calls("lookup") == 6
    assert results == [original] * 4

    old = shared.read_text()
    with shared.open("rb") as snapshot:
        # The kernel can hold FUSE attributes for one second.
        time.sleep(1.1)
        before = shared.stat()
        writes = calls("do_stuff")
        for _ in range(2):
            invoke(root / "tools/do_stuff", {})
        assert calls("do_stuff") == writes + 2
        assert shared.read_text() == str(int(old) + 1) and snapshot.read() == old.encode()
        time.sleep(1.1)
        after = shared.stat()
        assert after.st_size == before.st_size
        assert after.st_mtime_ns > before.st_mtime_ns

    unchanged = root / "resources/foo/a/b/c"
    assert unchanged.read_text() == "foo://a/b/c\n"
    before = unchanged.stat()
    # This resource has a zero server TTL, so opening it fetches fresh bytes.
    assert unchanged.read_text() == "foo://a/b/c\n"
    time.sleep(1.1)
    assert unchanged.stat().st_mtime_ns == before.st_mtime_ns

    for name, error_field in [("fail", "isError"), ("rpc_error", "error")]:
        before = calls(name)
        for _ in range(2):
            assert invoke(root / f"tools/{name}", {}, expected=1)[error_field]
        assert calls(name) == before + 2


def check_resource_notifications(root):
    resources = root / "resources/cache/fixture"

    def subscriptions():
        return set(json.loads((resources / "watch_ready").read_text()))

    assert not subscriptions()
    shared = resources / "shared"
    other = resources / "default"
    first_shared = shared.read_text()
    first_other = other.read_text()
    deadline = time.monotonic() + 5
    while subscriptions() != {"cache://fixture/shared", "cache://fixture/default"}:
        assert time.monotonic() < deadline, "resource subscription missing"
        time.sleep(0.01)
    # Acknowledge first, then warm both entries after the subscription setup invalidation.
    while shared.read_text() == first_shared or other.read_text() == first_other:
        assert time.monotonic() < deadline, "subscription did not invalidate initial bytes"
        time.sleep(0.01)
    other_cached = other.read_text()
    for _ in range(2):
        old = shared.read_text()
        assert (resources / "watch_update").read_text() == "subscribed"
        while shared.read_text() == old:
            assert time.monotonic() < deadline, "resource update did not invalidate cached bytes"
            time.sleep(0.01)
        assert shared.read_text() == str(int(old) + 1)
        assert other.read_text() == other_cached

    for n in range(12):
        (resources / f"scan{n}").read_text()
    recent = {f"cache://fixture/scan{n}" for n in range(4, 12)}
    deadline = time.monotonic() + 5
    while subscriptions() != recent:
        assert time.monotonic() < deadline, "resource subscriptions did not rotate"
        time.sleep(0.01)


def check_concurrent_requests(root, gate):
    tools = root / "tools"

    def check_independent_requests():
        assert "lookup" in os.listdir(tools)
        lookup = tools / "lookup"
        script = lookup.read_bytes()
        assert script.startswith(b"#!/bin/bash\n")
        assert lookup.stat().st_size == len(script)
        assert os.getxattr(lookup, "user.mcp.name") == b"lookup"
        assert (root / "resources/foo/a/b/c").read_text() == "foo://a/b/c\n"
        assert invoke(lookup, {"foo": 2}) == {"foo": 2}

    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        held = pool.submit(invoke, tools / "do_stuff", {"foo": 1})
        try:
            deadline = time.monotonic() + 5
            while not (gate / "started").exists():
                assert not held.done() and time.monotonic() < deadline, "tool never reached MCP"
                time.sleep(0.01)
            pool.submit(check_independent_requests).result(timeout=10)
            assert not held.done()
        finally:
            (gate / "release").touch()
        assert held.result(timeout=5) == {"foo": 1}


def check_merged_catalog(root):
    servers = {"alpha": "alpha", "tools": "~server-tools"}
    assert {p.name for p in root.iterdir()} == {
        "alpha",
        "~server-tools",
        "tools",
        "resources",
        "skills",
        "search",
    }
    assert set(run_search(root, "--tools", "do_stuff")) == {
        "tools/alpha:do_stuff",
        "tools/tools:do_stuff",
    }
    tools = root / "tools"
    resources = root / "resources/cache/fixture"
    skills = root / "skills/org"
    assert not (tools / "do_stuff").exists()
    assert not (resources / "shared").exists()
    assert not (skills / "demo").exists()

    for name, directory in servers.items():
        server = root / directory
        original_tool = server / "tools/do_stuff"
        merged_tool = tools / f"{name}:do_stuff"
        for tool in (original_tool, merged_tool):
            assert os.getxattr(tool, "user.mcp.name") == b"do_stuff"
            assert invoke(tool, {}) == {"fixture": f"{name}:do_stuff"}
        assert invoke(tools / f"{name}_only", {}) == {"fixture": f"{name}:{name}_only"}
        assert (root / f"resources/foo/a/{name}_only").read_text() == f"foo://a/{name}_only\n"

        original_skill = server / "skills/org/demo"
        merged_skill = skills / f"{name}:demo"
        original_file = original_skill / "SKILL.md"
        assert original_file.samefile(merged_skill / "SKILL.md")
        assert original_file.samefile(server / "resources/skill/org/demo/SKILL.md")
        assert original_file.stat().st_nlink == 4
        assert original_file.read_bytes() == (merged_skill / "SKILL.md").read_bytes()
        assert (merged_skill / "ref/a.txt").read_text() == f"Support: {name}\n"
        assert (skills / f"{name}_only/SKILL.md").is_file()

    assert not (skills / "alpha:demo/SKILL.md").samefile(skills / "tools:demo/SKILL.md")
    for name, directory in servers.items():
        assert (root / directory / "resources/cache/fixture/shared").read_text() == f"{name}:1"
        assert (resources / f"{name}:shared").read_text() == f"{name}:1"
    invoke(tools / "alpha:do_stuff", {})
    assert (resources / "alpha:shared").read_text() == "alpha:2"
    assert (resources / "tools:shared").read_text() == "tools:1"


@contextlib.contextmanager
def mounted(path, mount_args=(), server_args=(), *, named_servers=()):
    path.mkdir()
    command = [sys.argv[1], "mount"]
    if named_servers:
        command.append(path)
        for name in named_servers:
            command.extend(
                [
                    "--server",
                    name,
                    "stdio://",
                    "--resource",
                    f"foo://a/{name}_only",
                    "--command",
                    *sys.argv[2:],
                    "--fixture-name",
                    name,
                ]
            )
    else:
        command.extend(["stdio://", path, *mount_args, "--", *sys.argv[2:], *server_args])
    proc = subprocess.Popen(command)
    try:
        deadline = time.monotonic() + 30
        while not os.path.ismount(path):
            if proc.poll() is not None or time.monotonic() > deadline:
                raise RuntimeError(f"mount failed, daemon exit {proc.poll()}")
            time.sleep(0.05)
        yield path
    finally:
        try:
            if os.path.ismount(path):
                # Detach the private mount before waiting for its last open handle to close.
                subprocess.run(["fusermount3", "-uz", "--", path], check=True, timeout=10)
            proc.wait(timeout=5)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
    assert proc.returncode == 0


def main():
    with tempfile.TemporaryDirectory() as tmp:
        call_log = Path(tmp) / "calls"
        request_log = Path(tmp) / "requests"
        # Force the kernel to request more than one page of directory entries.
        wide_names = [f"entry-{i:03}-{'x' * 116}" for i in range(512)]
        wide_resources = tuple(
            arg for name in wide_names for arg in ("--resource", f"wide://fixture/{name}")
        )
        with mounted(
            Path(tmp) / "mount with spaces",
            ("--resource", "param://one", *wide_resources),
            ("--call-log", call_log, "--request-log", request_log),
        ) as root:
            assert os.listdir(root / "resources/wide/fixture") == wide_names
            check(root, call_log, request_log)
        with mounted(Path(tmp) / "tools-only", server_args=("--tools-only",)) as root:
            assert {p.name for p in root.iterdir()} == {"search", "tools"}
            assert not (root / "resources").exists() and not (root / "skills").exists()
        with mounted(Path(tmp) / "empty", server_args=("--empty-lists",)) as root:
            assert {p.name for p in root.iterdir()} == {"search"}
            assert run_search(root, "lookup") == []
        for protocol in ("--modern", "--legacy"):
            with mounted(Path(tmp) / protocol, server_args=("--watch", protocol)) as root:
                check_resource_notifications(root)
        gate = Path(tmp) / "gate"
        gate.mkdir()
        with mounted(Path(tmp) / "concurrent", server_args=("--hold-tool", gate)) as root:
            check_concurrent_requests(root, gate)
        with mounted(Path(tmp) / "merged", named_servers=("alpha", "tools")) as root:
            check_merged_catalog(root)
        with mounted(
            Path(tmp) / "scoped",
            (
                "--allow-tool",
                "do_stuff",
                "--allow-tool",
                "lookup",
                "--no-exec-tool",
                "lookup",
                "--max-tool-calls",
                "do_stuff=1",
                "--allow-resource",
                "foo://a/b/c",
                "--allow-resource",
                "skill://live",
                "--deny-resource",
                "skill://live/refs",
            ),
        ) as root:
            assert sorted(os.listdir(root / "tools")) == ["do_stuff", "lookup"]
            assert os.listdir(root / "skills/live") == ["SKILL.md"]
            assert run_search(root, "bad/tool") == []
            assert run_search(root, "today") == []
            inspect_tool = root / "tools/lookup"
            assert not os.access(inspect_tool, os.X_OK)
            assert "user.mcp.remaining_calls" not in os.listxattr(inspect_tool)
            assert inspect_tool.read_bytes().startswith(b"#!/bin/bash\n")
            denied = subprocess.run(
                [sys.argv[1], "invoke", inspect_tool, "{}"], capture_output=True, text=True
            )
            assert denied.returncode != 0
            budgeted = root / "tools/do_stuff"
            assert os.getxattr(budgeted, "user.mcp.remaining_calls") == b"1"
            assert invoke(budgeted, {"foo": 5}) == {"foo": 5}
            assert os.getxattr(budgeted, "user.mcp.remaining_calls") == b"0"
            exhausted = subprocess.run(
                [sys.argv[1], "invoke", budgeted, "{}"], capture_output=True, text=True
            )
            assert exhausted.returncode != 0
            time.sleep(1.1)
            assert not os.access(budgeted, os.X_OK)


if __name__ == "__main__":
    main()

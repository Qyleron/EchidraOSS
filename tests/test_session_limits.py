import asyncio
import json
import logging

import pytest

import honeypot.network.ssh_server as ssh_server_module
from classifier.schemas.session import SessionRecord
from honeypot.logging.session_logger import SessionLogger
from honeypot.network.ftp_handler import FtpHandler
from honeypot.network.http_handler import HttpHandler
from honeypot.network.protocol_server import ProtocolServer
from honeypot.network.telnet_handler import TelnetHandler
from tests.conftest import require_bound_server_address
from tests.test_ssh_server import connect, running_server, shared_host_keys  # noqa: F401


"""
Session limits, over real sockets: a mocked reader can't show what asyncio's
own stream limit does to an over-long line.
"""

CUT_MARKER = "…[cut: line over 64 KB]"


async def wait_for_record(log_path):
    for _ in range(250):
        if log_path.exists() and log_path.read_text(encoding="utf-8").strip():
            return json.loads(log_path.read_text(encoding="utf-8").splitlines()[0])
        await asyncio.sleep(0.02)
    raise AssertionError("no session was recorded")


def assert_clean_limit(record, caplog, limit_text):
    assert record["end_reason"] == "limit"
    assert SessionRecord.model_validate(record).end_reason == "limit"
    assert any(limit_text in r.getMessage() for r in caplog.records)
    assert not any(r.exc_info for r in caplog.records if r.name.startswith("honeypot.network"))


@pytest.mark.asyncio
async def test_ssh_session_ends_at_the_command_limit(running_server, monkeypatch, caplog):  # noqa: F811
    caplog.set_level(logging.INFO)
    monkeypatch.setattr(ssh_server_module, "MAX_SESSION_COMMANDS", 3)
    port, _, log_path = running_server

    conn = await connect(port)
    process = await conn.create_process(term_type="ansi")
    for _ in range(3):
        process.stdin.write("whoami\n")
    # The whole connection closes, not just this shell
    await asyncio.wait_for(conn.wait_closed(), timeout=5)

    record = await wait_for_record(log_path)
    assert_clean_limit(record, caplog, "3-command limit (ECHIDRA_MAX_SESSION_COMMANDS)")
    # The login and password lines are recorded but don't count
    assert [c["cmd"] for c in record["commands"]].count("whoami") == 3


@pytest.mark.asyncio
async def test_ssh_session_ends_at_the_time_limit(running_server, monkeypatch, caplog):  # noqa: F811
    caplog.set_level(logging.INFO)
    port, _, log_path = running_server

    conn = await connect(port)
    monkeypatch.setattr(ssh_server_module, "MAX_SESSION_SECONDS", 1)
    process = await conn.create_process(term_type="ansi")
    output = ""
    try:
        output = await asyncio.wait_for(process.stdout.read(), timeout=5)
    except (OSError, ssh_server_module.asyncssh.Error):
        pass
    await asyncio.wait_for(conn.wait_closed(), timeout=5)

    # No idle-timeout message: the connection just drops
    assert "timed out" not in output
    record = await wait_for_record(log_path)
    assert_clean_limit(record, caplog, "1-second limit (ECHIDRA_MAX_SESSION_SECONDS)")


@pytest.mark.asyncio
async def test_ssh_line_over_64_kb_ends_the_session(running_server, caplog):  # noqa: F811
    caplog.set_level(logging.INFO)
    port, _, log_path = running_server

    conn = await connect(port)
    process = await conn.create_process()
    process.stdin.write("A" * 100_000 + "\n")
    await asyncio.wait_for(conn.wait_closed(), timeout=5)

    record = await wait_for_record(log_path)
    assert_clean_limit(record, caplog, "64 KB limit for one line")
    assert record["commands"][-1]["cmd"] == "A" * 1000 + CUT_MARKER


@pytest.mark.parametrize(
    "handler_class,before",
    [(TelnetHandler, b""), (FtpHandler, b""), (HttpHandler, b"GET / HTTP/1.1\r\n")],
)
@pytest.mark.asyncio
async def test_a_line_over_64_kb_ends_the_session(tmp_path, caplog, handler_class, before):
    caplog.set_level(logging.INFO)
    log_path = tmp_path / "sessions.jsonl"
    server = ProtocolServer(
        "127.0.0.1", 0, handler_class, session_logger=SessionLogger(str(log_path))
    )
    task = asyncio.create_task(server.start())
    for _ in range(50):
        if server.server and server.server.sockets:
            break
        await asyncio.sleep(0.01)
    host, port = require_bound_server_address(server)

    writer = None
    try:
        _, writer = await asyncio.open_connection(host, port)
        try:
            writer.write(before + b"A" * 200_000 + b"\r\n")
            await writer.drain()
        except ConnectionError:
            pass  # the decoy may close before everything is sent
        record = await wait_for_record(log_path)
    finally:
        if writer is not None:
            writer.close()
        await server.shutdown()
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)

    assert_clean_limit(record, caplog, "64 KB limit for one line")
    cmd = record["commands"][-1]["cmd"]
    assert cmd.startswith("AAAA") and cmd.endswith(CUT_MARKER)
    assert len(cmd) <= 1000 + len(CUT_MARKER)
    if before:
        assert record["commands"][0]["cmd"] == "GET / HTTP/1.1"

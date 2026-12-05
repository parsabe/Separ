"""The human steps around the policy, end to end: keygen, sign, learn, approve, apply, load."""

from tests.livehelp import make_barrier

from refmon.cli import main
from refmon.policy import default_policy
from refmon.policy_io import load_policy, read_document
from scenario_run import GOLDEN_DIR


def test_the_whole_flow_from_a_learning_run_to_a_signed_policy(tmp_path, capsys):
    key, policy, proposal, new = (
        tmp_path / n for n in ("key", "policy.yaml", "prop.yaml", "new.yaml")
    )
    assert main(["keygen", str(key)]) == 0
    public = capsys.readouterr().out.strip()
    assert main(["init-policy", str(policy)]) == 0
    assert main(["sign", str(policy), str(key)]) == 0
    assert main(["verify", str(policy), public]) == 0

    events = [str(GOLDEN_DIR / f"{s}.events.jsonl") for s in ("S11", "S26a", "S36")]
    assert main(["learn", str(policy), public, str(proposal), *events]) == 0
    assert main(["apply", str(policy), str(proposal), str(new), str(key)]) == 1  # not approved yet
    assert main(["approve", str(proposal), "--by", "alice", "--relax"]) == 0
    assert main(["apply", str(policy), str(proposal), str(new), str(key)]) == 0

    learned = load_policy(new, [public])
    assert learned.contract_for("interactive_shell").external_content_exec == "allow"
    assert default_policy().contract_for("interactive_shell").external_content_exec == "deny"
    assert "signature" in read_document(new)


def test_an_edited_policy_does_not_verify(tmp_path, capsys):
    key, policy = tmp_path / "key", tmp_path / "policy.yaml"
    main(["keygen", str(key)])
    public = capsys.readouterr().out.strip()
    main(["init-policy", str(policy)])
    main(["sign", str(policy), str(key)])
    policy.write_text(policy.read_text().replace("mode: observe", "mode: block"))
    assert main(["verify", str(policy), public]) == 1


def test_cli_gui_attaches_to_running_daemon(tmp_path, capsys):
    import threading

    from refmon.live import make_http_server

    barrier = make_barrier(tmp_path)
    server = make_http_server(barrier, host="127.0.0.1", port=0)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    res = main(["gui", "--port", str(port), "--workdir", str(tmp_path), "--no-browser"])
    assert res == 0
    out = capsys.readouterr().out
    assert "active daemon detected" in out


def test_setup_custom_workdir_and_verify_with_public_key_file(tmp_path, capsys):
    import threading

    from refmon.live import LiveBarrier, make_http_server

    wdir = tmp_path / "custom-user"
    key = tmp_path / "admin" / "admin.key"
    assert (
        main(["setup", "--laptop", "--mode", "block", "--workdir", str(wdir), "--key", str(key)])
        == 0
    )
    capsys.readouterr()

    # verify accepts a public-key file path as well as a literal key string
    assert main(["verify", str(wdir / "policy.yaml"), str(wdir / "admin.pub")]) == 0
    assert "ok " in capsys.readouterr().out

    # LiveBarrier, guard, and gui find the policy in --workdir and discover daemon.port
    barrier = LiveBarrier(workdir=wdir, lab=True)
    assert barrier.policy.mode.value == "block"
    server = make_http_server(barrier, host="127.0.0.1", port=0)
    actual_port = server.server_address[1]
    (wdir / "daemon.port").write_text(f"{actual_port}\n", encoding="utf-8")
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        assert main(["gui", "--workdir", str(wdir), "--no-browser"]) == 0
        assert "active daemon detected" in capsys.readouterr().out
        assert main(["guard", "--workdir", str(wdir), "--no-exec", "--", "echo", "hello"]) == 0
        assert "ALLOW" in capsys.readouterr().out
    finally:
        server.shutdown()
        server.server_close()

import collections
import socket

from sentinel import utils, web_diag


def test_port_state_reports_the_accept_queue_and_peers():
    with socket.socket() as srv:
        srv.bind(("127.0.0.1", 0))
        srv.listen(10)
        port = srv.getsockname()[1]
        clients = [socket.create_connection(("127.0.0.1", port)) for _ in range(3)]   # nobody accepts them
        try:
            queue, peers = web_diag.port_state(port)
        finally:
            for c in clients:
                c.close()
    assert queue == 3 and peers == collections.Counter({"127.0.0.1": 3})


def test_first_failure_is_recorded_and_then_at_most_every_ten_minutes(monkeypatch):
    clock, logged, dumps = [1000.0], [], []
    monkeypatch.setattr(web_diag, "_last", None)
    monkeypatch.setattr(web_diag.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(web_diag, "port_state", lambda port: (4, collections.Counter({"192.0.2.7": 2})))
    monkeypatch.setattr(utils, "log_message", logged.append)
    for step in (0, 30, 540, 31):
        clock[0] += step
        web_diag.on_web_failure(5050, lambda: dumps.append(1))
    assert len(dumps) == 2
    assert "accept queue: 4" in logged[0] and "192.0.2.7 x2" in logged[0]

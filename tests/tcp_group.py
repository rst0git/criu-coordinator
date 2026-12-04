"""Privileged CRIU integration test. Run inside a private netns with lo up."""
import argparse
import errno
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import tempfile
import time
import uuid


def wait(path, timeout=15):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if path.exists():
            return path.read_text()
        time.sleep(0.02)
    raise TimeoutError(str(path))


def listen(address):
    sock = socket.socket()
    sock.bind((address, 0))
    sock.listen()
    return sock


def worker(root, member, external_port):
    if member == 'a':
        server = listen('127.0.0.2')
        (root / 'port').write_text(str(server.getsockname()[1]))
        peer, _ = server.accept()
        server.close()
        external = socket.create_connection(('127.0.0.4', external_port))
        peer.sendall(b'queued')
    else:
        peer = socket.socket()
        peer.bind(('127.0.0.3', 0))
        peer.connect(('127.0.0.2', int(wait(root / 'port'))))
    (root / f'ready-{member}').touch()
    wait(root / 'resume', 60)
    if member == 'a':
        try:
            external.getpeername()
        except OSError as e:
            assert e.errno == errno.ENOTCONN
        else:
            raise AssertionError('external socket reconnected')
        assert peer.recv(5, socket.MSG_WAITALL) == b'reply'
    else:
        assert peer.recv(6, socket.MSG_WAITALL) == b'queued'
        peer.sendall(b'reply')
    (root / f'passed-{member}').touch()


def exercise(root, criu, coordinator):
    processes = []
    restored = []
    members = ['a', 'b']
    with listen('127.0.0.4') as external, listen('127.0.0.1') as port_socket:
        port = port_socket.getsockname()[1]
        port_socket.close()
        env = dict(os.environ, CRIU_COORDINATOR_ATTEMPT_ID=uuid.uuid4().hex,
                   CRIU_COORDINATOR_TCP_GROUP=str(root / 'group.json'))
        try:
            group = {'members': [{'id': m, 'images': m, 'shared_netns': 'loopback'} for m in members]}
            (root / 'group.json').write_text(json.dumps(group))
            processes.append(subprocess.Popen([coordinator, 'server', '--port', str(port)]))
            for m in members:
                (root / m).mkdir()
                config = {'id': m, 'address': '127.0.0.1', 'port': str(port)}
                (root / m / 'criu-coordinator.json').write_text(json.dumps(config))
                processes.append(subprocess.Popen([sys.executable, __file__, 'worker', str(root), m,
                                                   str(external.getsockname()[1])], stdin=subprocess.DEVNULL,
                                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True))
            for m in members:
                wait(root / f'ready-{m}')
            # Isolate both sides before either source disappears. Keep the hold through restore.
            for a, b in [('127.0.0.2', '127.0.0.3'), ('127.0.0.3', '127.0.0.2')]:
                subprocess.run(['iptables', '-I', 'OUTPUT', '-s', a, '-d', b, '-j', 'DROP'], check=True)
            for m, proc in zip(members, processes[1:]):
                subprocess.run([criu, 'dump', '-D', root / m, '-t', str(proc.pid), '--tcp-established',
                                '--network-lock', 'skip', '--shell-job', '--no-default-config', '-o', 'dump.log'], check=True)
                proc.wait(timeout=5)
            for m in members:
                result = subprocess.check_output([coordinator, 'tcp-config', '--group', root / 'group.json', '--member', m])
                assert result.count(b'tcp-preserve-between') == 1, result
                (root / m / 'restore.conf').write_bytes(result)
            for m in members:
                restored.append(subprocess.Popen([criu, 'restore', '-D', root / m, '--config', root / m / 'restore.conf',
                                                  '--action-script', coordinator, '--shell-job', '-d', '--pidfile',
                                                  root / m / 'pid', '-o', 'restore.log'], env=env))
                if m == 'a':
                    time.sleep(0.5)
                    assert restored[0].poll() is None, 'first member left restore before the peer started'
            for proc in restored:
                assert proc.wait(timeout=20) == 0
            for a, b in [('127.0.0.2', '127.0.0.3'), ('127.0.0.3', '127.0.0.2')]:
                subprocess.run(['iptables', '-D', 'OUTPUT', '-s', a, '-d', b, '-j', 'DROP'], check=True)
            (root / 'resume').touch()
            for m in members:
                wait(root / f'passed-{m}')
        except Exception:
            for log in sorted(root.glob('*/*.log')):
                print(log.name, log.read_text()[-2500:], file=sys.stderr)
            raise
        finally:
            for proc in processes + restored:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait()
            for m in members:
                pidfile = root / m / 'pid'
                if pidfile.exists() and not (root / f'passed-{m}').exists():
                    try:
                        os.kill(int(pidfile.read_text()), signal.SIGKILL)
                    except ProcessLookupError:
                        pass


if __name__ == '__main__':
    if sys.argv[1:2] == ['worker']:
        worker(Path(sys.argv[2]), sys.argv[3], int(sys.argv[4]))
    else:
        parser = argparse.ArgumentParser(description=__doc__)
        parser.add_argument('criu')
        parser.add_argument('coordinator')
        args = parser.parse_args()
        with tempfile.TemporaryDirectory() as tmp:
            exercise(Path(tmp), args.criu, args.coordinator)
        print('PASS coordinated mixed TCP restore', flush=True)

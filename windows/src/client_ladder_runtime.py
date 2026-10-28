"""Pinned ladder companion lifecycle alongside the live authentication controller."""
import json
import subprocess
import time

from client_ladder import LadderPublication
from client_package import bounded, digest
from client_private import private_directory, publish_private


class LadderRuntime:
    def __init__(self, contract, credentials, directory, ca, clock=time.monotonic):
        self.clock = clock
        private_directory(directory)
        # Recheck the actual bytes copied after package preflight. The temporary
        # private runtime is the only place the adapter reads session.dpapi.
        for source, expected in ((contract.starter, contract.starter_sha256),
                                 (contract.adapter, contract.adapter_sha256)):
            data = bounded(source, 16 * 1024 * 1024)
            if digest(data) != expected:
                raise ValueError('Ladder component changed after preflight')
            publish_private(directory / source.name, data)
        self.starter = directory / contract.starter.name
        self.publication = LadderPublication(credentials, directory, ca, contract.endpoint, contract.pin)
        self.publication.publish()  # Required before the game is launched.
        self.process = None
        self.deadline = None
        self.next_start = self.next_publication = 0
        self.state = 'waiting'
        self.start_status = None
        self.publication_failed = False

    def tick(self, pid):
        """Poll startup without blocking certificate/Steam maintenance for 35s.

        Return only state transitions suitable for public diagnostics. Temporary
        publication failure does not extend the last identity or its server lease.
        """
        notices = {}
        now = self.clock()
        if now >= self.next_publication:
            try:
                self.publication.publish()
                if self.publication_failed: notices['ladderIdentityAvailable'] = True
                self.publication_failed = False
                self.next_publication = now + 1
            except Exception:
                if not self.publication_failed: notices['ladderIdentityAvailable'] = False
                self.publication_failed = True
                self.next_publication = now + 30
        if self.state != 'waiting': return notices
        if self.deadline is None: self.deadline = now + 120
        if self.process is not None:
            code = self.process.poll()
            if code is None and now < self.deadline: return notices
            if code is None:
                self.close()
                self.state = 'failed'
            else:
                output, _ = self.process.communicate()
                self.process = None
                try:
                    reply = json.loads(output) if len(output) <= 4096 else None
                    valid = (isinstance(reply, dict) and set(reply) == {'accepted', 'status', 'gameThreadOnly', 'stop'} and
                             reply['gameThreadOnly'] is True and reply['stop'] is False and
                             type(reply['status']) is int and type(reply['accepted']) is bool)
                    self.start_status = reply['status'] if valid else None
                    if valid and code == 0 and reply['accepted'] and reply['status'] == 2:
                        self.state = 'installed'
                    elif valid and code == 1 and not reply['accepted'] and reply['status'] in (-1, 12, 13, 14, 16, 18) and now < self.deadline:
                        # A visible window precedes the game's platform/ranking
                        # objects and Steam context. Their absent state is refused
                        # by the same native guards as an invalid context. Retry
                        # only during this bounded startup window: each attempt
                        # repeats image, thread, object and Steam identity checks.
                        # Busy means the preceding refusal is still cleaning up.
                        # Native timeout (14) is emitted only after a successful
                        # detach; an initial modal window can prevent the first
                        # game frame for 30 seconds. Retry within the same total
                        # deadline, without treating cleanup failure as readiness.
                        # Changed native context (16) is also emitted only after
                        # successful detach; retry against the new guarded scope.
                        self.next_start = now + 1
                    else: self.state = 'failed'
                except (ValueError, TypeError): self.state = 'failed'
        if now >= self.deadline and self.state == 'waiting': self.state = 'failed'
        if self.state != 'waiting':
            notices['nativeLadderStarted'] = self.state == 'installed'
            if self.state == 'failed' and self.start_status is not None:
                notices['nativeLadderStatus'] = self.start_status
        elif self.process is None and now >= self.next_start:
            try:
                self.process = subprocess.Popen([str(self.starter), str(pid)],
                                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
            except OSError:
                self.state = 'failed'
                notices['nativeLadderStarted'] = False
        return notices

    def close(self):
        if self.process is not None:
            if self.process.poll() is None:
                self.process.terminate()
            self.process.communicate(timeout=5)
            self.process = None

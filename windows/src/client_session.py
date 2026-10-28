"""Client ticket lifecycle. Secrets use owner-only files and direct HTTPS.

This collector never validates ownership locally. An ACCEPT command is sent
only after the independent server approves bootstrap/renewal. Certificate
rotation keeps the existing private key and private player credential.
"""
import argparse
import errno
import ctypes
import hashlib
import json
import os
import re
from pathlib import Path
import subprocess
import tempfile
import time
from urllib.error import HTTPError

from client_bootstrap import bootstrap, renew, prepare_rotation
from client_rotation import RotationSchedule, promote_rotation
from client_recovery import RecoverySchedule, prepare_recovery
from client_package import validate_package, bind_package_launch
from client_private import private_directory
from client_ladder_runtime import LadderRuntime
from client_session_status import SessionMonitor


def failure_diagnostic(failure):
    """Bounded failure locations, without messages, arguments, paths or locals.

    Retain exception context: cleanup of a loaded Windows DLL can otherwise
    hide the original session failure behind a second PermissionError.
    """
    modules = {'client_session.py', 'client_bootstrap.py', 'client_rotation.py',
               'client_recovery.py', 'client_package.py', 'client_private.py',
               'client_ladder.py', 'client_ladder_runtime.py', 'client_session_status.py',
               'tempfile.py', 'shutil.py', 'pathlib.py', '_local.py', 'subprocess.py'}
    types = {'PermissionError', 'FileNotFoundError', 'FileExistsError', 'OSError',
             'TimeoutError', 'RuntimeError', 'ValueError', 'TypeError', 'HTTPError',
             'SSLError', 'ConnectionError', 'ConnectionResetError', 'TimeoutExpired'}
    chain, seen = [], set()
    while failure is not None and len(chain) < 3 and id(failure) not in seen:
        seen.add(id(failure))
        name = type(failure).__name__
        item = {'type': name if name in types else 'Exception', 'frames': []}
        if isinstance(failure, OSError):
            for field in ('errno', 'winerror'):
                value = getattr(failure, field, None)
                if type(value) is int and 0 <= value <= 65535:
                    item[field] = value
        frame = failure.__traceback__
        for _ in range(64):
            if frame is None: break
            module = frame.tb_frame.f_code.co_filename.replace('\\', '/').rsplit('/', 1)[-1]
            if module in modules and 0 < frame.tb_lineno <= 100000:
                item['frames'].append({'module': module, 'line': frame.tb_lineno})
                item['frames'] = item['frames'][-8:]
            frame = frame.tb_next
        chain.append(item)
        failure = failure.__cause__ if failure.__cause__ is not None else failure.__context__
    return {'exceptions': chain, 'chainTruncated': failure is not None}


class TicketAgent:
    # Cold SDK startup on older Windows machines can exceed one minute.
    # This allowance applies before tickets exist, never to renewal decisions.
    STARTUP_TIMEOUT = 120

    def __init__(self, executable, expected_hash, directory, game, timeout=20):
        if len(expected_hash) != 64 or hashlib.sha256(executable.read_bytes()).hexdigest() != expected_hash:
            raise ValueError('Unrecognized ticket collector')
        self.directory = directory
        self.sequence = 0
        self.pending = False
        self.request_published = False
        self.decision = None
        self.decision_published = False
        self.timeout = timeout
        self.process = subprocess.Popen([str(executable), '--ticket-agent', str(directory.resolve()), str(os.getpid()), str(game.resolve(strict=True))],
                                        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        try: self.wait('IDLE', sequence=0, timeout=self.STARTUP_TIMEOUT)
        except BaseException:
            self.close()
            raise

    def write(self, name, text):
        stage = self.directory / (name + '.stage')
        data = text.encode('ascii')
        # A failed Windows rename leaves a complete private staging file.
        # Retry only the same command, never overwrite an uncertain decision.
        if stage.exists():
            with stage.open('rb') as stream: existing = stream.read(65)
            if existing != data: raise RuntimeError('Conflicting pending collector command')
        else:
            with stage.open('xb') as stream: stream.write(data)
        stage.chmod(0o600)
        stage.replace(self.directory / name)

    def status(self):
        try:
            with (self.directory / 'status').open('rb') as stream: raw = stream.read(65)
        except FileNotFoundError: return None
        except PermissionError as error:
            # Windows can deny opening the old status while the collector
            # atomically replaces it. Treat only this read as unavailable;
            # wait/settle_pending retain their original bounded deadlines.
            # Missing acknowledgement never authorizes or rejects a ticket.
            if error.errno != errno.EACCES: raise
            return None
        match = re.fullmatch(rb'(0|[1-9][0-9]{0,3}) (IDLE|READY|FAILED|STOPPED|COMMITTED|REJECTED)\n', raw)
        if not match or int(match[1]) > 4096:
            raise RuntimeError('Invalid collector status')
        return int(match[1]), match[2].decode('ascii')

    def wait(self, state, sequence=None, *, timeout=None):
        sequence = self.sequence if sequence is None else sequence
        end = time.monotonic() + (self.timeout if timeout is None else timeout)
        while time.monotonic() < end:
            if self.process.poll() is not None:
                raise RuntimeError('Steam collector stopped')
            status = self.status()
            if status == (sequence, state): return
            if status in ((sequence, 'FAILED'), (sequence, 'STOPPED')):
                raise RuntimeError('Steam collector refused ticket')
            time.sleep(.05)
        raise TimeoutError('Steam collector acknowledgement expired')

    def settle_pending(self):
        """Finish the preceding sequence before asking the SDK for another ticket.

        A late READY after ticket() timed out must be rejected. An ACCEPT whose
        acknowledgement was delayed must instead be retried as ACCEPT; server
        approval is never undone just because its local acknowledgement is late.
        """
        if not self.pending: return
        if not self.request_published:
            self.write('request', f'{self.sequence}\n')
            self.request_published = True
        end = time.monotonic() + self.timeout
        while time.monotonic() < end:
            if self.process.poll() is not None: raise RuntimeError('Steam collector stopped')
            status = self.status()
            if status is not None and status[0] > self.sequence:
                raise RuntimeError('Collector sequence advanced unexpectedly')
            if status is not None and status[0] == self.sequence:
                state = status[1]
                if state in ('FAILED', 'REJECTED'):
                    self.pending = False
                    if self.decision is True:
                        raise RuntimeError('Collector did not retain approved ticket')
                    return
                if state == 'STOPPED': raise RuntimeError('Steam collector stopped')
                if state == 'COMMITTED':
                    if self.decision is not True:
                        raise RuntimeError('Unexpected collector approval')
                    self.pending = False
                    return
                if state == 'READY' and not self.decision_published:
                    if self.decision is None: self.decision = False
                    self.write('decision', f'{self.sequence} {"ACCEPT" if self.decision else "REJECT"}\n')
                    self.decision_published = True
            time.sleep(.05)
        raise TimeoutError('Pending collector acknowledgement expired')

    def ticket(self):
        self.settle_pending()
        if self.sequence >= 4096: raise RuntimeError('Collector sequence limit reached')
        self.sequence += 1
        self.pending = True
        self.request_published = self.decision_published = False
        self.decision = None
        self.write('request', f'{self.sequence}\n')
        self.request_published = True
        self.wait('READY')
        path = self.directory / 'ticket.private'
        if not 32 <= path.stat().st_size <= 2560:
            raise RuntimeError('Invalid SDK ticket bounds')
        return path

    def decide(self, accepted):
        if not self.pending or type(accepted) is not bool:
            raise RuntimeError('No pending collector decision')
        if self.decision is not None and self.decision != accepted:
            raise RuntimeError('Conflicting collector decision')
        self.decision = accepted
        self.settle_pending()

    def close(self):
        self.receipt = None
        if self.process.poll() is None:
            try:
                self.write('stop', 'STOP\n')
                self.process.wait(timeout=5)
            except (OSError, subprocess.TimeoutExpired):
                self.process.terminate()
                self.process.wait(timeout=5)
        output, _ = self.process.communicate(timeout=5)
        if len(output) > 8192: raise RuntimeError('Collector diagnostic bounds')
        receipts = [json.loads(line) for line in output.splitlines() if line.startswith(b'{')]
        self.receipt = next((value for value in receipts if value.get('collectorStopped')), None)


def exchange(agent, operation):
    """Only a completed server response may release the previous SDK handle."""
    ticket = agent.ticket()
    try: result = operation(ticket)
    except BaseException:
        agent.decide(False)
        raise
    agent.decide(True)
    return result


class RenewalSchedule:
    # Provisional operational choice: four-minute spacing, 60-second retries.
    # Six attempts/minute is the server maximum, not a recommended frequency.
    INTERVAL = 240
    RETRY = 60

    def __init__(self, certificate_expiry, clock=time.time):
        self.clock = clock
        self.certificate_expiry = certificate_expiry / 1000
        self.next_attempt = clock() + self.INTERVAL
        self.lease_expiry = None

    def due(self): return self.clock() >= self.next_attempt

    def confirmed(self, reply):
        now = self.clock()
        expiry = reply['expiresAt'] / 1000
        if not now < expiry <= self.certificate_expiry:
            raise RuntimeError('Invalid confirmed authorization lifetime')
        self.lease_expiry = expiry
        # Short leases near certificate rollover must not create a tight loop
        # of fresh SDK tickets and exhaust the server's bounded request budget.
        self.next_attempt = max(now + 30, min(now + self.INTERVAL, expiry - 90))

    def failed(self): self.next_attempt = self.clock() + self.RETRY

    def identity_expired(self): return self.clock() >= self.certificate_expiry

    def rotated(self, expiry):
        if expiry / 1000 <= self.certificate_expiry:
            raise RuntimeError('Rotation did not extend the certificate lifetime')
        self.certificate_expiry = expiry / 1000
        # The last lease may be clipped to the predecessor's validity. Obtain
        # a new verified lease now; promotion itself extends no Steam access.
        self.next_attempt = self.clock()

    def recovered(self, expiry):
        # Reconcile even an expired journal before requesting a fresh proof.
        # The server still enforces certificate/lease validity on every access.
        self.certificate_expiry = expiry / 1000
        self.next_attempt = self.clock()


def reconcile_promotion(credentials, schedule, rotation):
    if (credentials / 'rotation.private').exists():
        reply = promote_rotation(credentials, reconcile_expired=True)
        schedule.recovered(reply['expiresAt'])
        rotation.confirmed(reply['expiresAt'])
        return True
    # Only this controller writes the directory. An interruption while staging
    # can leave a disposable file before its journal exists, never a new identity.
    for name in ('client-next.crt', 'session-promoted.private', 'rotation.private.stage'):
        (credentials / name).unlink(missing_ok=True)
    return False


def rotate_identity(endpoint, ca, credentials, schedule, rotation):
    if not (credentials / 'rotation.private').exists():
        prepare_rotation(endpoint, ca, credentials)
    reply = promote_rotation(credentials)
    schedule.rotated(reply['expiresAt'])
    rotation.confirmed(reply['expiresAt'])


def maintain_identity(agent, ca, credentials, schedule, rotation, recovery,
                      renewal_endpoint, rotation_endpoint, recovery_endpoint, monitor=None):
    if (credentials / 'rotation.private').exists():
        if rotation.due():
            try: reconcile_promotion(credentials, schedule, rotation)
            except (OSError, TimeoutError, RuntimeError): rotation.failed()
        if (credentials / 'rotation.private').exists(): return
    if monitor is not None and not schedule.identity_expired():
        monitor.tick(recovery)
    if recovery.due(schedule):
        try:
            reconcile_promotion(credentials, schedule, rotation)
            exchange(agent, lambda ticket: prepare_recovery(recovery_endpoint, ca, ticket, credentials))
            # Keep the approved SDK ticket while a Windows read lock
            # delays the rename. Never request a second proof first.
            recovery.recovered()
            reconcile_promotion(credentials, schedule, rotation)
        except (OSError, TimeoutError, RuntimeError):
            recovery.failed()
        return
    if schedule.identity_expired(): return
    if rotation.due():
        try:
            reconcile_promotion(credentials, schedule, rotation)
            rotate_identity(rotation_endpoint, ca, credentials, schedule, rotation)
        except (OSError, TimeoutError, RuntimeError) as error:
            rotation.failed()
            if isinstance(error, HTTPError) and error.code in (401, 403, 409): recovery.request()
    # Expiry suspends access on the server; retain the key locally
    # and retry genuine authorization while this game is still open.
    if schedule.identity_expired(): return
    # Do not renew against inconsistent session metadata after
    # a Windows rename failure; finish the journal first.
    if (credentials / 'rotation.private').exists():
        return
    if schedule.due():
        try:
            reply = exchange(agent, lambda ticket: renew(renewal_endpoint, ca, ticket, credentials))
            schedule.confirmed(reply)
            recovery.recovered()
        except (OSError, TimeoutError, RuntimeError) as error:
            # Never grant a local grace period. The native server
            # enforces the last accepted lease and revocation.
            schedule.failed()
            if isinstance(error, HTTPError) and error.code in (401, 403, 409): recovery.request()


def launch_command(starter, game, credentials, ca, identity=None):
    command = [str(starter.resolve()), str(game.resolve()), str(credentials), str(ca.resolve())]
    if identity is not None:
        command.append(identity.target_sha256)
    return command


def native_game_process(launch):
    """Expose bounded native status codes, never arbitrary output or credentials."""
    if len(launch.stdout) > 4096:
        raise RuntimeError('Invalid native game launch receipt')
    try: status = json.loads(launch.stdout)
    except (ValueError, UnicodeError):
        raise RuntimeError('Invalid native game launch receipt') from None
    if not isinstance(status, dict):
        raise RuntimeError('Invalid native game launch receipt')
    if launch.returncode or status.get('gameLaunched') is not True:
        diagnostic = {'nativeGameLaunchFailed': True}
        for name in ('stage', 'installerStatus', 'win32Error'):
            value = status.get(name)
            if type(value) is int and 0 <= value <= 0xffffffff:
                diagnostic[name] = value
        print(json.dumps(diagnostic), flush=True)
        raise RuntimeError('Native game launch failed')
    pid = status.get('gameProcessId')
    if (status.get('tlsLoaderInstalled') is not True or status.get('entryPointReleasedAfterInstall') is not True or
            type(pid) is not int or not 0 < pid <= 0xffffffff):
        raise RuntimeError('Invalid native game launch receipt')
    return pid


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--collector', type=Path)
    parser.add_argument('--collector-sha256')
    parser.add_argument('--endpoint')
    parser.add_argument('--ca', required=True, type=Path)
    parser.add_argument('--starter', type=Path)
    parser.add_argument('--game', required=True, type=Path)
    parser.add_argument('--manifest', type=Path, help='Verify a generated distribution before Steam collection')
    parser.add_argument('--preflight-only', action='store_true', help='Check a package without accessing Steam or launching the game')
    args = parser.parse_args()
    if os.name != 'nt': raise RuntimeError('This launcher requires the owned Windows client')
    if args.preflight_only and not args.manifest:
        parser.error('--preflight-only requires --manifest')
    identity = validate_package(args.manifest, args.game, args.ca) if args.manifest else None
    bind_package_launch(args, identity)
    if identity and identity.authentication:
        import sys
        if getattr(sys, 'frozen', False) and Path(sys.executable).resolve() != identity.authentication.controller.resolve():
            raise ValueError('Running controller differs from package')
    if args.preflight_only:
        print(json.dumps({'packageVerified': True, 'targetSha256': identity.target_sha256,
                          'gameLaunched': False, 'steamCredentialsAccessed': False}), flush=True)
        return
    if not all((args.collector, args.collector_sha256, args.endpoint, args.starter)):
        parser.error('Launching requires --collector, --collector-sha256, --endpoint and --starter')
    from urllib.parse import urlsplit, urlunsplit
    uri = urlsplit(args.endpoint)
    # bootstrap() performs the complete endpoint/CA checks before launching.
    renewal_endpoint = urlunsplit(uri._replace(path='/api/v1/steam/renew'))
    rotation_endpoint = urlunsplit(uri._replace(path='/api/v1/steam/certificate/rotate'))
    recovery_endpoint = urlunsplit(uri._replace(path='/api/v1/steam/recover'))
    status_endpoint = urlunsplit(uri._replace(path='/api/v1/steam/session/status'))
    with tempfile.TemporaryDirectory(prefix='awesomever-session-', dir=Path.home()) as root:
        root = Path(root)
        ipc = root / 'ipc'; credentials = root / 'credentials'
        private_directory(ipc); private_directory(credentials)
        agent = TicketAgent(args.collector.resolve(), args.collector_sha256, ipc, args.game)
        game_handle = None
        ladder = None
        try:
            exchange(agent, lambda ticket: bootstrap(args.endpoint, args.ca, ticket, credentials))
            saved = json.loads((credentials / 'session.private').read_text())
            schedule = RenewalSchedule(saved['expiresAt'])
            rotation = RotationSchedule(saved['expiresAt'])
            recovery = RecoverySchedule()
            monitor = SessionMonitor(status_endpoint, args.ca, credentials)
            # Bootstrap's expiresAt is the identity lifetime. Obtain the exact
            # current Steam lease deadline before starting the owned game.
            schedule.confirmed(exchange(agent, lambda ticket: renew(renewal_endpoint, args.ca, ticket, credentials)))
            if identity and identity.authentication and identity.authentication.ladder:
                ladder = LadderRuntime(identity.authentication.ladder, credentials, root / 'ladder', args.ca)
                print(json.dumps({'ladderIdentityPrepared': True}), flush=True)
            launch = subprocess.run(launch_command(args.starter, args.game, credentials, args.ca, identity),
                                    capture_output=True, timeout=45)
            pid = native_game_process(launch)
            from ctypes import wintypes as w
            kernel = ctypes.WinDLL('kernel32', use_last_error=True)
            kernel.OpenProcess.argtypes = [w.DWORD, w.BOOL, w.DWORD]; kernel.OpenProcess.restype = w.HANDLE
            kernel.WaitForSingleObject.argtypes = [w.HANDLE, w.DWORD]
            kernel.CloseHandle.argtypes = [w.HANDLE]
            game_handle = kernel.OpenProcess(0x100000, False, pid)
            if not game_handle: raise RuntimeError('Cannot monitor owned game')
            print(json.dumps({'gameLaunched': True, 'automaticSteamRenewal': True,
                              'automaticCertificatePromotion': True, 'automaticSteamRecovery': True}), flush=True)
            while kernel.WaitForSingleObject(game_handle, 250) == 258:
                if agent.process.poll() is not None: raise RuntimeError('Client ticket collector stopped')
                maintain_identity(agent, args.ca, credentials, schedule, rotation, recovery,
                                  renewal_endpoint, rotation_endpoint, recovery_endpoint, monitor)
                if ladder:
                    notice = ladder.tick(pid)
                    if notice: print(json.dumps(notice), flush=True)
        finally:
            if ladder: ladder.close()
            if game_handle: kernel.CloseHandle(game_handle)
            agent.close()


if __name__ == '__main__':
    try: main()
    except Exception as failure:
        print(json.dumps({'clientSessionFailed': failure_diagnostic(failure)}), flush=True)
        raise SystemExit(1)

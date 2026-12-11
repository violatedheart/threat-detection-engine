"""Single-analyst sessions, credential verification, and network bind policy."""

from collections import OrderedDict, deque
from dataclasses import dataclass
from hashlib import pbkdf2_hmac, sha256
from hmac import compare_digest
from ipaddress import ip_address
from secrets import token_bytes, token_urlsafe
from time import monotonic

from tde.config import Settings, load_secrets

COOKIE = "tde_session"
ROUNDS = 600_000


def password_hash(password: str) -> str:
    if not 12 <= len(password) <= 256:
        raise ValueError("use a password of 12 to 256 characters")
    salt = token_bytes(24)
    digest = pbkdf2_hmac("sha256", password.encode(), salt, ROUNDS)
    return "$".join(("pbkdf2_sha256", str(ROUNDS), salt.hex(), digest.hex()))


def loopback(host: str) -> bool:
    if host.lower() == "localhost":
        return True
    try:
        return ip_address(host).is_loopback
    except ValueError:
        return False


def validate_bind(config: Settings) -> None:
    if not loopback(config.host):
        if not config.allow_remote:
            raise ValueError("set allow_remote explicitly to bind outside loopback")
        if not config.auth.enabled and not config.demo_mode:
            raise ValueError("remote dashboard access requires login")


@dataclass(frozen=True)
class Session:
    expires: float
    csrf: str


class Security:
    def __init__(self, config: Settings) -> None:
        self.config = config.auth
        self.remote = not loopback(config.host) and not config.demo_mode
        self.sessions: OrderedDict[bytes, Session] = OrderedDict()
        self.attempts: deque[tuple[float, str]] = deque()
        self.salt = b""
        self.expected = b""
        self.rounds = ROUNDS
        if config.auth.enabled:
            try:
                scheme, rounds, salt, digest = load_secrets(config.secrets_file)[
                    "TDE_DASHBOARD_PASSWORD_HASH"
                ].split("$")
                self.rounds, self.salt, self.expected = int(rounds), bytes.fromhex(salt), bytes.fromhex(digest)
                if scheme != "pbkdf2_sha256" or not ROUNDS <= self.rounds <= 2_400_000:
                    raise ValueError
                if not 16 <= len(self.salt) <= 64 or len(self.expected) != 32:
                    raise ValueError
            except (ValueError, KeyError) as exc:
                raise ValueError("configure TDE_DASHBOARD_PASSWORD_HASH using password-hash") from exc

    def admit(self, peer: str) -> bool:
        now = monotonic()
        while self.attempts and self.attempts[0][0] <= now - 60:
            self.attempts.popleft()
        if len(self.attempts) >= 30 or sum(address == peer for _, address in self.attempts) >= self.config.attempts_per_minute:
            return False
        self.attempts.append((now, peer))
        return True

    def verify(self, username: str, password: str) -> bool:
        digest = pbkdf2_hmac("sha256", password.encode(), self.salt, self.rounds)
        return compare_digest(digest, self.expected) and compare_digest(username.encode(), self.config.username.encode())

    def issue(self) -> str:
        token = token_urlsafe(32)
        self.sessions[sha256(token.encode()).digest()] = Session(
            monotonic() + self.config.hours * 3600, token_urlsafe(32),
        )
        if len(self.sessions) > 256:
            self.sessions.popitem(last=False)
        return token

    def get(self, token: str | None) -> Session | None:
        if not token or len(token) > 128:
            return None
        key = sha256(token.encode()).digest()
        session = self.sessions.get(key)
        if session and session.expires <= monotonic():
            self.sessions.pop(key, None)
            return None
        return session

    def revoke(self, token: str) -> None:
        if len(token) <= 128:
            self.sessions.pop(sha256(token.encode()).digest(), None)

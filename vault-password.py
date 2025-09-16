from __future__ import annotations
import argparse
import json
from dataclasses import dataclass, field
from datetime import datetime
from getpass import getpass
from pathlib import Path
from typing import List, Optional
from base64 import urlsafe_b64encode
from secrets import token_bytes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.backends import default_backend
from cryptography.fernet import Fernet


@dataclass
class Credential:
    name: str
    username: str
    password: str
    url: Optional[str] = None
    notes: Optional[str] = None
    created_at: str = field(default_factory=lambda: datetime.utcnow().isoformat(timespec="seconds") + "Z")


class VaultStore:
    def __init__(self, base: Optional[Path] = None) -> None:
        self.base = base or Path.home() / ".vaultcal"
        self.base.mkdir(parents=True, exist_ok=True)
        self.data_file = self.base / "vault.dat"
        self.salt_file = self.base / "salt.dat"
        self._key: Optional[bytes] = None
        self._vault: List[Credential] = []

    def _derive_key(self, password: str, salt: bytes) -> bytes:
        kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=390000, backend=default_backend())
        return urlsafe_b64encode(kdf.derive(password.encode("utf-8")))

    def _ensure_salt(self) -> bytes:
        if self.salt_file.exists():
            return self.salt_file.read_bytes()
        s = token_bytes(16)
        self.salt_file.write_bytes(s)
        return s

    def _encrypt(self, data: bytes, key: bytes) -> bytes:
        return Fernet(key).encrypt(data)

    def _decrypt(self, token: bytes, key: bytes) -> bytes:
        return Fernet(key).decrypt(token)

    def init(self) -> None:
        if self.data_file.exists():
            raise SystemExit("Archivio già esistente")
        self._ensure_salt()
        pw = getpass("Master password: ")
        if not pw:
            raise SystemExit("Master password vuota")
        self._key = self._derive_key(pw, self.salt_file.read_bytes())
        self._vault = []
        self._save()

    def _load_key(self) -> bytes:
        if self._key is not None:
            return self._key
        if not self.salt_file.exists():
            raise SystemExit("Archivio non inizializzato")
        pw = getpass("Master password: ")
        if not pw:
            raise SystemExit("Master password vuota")
        self._key = self._derive_key(pw, self.salt_file.read_bytes())
        return self._key

    def load(self) -> List[Credential]:
        key = self._load_key()
        if not self.data_file.exists():
            raise SystemExit("Archivio non trovato")
        raw = self.data_file.read_bytes()
        data = json.loads(self._decrypt(raw, key).decode("utf-8"))
        self._vault = [Credential(**c) for c in data.get("vault", [])]
        return self._vault

    def _save(self) -> None:
        if self._key is None:
            raise SystemExit("Chiave non disponibile")
        data = json.dumps({"vault": [c.__dict__ for c in self._vault]}, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        token = self._encrypt(data, self._key)
        self.data_file.write_bytes(token)

    def add(self, cred: Credential) -> None:
        self.load()
        if any(x.name == cred.name for x in self._vault):
            raise SystemExit("Nome già presente")
        self._vault.append(cred)
        self._save()

    def get(self, name: str) -> Credential:
        self.load()
        for c in self._vault:
            if c.name == name:
                return c
        raise SystemExit("Credenziale non trovata")

    def list(self) -> List[Credential]:
        self.load()
        return sorted(self._vault, key=lambda x: x.name.lower())

    def delete(self, name: str) -> None:
        self.load()
        before = len(self._vault)
        self._vault = [c for c in self._vault if c.name != name]
        if len(self._vault) == before:
            raise SystemExit("Credenziale non trovata")
        self._save()

    def change_password(self) -> None:
        self.load()
        old = self._load_key()
        new_pw = getpass("Nuova master password: ")
        if not new_pw:
            raise SystemExit("Master password vuota")
        salt = self._ensure_salt()
        new_key = self._derive_key(new_pw, salt)
        data = json.dumps({"vault": [c.__dict__ for c in self._vault]}, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        token = self._encrypt(data, new_key)
        self.data_file.write_bytes(token)
        self._key = new_key


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="vault")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("init")
    s = sub.add_parser("add")
    s.add_argument("--name", required=True)
    s.add_argument("--username", required=True)
    s.add_argument("--password", required=True)
    s.add_argument("--url")
    s.add_argument("--notes")
    s = sub.add_parser("get")
    s.add_argument("--name", required=True)
    s = sub.add_parser("list")
    s = sub.add_parser("delete")
    s.add_argument("--name", required=True)
    s = sub.add_parser("passwd")
    return p


def run(args: argparse.Namespace) -> None:
    st = VaultStore()
    if args.cmd == "init":
        st.init()
        print("OK")
        return
    if args.cmd == "add":
        st.add(Credential(name=args.name, username=args.username, password=args.password, url=args.url, notes=args.notes))
        print("OK")
        return
    if args.cmd == "get":
        c = st.get(args.name)
        print(f"name: {c.name}\nusername: {c.username}\npassword: {c.password}\nurl: {c.url or ''}\nnotes: {c.notes or ''}\ncreated_at: {c.created_at}")
        return
    if args.cmd == "list":
        for c in st.list():
            print(f"{c.name}\t{c.username}")
        return
    if args.cmd == "delete":
        st.delete(args.name)
        print("OK")
        return
    if args.cmd == "passwd":
        st.change_password()
        print("OK")
        return


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()
    run(args)


if __name__ == "__main__":
    main()
